import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import puppeteer from 'puppeteer-core';

const root = fileURLToPath(new URL('..', import.meta.url));
const password = 'correct horse';
let browser;

before(async () => {
  assert.ok(process.env.CHROME, 'Set CHROME to the path of a Chromium binary');
  browser = await puppeteer.launch({
    executablePath: process.env.CHROME,
    args: process.getuid?.() === 0 ? ['--no-sandbox'] : [],
  });
});
after(() => browser?.close());

async function freePort() {
  const server = net.createServer().listen(0);
  await once(server, 'listening');
  const { port } = server.address();
  server.close();
  await once(server, 'close');
  return port;
}

async function startApp(t, env = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notes-'));
  const port = await freePort();
  const dbPath = path.join(dir, 'app.db');
  const child = spawn(process.execPath, ['server.js'], {
    cwd: root,
    env: { ...process.env, NODE_ENV: 'development', ...env, PORT: String(port), DB_PATH: dbPath },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => (stderr += chunk));
  await Promise.race([
    once(child.stdout, 'data'),
    once(child, 'exit').then(() => assert.fail(`Server did not start: ${stderr}`)),
  ]);
  const db = new DatabaseSync(dbPath);
  t.after(async () => {
    db.close();
    child.kill();
    if (child.exitCode === null && child.signalCode === null) await once(child, 'exit');
    fs.rmSync(dir, { recursive: true });
  });
  return { url: `http://localhost:${port}`, db };
}

// A page in its own cookie jar, with a virtual authenticator that approves every request.
async function openPage(t, url, prepare) {
  const context = await browser.createBrowserContext();
  t.after(() => context.close());
  const page = await context.newPage();
  await prepare?.(page);
  const cdp = await page.createCDPSession();
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  await page.goto(url);
  const who = (text) => page.waitForFunction((t) => document.querySelector('#who').textContent === t, { timeout: 5000 }, text);
  await who('Not signed in');
  return {
    page,
    context,
    who,
    credentials: async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials,
    text: (selector, text) =>
      page.waitForFunction((s, t) => document.querySelector(s).textContent === t, { timeout: 5000 }, selector, text),
    async signUp(email) {
      await page.type('[name=email]', email);
      await page.type('[name=password]', password);
      await page.click('[value=signup]');
      await who(`Signed in as ${email}`);
    },
    async addPasskey() {
      await page.click('#passkey-add');
      await this.text('#status', 'Passkey added');
    },
    async signOut() {
      await page.click('#logout');
      await who('Not signed in');
      await page.$eval('#login', (form) => form.reset());
    },
    post: (route, body) =>
      page.evaluate(async (route, body) => {
        const res = await fetch(route, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        });
        return { status: res.status, body: await res.json() };
      }, route, body),
    // Runs the browser half of a ceremony and returns what would be sent to the server.
    ceremony: (method, optionsJSON) =>
      page.evaluate(async (method, optionsJSON) => {
        const webauthn = await import('/vendor/simplewebauthn/index.js');
        return webauthn[method]({ optionsJSON });
      }, method, optionsJSON),
    signedIn: () => page.evaluate(async () => (await fetch('/me')).ok),
  };
}

async function setUpUser(t, app, email = 'ada@example.com') {
  const user = await openPage(t, app.url);
  await user.signUp(email);
  await user.addPasskey();
  await user.signOut();
  return user;
}

describe('signing in through the page', () => {
  test('without an email', async (t) => {
    const app = await startApp(t);
    const user = await setUpUser(t, app);
    await user.page.click('#passkey-login');
    await user.who('Signed in as ada@example.com');

    const cookie = (await user.context.cookies()).find(({ name }) => name === 'sid');
    assert.equal(cookie.httpOnly, true);
    assert.equal(cookie.sameSite, 'Lax');
    await user.page.reload();
    await user.who('Signed in as ada@example.com');
  });

  test('with an email', async (t) => {
    const app = await startApp(t);
    const user = await setUpUser(t, app);
    await user.page.type('[name=email]', 'ada@example.com');
    const [request] = await Promise.all([
      user.page.waitForRequest((r) => r.url().endsWith('/passkeys/login/options')),
      user.page.click('#passkey-login'),
    ]);
    assert.deepEqual(JSON.parse(request.postData()), { email: 'ada@example.com' });
    await user.who('Signed in as ada@example.com');
  });

  test('at https://notes.example.com in production', async (t) => {
    const app = await startApp(t, { NODE_ENV: 'production' });
    const production = 'https://notes.example.com';
    // Chromium sees the production URL; its requests are answered by the local server.
    const user = await openPage(t, production, async (page) => {
      await page.setRequestInterception(true);
      page.on('request', async (request) => {
        const cookies = await page.browserContext().cookies();
        const { pathname } = new URL(request.url());
        const res = await fetch(app.url + pathname, {
          method: request.method(),
          headers: {
            ...request.headers(),
            cookie: cookies.filter((c) => pathname.startsWith(c.path)).map((c) => `${c.name}=${c.value}`).join('; '),
          },
          body: request.postData(),
        });
        await request.respond({
          status: res.status,
          headers: { 'content-type': res.headers.get('content-type') ?? '', 'set-cookie': res.headers.getSetCookie() },
          body: Buffer.from(await res.arrayBuffer()),
        });
      });
    });
    await user.signUp('ada@example.com');
    await user.addPasskey();
    assert.equal((await user.credentials())[0].rpId, 'notes.example.com');
    await user.signOut();
    await user.page.click('#passkey-login');
    await user.who('Signed in as ada@example.com');
    const cookie = (await user.context.cookies()).find(({ name }) => name === 'sid');
    assert.equal(cookie.secure, true);
  });
});

describe('registration', () => {
  test('needs a signed-in user', async (t) => {
    const app = await startApp(t);
    const visitor = await openPage(t, app.url);
    assert.equal((await visitor.post('/passkeys/register/options', {})).status, 401);
    assert.equal((await visitor.post('/passkeys/register/verify', {})).status, 401);
  });

  test('asks for a discoverable, user-verified passkey and keeps the user ID stable', async (t) => {
    const app = await startApp(t);
    const user = await openPage(t, app.url);
    await user.signUp('ada@example.com');
    const first = (await user.post('/passkeys/register/options', {})).body;
    assert.deepEqual(first.rp, { name: 'Notes', id: 'localhost' });
    assert.equal(first.authenticatorSelection.residentKey, 'required');
    assert.equal(first.authenticatorSelection.userVerification, 'required');
    assert.deepEqual(first.excludeCredentials, []);

    await user.addPasskey();
    const second = (await user.post('/passkeys/register/options', {})).body;
    assert.equal(second.user.id, first.user.id);
    assert.notEqual(second.challenge, first.challenge);
    assert.equal(second.excludeCredentials.length, 1);
  });

  test('refuses a second passkey on the same authenticator', async (t) => {
    const app = await startApp(t);
    const user = await openPage(t, app.url);
    await user.signUp('ada@example.com');
    await user.addPasskey();
    await user.page.click('#passkey-add');
    await user.text('#error', 'This device already has a passkey for your account');
    assert.equal((await user.credentials()).length, 1);
  });

  test("rejects replays, other users' challenges and malformed bodies", async (t) => {
    const app = await startApp(t);
    const ada = await openPage(t, app.url);
    await ada.signUp('ada@example.com');
    const bob = await openPage(t, app.url);
    await bob.signUp('bob@example.com');

    const response = await ada.ceremony('startRegistration', (await ada.post('/passkeys/register/options', {})).body);
    assert.equal((await bob.post('/passkeys/register/verify', response)).status, 400);
    assert.equal((await ada.post('/passkeys/register/verify', response)).status, 201);
    assert.equal((await ada.post('/passkeys/register/verify', response)).status, 400);
    for (const body of [{}, [], { id: 1 }, { ...response, response: null }]) {
      assert.equal((await ada.post('/passkeys/register/verify', body)).status, 400);
    }
    assert.equal(app.db.prepare('SELECT count(*) AS n FROM passkeys').get().n, 1);
  });
});

describe('sign-in', () => {
  test('options list passkeys only for an email that has them', async (t) => {
    const app = await startApp(t);
    const user = await setUpUser(t, app);
    const options = async (body) => (await user.post('/passkeys/login/options', body)).body;
    const { id } = app.db.prepare('SELECT id FROM passkeys').get();

    assert.deepEqual((await options({ email: 'ada@example.com' })).allowCredentials.map((c) => c.id), [id]);
    assert.deepEqual((await options({ email: 'nobody@example.com' })).allowCredentials, []);
    const open = await options({});
    assert.deepEqual(open.allowCredentials, []);
    assert.equal(open.userVerification, 'required');
    assert.equal(open.rpId, 'localhost');
    assert.equal((await user.post('/passkeys/login/options', { email: 1 })).status, 400);
  });

  test('rejects anything but a fresh, matching, user-verified response', async (t) => {
    const app = await startApp(t);
    const ada = await setUpUser(t, app);
    const bob = await setUpUser(t, app, 'bob@example.com');
    const options = async (user, body = {}) => (await user.post('/passkeys/login/options', body)).body;
    const verify = async (user, response) => (await user.post('/passkeys/login/verify', response)).status;

    await t.test('malformed body', async () => {
      for (const body of [{}, [], { id: 1 }, { id: 'unknown' }]) assert.equal(await verify(ada, body), 401);
      const { id } = app.db.prepare('SELECT id FROM passkeys').get();
      assert.equal(await verify(ada, { id }), 401);
    });

    await t.test("another browser's challenge", async () => {
      const response = await ada.ceremony('startAuthentication', await options(ada));
      await options(bob);
      assert.equal(await verify(bob, response), 401);
    });

    await t.test('expired challenge', async () => {
      const response = await ada.ceremony('startAuthentication', await options(ada));
      app.db.exec('UPDATE passkey_challenges SET expires_at = 0');
      assert.equal(await verify(ada, response), 401);
    });

    await t.test('no user verification', async () => {
      const loginOptions = { ...(await options(ada)), userVerification: 'discouraged' };
      const response = await ada.ceremony('startAuthentication', loginOptions);
      const flags = Buffer.from(response.response.authenticatorData, 'base64url')[32];
      assert.equal(flags & 0x04, 0, 'the authenticator should have skipped user verification');
      assert.equal(await verify(ada, response), 401);
    });

    await t.test("someone else's passkey for the given email", async () => {
      const { allowCredentials, ...rest } = await options(bob, { email: 'ada@example.com' });
      assert.equal(allowCredentials.length, 1);
      assert.equal(await verify(bob, await bob.ceremony('startAuthentication', rest)), 401);
    });

    await t.test('tampered signature', async () => {
      const response = await ada.ceremony('startAuthentication', await options(ada));
      const other = await ada.ceremony('startAuthentication', await options(ada));
      response.response.signature = other.response.signature;
      assert.equal(await verify(ada, response), 401);
    });

    await t.test('counter that went backwards', async () => {
      const response = await ada.ceremony('startAuthentication', await options(ada));
      app.db.exec('UPDATE passkeys SET counter = counter + 1000');
      assert.equal(await verify(ada, response), 401);
      app.db.exec('UPDATE passkeys SET counter = counter - 1000');
    });

    await t.test('another origin', async (t) => {
      const other = await startApp(t);
      const login = await options(ada);
      await ada.page.goto(other.url);
      const response = await ada.ceremony('startAuthentication', login);
      await ada.page.goto(app.url);
      assert.equal(await verify(ada, response), 401);
    });

    assert.equal(await ada.signedIn(), false);
    assert.equal(await bob.signedIn(), false);

    await t.test('replay', async () => {
      const response = await ada.ceremony('startAuthentication', await options(ada));
      assert.equal(await verify(ada, response), 200);
      assert.equal(await ada.signedIn(), true);
      assert.equal(await verify(ada, response), 401);
    });
  });
});
