import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const PASSWORD = 'correct horse';
let browser;
let dev;

async function startServer(env = {}) {
  const probe = net.createServer().listen(0);
  await once(probe, 'listening');
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));

  const dir = mkdtempSync(path.join(os.tmpdir(), 'notes-test-'));
  const dbPath = path.join(dir, 'test.db');
  const child = spawn(process.execPath, ['server.js'], {
    cwd: fileURLToPath(new URL('..', import.meta.url)),
    env: { ...process.env, NODE_ENV: 'development', ...env, PORT: String(port), DB_PATH: dbPath },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  await Promise.race([
    once(child.stdout, 'data'),
    once(child, 'exit').then(() => assert.fail('The server exited before it was ready')),
  ]);
  return {
    url: `http://localhost:${port}`,
    db: new DatabaseSync(dbPath),
    async stop() {
      this.db.close();
      const exited = once(child, 'exit');
      child.kill();
      await exited;
      rmSync(dir, { recursive: true });
    },
  };
}

before(async () => {
  assert.ok(process.env.CHROME, 'Set CHROME to the path of a Chromium executable');
  [browser, dev] = await Promise.all([chromium.launch({ executablePath: process.env.CHROME }), startServer()]);
});

after(async () => {
  await browser?.close();
  await dev?.stop();
});

// Opens the app in a fresh browser profile that has a virtual authenticator.
async function open(t, { url = dev.url, setup } = {}) {
  const context = await browser.newContext();
  t.after(() => context.close());
  await setup?.(context);
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const cdp = await context.newCDPSession(page);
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
  return { context, page, cdp, authenticatorId };
}

let users = 0;
const newEmail = () => `user${++users}@example.com`;
const text = (page, selector, value) => page.locator(selector, { hasText: value }).waitFor();
const signedIn = (page, email) => text(page, '#who', `Signed in as ${email}`);

async function signUp(page, email = newEmail()) {
  await page.fill('[name=email]', email);
  await page.fill('[name=password]', PASSWORD);
  await page.click('[value=signup]');
  await signedIn(page, email);
  return email;
}

async function addPasskey(page) {
  await page.click('#passkey-add');
  await text(page, '#status', 'Passkey added');
}

async function signOut(page) {
  await page.click('#logout');
  await text(page, '#who', 'Not signed in');
  await page.fill('[name=email]', '');
}

async function userWithPasskey(page) {
  const email = await signUp(page);
  await addPasskey(page);
  await signOut(page);
  return email;
}

// These run in the page, so requests carry the browser's own cookies and origin.
const post = (page, url, body) =>
  page.evaluate(
    async ([url, body]) => {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      return { status: res.status, body: await res.json() };
    },
    [url, body],
  );

const authenticate = (page, optionsJSON) =>
  page.evaluate(async (optionsJSON) => {
    const { startAuthentication } = await import('/vendor/simplewebauthn/index.js');
    return startAuthentication({ optionsJSON });
  }, optionsJSON);

const register = (page, optionsJSON) =>
  page.evaluate(async (optionsJSON) => {
    const { startRegistration } = await import('/vendor/simplewebauthn/index.js');
    return startRegistration({ optionsJSON });
  }, optionsJSON);

async function loginOptions(page, body = {}) {
  const { status, body: options } = await post(page, '/passkeys/login/options', body);
  assert.equal(status, 200);
  return options;
}

const isSignedIn = (page) => page.evaluate(async () => (await fetch('/me')).ok);

async function assertRejected(page, response) {
  assert.equal((await post(page, '/passkeys/login/verify', response)).status, 401);
  assert.equal(await isSignedIn(page), false);
}

test('signs in with a passkey without typing an email', async (t) => {
  const { context, page } = await open(t);
  const email = await signUp(page);
  const passwordCookie = (await context.cookies()).find(({ name }) => name === 'sid');
  await addPasskey(page);
  await signOut(page);

  await page.click('#passkey-login');
  await signedIn(page, email);

  const cookie = (await context.cookies()).find(({ name }) => name === 'sid');
  assert.notEqual(cookie.value, passwordCookie.value);
  const attributes = ({ httpOnly, sameSite, secure, path }) => ({ httpOnly, sameSite, secure, path });
  assert.deepEqual(attributes(cookie), attributes(passwordCookie));
  assert.ok(Math.abs(cookie.expires - passwordCookie.expires) < 60);

  await page.reload();
  await signedIn(page, email);
});

test('signs in with a passkey after typing an email, repeatedly', async (t) => {
  const { page } = await open(t);
  const email = await userWithPasskey(page);
  for (let i = 0; i < 2; i++) {
    await page.fill('[name=email]', email);
    await page.click('#passkey-login');
    await signedIn(page, email);
    await signOut(page);
  }
  const { counter } = dev.db
    .prepare('SELECT p.counter FROM passkeys p JOIN users u ON u.id = p.user_id WHERE u.email = ?')
    .get(email);
  assert.ok(counter >= 2, 'the signature counter is saved');
});

test('works on https://notes.example.com in production, with secure cookies', async (t) => {
  const production = await startServer({ NODE_ENV: 'production' });
  t.after(() => production.stop());
  // Stands in for the TLS proxy: the browser sees the production origin, served by our local process.
  const setup = (context) =>
    context.route('https://notes.example.com/**', async (route) => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      const res = await fetch(production.url + pathname, {
        method: request.method(),
        headers: await request.allHeaders().then((all) =>
          Object.fromEntries(Object.entries(all).filter(([name]) => ['content-type', 'cookie'].includes(name))),
        ),
        body: request.postData() ?? undefined,
      });
      const headers = { 'content-type': res.headers.get('content-type') ?? 'text/plain' };
      const cookies = res.headers.getSetCookie();
      if (cookies.length) headers['set-cookie'] = cookies.join('\n');
      await route.fulfill({ status: res.status, headers, body: Buffer.from(await res.arrayBuffer()) });
    });
  const { context, page } = await open(t, { url: 'https://notes.example.com/', setup });
  const email = await userWithPasskey(page);
  assert.equal((await loginOptions(page)).rpId, 'notes.example.com');
  await page.click('#passkey-login');
  await signedIn(page, email);
  const cookies = await context.cookies();
  assert.ok(cookies.some(({ name }) => name === 'sid'));
  assert.ok(cookies.every(({ secure }) => secure));
});

test('options ask for a discoverable, user-verified passkey', async (t) => {
  const { page } = await open(t);
  const email = await signUp(page);
  const first = (await post(page, '/passkeys/register/options', {})).body;
  assert.equal(first.rp.id, 'localhost');
  assert.equal(first.user.name, email);
  assert.equal(first.authenticatorSelection.residentKey, 'required');
  assert.equal(first.authenticatorSelection.userVerification, 'required');
  assert.deepEqual(first.excludeCredentials, []);

  await addPasskey(page);
  const second = (await post(page, '/passkeys/register/options', {})).body;
  assert.equal(second.user.id, first.user.id, 'the user handle is stable');
  assert.notEqual(second.challenge, first.challenge);
  assert.equal(second.excludeCredentials.length, 1);

  const anonymous = await loginOptions(page);
  assert.equal(anonymous.userVerification, 'required');
  assert.deepEqual(anonymous.allowCredentials, []);
  const named = await loginOptions(page, { email });
  assert.deepEqual(named.allowCredentials.map(({ id }) => id), second.excludeCredentials.map(({ id }) => id));
});

test('explains when a passkey already exists or none is found', async (t) => {
  const { page } = await open(t);
  await signUp(page);
  await addPasskey(page);
  await page.click('#passkey-add');
  await text(page, '#error', 'already has a passkey');
  await signOut(page);
  await page.fill('[name=email]', 'nobody@example.com');
  await page.click('#passkey-login');
  await text(page, '#error', 'No passkey found');
});

test('registering needs a session', async (t) => {
  const { page } = await open(t);
  assert.equal((await post(page, '/passkeys/register/options', {})).status, 401);
  assert.equal((await post(page, '/passkeys/register/verify', {})).status, 401);
});

test('a registration response only works once, for the session that asked', async (t) => {
  const { page } = await open(t);
  await signUp(page);
  const { body: options } = await post(page, '/passkeys/register/options', {});
  const response = await register(page, options);

  const other = await open(t);
  await signUp(other.page);
  assert.equal((await post(other.page, '/passkeys/register/verify', response)).status, 400);

  assert.equal((await post(page, '/passkeys/register/verify', response)).status, 201);
  assert.equal((await post(page, '/passkeys/register/verify', response)).status, 400);
});

test('a sign-in response cannot be replayed', async (t) => {
  const { page } = await open(t);
  await userWithPasskey(page);
  const response = await authenticate(page, await loginOptions(page));
  assert.equal((await post(page, '/passkeys/login/verify', response)).status, 200);
  await post(page, '/logout', {});
  await assertRejected(page, response);
});

test('a sign-in response only works in the browser that asked for it', async (t) => {
  const { page } = await open(t);
  await userWithPasskey(page);
  const response = await authenticate(page, await loginOptions(page));
  const other = await open(t);
  await loginOptions(other.page);
  await assertRejected(other.page, response);
});

test('an expired challenge is rejected', async (t) => {
  const { page } = await open(t);
  await userWithPasskey(page);
  const options = await loginOptions(page);
  dev.db.prepare('UPDATE passkey_challenges SET expires_at = ? WHERE challenge = ?').run(Date.now() - 1, options.challenge);
  await assertRejected(page, await authenticate(page, options));
});

test("typing one account's email does not accept another account's passkey", async (t) => {
  const { page } = await open(t);
  const alice = await userWithPasskey(page);
  const bobs = await open(t);
  await userWithPasskey(bobs.page);
  const options = await loginOptions(bobs.page, { email: alice });
  await assertRejected(bobs.page, await authenticate(bobs.page, { ...options, allowCredentials: [] }));
});

test('tampered, unverified and cloned authenticators are rejected', async (t) => {
  const { page, cdp, authenticatorId } = await open(t);
  await userWithPasskey(page);

  const tampered = await authenticate(page, await loginOptions(page));
  const signature = Buffer.from(tampered.response.signature, 'base64url');
  signature[signature.length - 1] ^= 1;
  tampered.response.signature = signature.toString('base64url');
  await assertRejected(page, tampered);

  const wrongUser = await authenticate(page, await loginOptions(page));
  wrongUser.response.userHandle = Buffer.from('someone else').toString('base64url');
  await assertRejected(page, wrongUser);

  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
  const unverified = await authenticate(page, { ...(await loginOptions(page)), userVerification: 'discouraged' });
  await assertRejected(page, unverified);
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true });

  const cloned = await authenticate(page, await loginOptions(page));
  dev.db.prepare('UPDATE passkeys SET counter = 1000 WHERE id = ?').run(cloned.id);
  await assertRejected(page, cloned);
});

test('malformed bodies get a 4xx, not a crash', async (t) => {
  const { page } = await open(t);
  await signUp(page);
  for (const body of [{}, [], { id: 1, response: null }, { id: 'x', response: { clientDataJSON: 'e30' } }]) {
    assert.equal((await post(page, '/passkeys/register/verify', body)).status, 400);
    assert.equal((await post(page, '/passkeys/login/verify', body)).status, 401);
  }
  for (const email of [1, null, '', {}, ['a']]) {
    assert.equal((await post(page, '/passkeys/login/options', { email })).status, 400);
  }
});
