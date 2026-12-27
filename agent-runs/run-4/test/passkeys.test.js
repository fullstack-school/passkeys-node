import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, test } from 'node:test';
import puppeteer from 'puppeteer-core';

const root = path.join(import.meta.dirname, '..');
const password = 'correct horse';
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'notes-test-'));
const children = [];
let browser;
let dev;
let emails = 0;

async function startServer(env = {}) {
  const probe = net.createServer().listen(0);
  await new Promise((resolve) => probe.once('listening', resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));

  const dbPath = path.join(dir, `${port}.db`);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: root,
    env: { ...process.env, NODE_ENV: 'development', ...env, PORT: port, DB_PATH: dbPath },
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  children.push(child);
  await new Promise((resolve, reject) => {
    child.stdout.once('data', resolve);
    child.once('exit', (code) => reject(new Error(`server exited with ${code}`)));
  });
  return { url: `http://localhost:${port}`, db: new DatabaseSync(dbPath) };
}

before(async () => {
  assert.ok(process.env.CHROME, 'Set CHROME to the path of a Chromium binary');
  dev = await startServer();
  browser = await puppeteer.launch({
    executablePath: process.env.CHROME,
    args: process.getuid?.() === 0 ? ['--no-sandbox'] : [],
  });
});

after(async () => {
  await browser?.close();
  for (const child of children) child.kill();
  fs.rmSync(dir, { recursive: true, force: true });
});

// A fresh browser profile with its own virtual authenticator.
async function openApp(t, url = dev.url, prepare) {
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
  await page.goto(url, { waitUntil: 'networkidle0' });
  return { page, cdp, authenticatorId };
}

const newEmail = () => `user${++emails}@example.com`;

const waitForText = (page, selector, text) =>
  page.waitForFunction((s, t) => document.querySelector(s).textContent === t, { timeout: 5000 }, selector, text);

async function signUp(page, email = newEmail()) {
  await page.locator('[name=email]').fill(email);
  await page.locator('[name=password]').fill(password);
  await page.locator('button[value=signup]').click();
  await waitForText(page, '#who', `Signed in as ${email}`);
  return email;
}

async function addPasskey(page) {
  await page.locator('#passkey-add').click();
  await waitForText(page, '#status', 'Passkey added');
}

async function signOut(page) {
  await page.locator('#logout').click();
  await waitForText(page, '#who', 'Not signed in');
  await page.reload({ waitUntil: 'networkidle0' });
}

// Requests made from the page, so that they carry its cookies.
const post = (page, url, body = {}) =>
  page.evaluate(
    async (url, body) => {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      return { status: res.status, body: await res.json() };
    },
    url,
    body,
  );

const useAuthenticator = (page, method, optionsJSON) =>
  page.evaluate(
    async (method, optionsJSON) => (await import('/vendor/simplewebauthn/index.js'))[method]({ optionsJSON }),
    method,
    optionsJSON,
  );

const whoAmI = (page) => page.evaluate(async () => (await fetch('/me')).json());

test('signs in with a passkey without an email', async (t) => {
  const { page } = await openApp(t);
  const email = await signUp(page);
  await addPasskey(page);
  await signOut(page);

  await page.locator('#passkey-login').click();
  await waitForText(page, '#who', `Signed in as ${email}`);
  assert.deepEqual(await whoAmI(page), { email });

  const cookie = (await page.cookies()).find(({ name }) => name === 'sid');
  assert.equal(cookie.httpOnly, true);
  assert.equal(cookie.sameSite, 'Lax');
  const days = (cookie.expires * 1000 - Date.now()) / (24 * 60 * 60 * 1000);
  assert.ok(days > 6.9 && days <= 7.1);
});

test('a typed email picks that account when the device has several', async (t) => {
  const { page } = await openApp(t);
  const accounts = [];
  for (let i = 0; i < 2; i++) {
    accounts.push(await signUp(page));
    await addPasskey(page);
    await signOut(page);
  }
  for (const email of accounts) {
    await page.locator('[name=email]').fill(email);
    await page.locator('#passkey-login').click();
    await waitForText(page, '#who', `Signed in as ${email}`);
    await signOut(page);
  }
});

test('the same device cannot be added twice', async (t) => {
  const { page } = await openApp(t);
  await signUp(page);
  await addPasskey(page);
  await page.locator('#passkey-add').click();
  await waitForText(page, '#error', 'This device already has a passkey for your account');
});

test('adding a passkey requires a session', async (t) => {
  const { page } = await openApp(t);
  assert.equal((await post(page, '/passkeys/register/options')).status, 401);
  assert.equal((await post(page, '/passkeys/register/verify')).status, 401);
});

test('options ask for a discoverable, user-verified passkey', async (t) => {
  const { page } = await openApp(t);
  const email = await signUp(page);
  const { body: creation } = await post(page, '/passkeys/register/options');
  assert.equal(creation.rp.id, 'localhost');
  assert.equal(creation.authenticatorSelection.residentKey, 'required');
  assert.equal(creation.authenticatorSelection.userVerification, 'required');
  assert.ok(!Buffer.from(creation.user.id, 'base64url').toString().includes(email));
  assert.equal((await post(page, '/passkeys/register/options')).body.user.id, creation.user.id);

  await addPasskey(page);
  const { body: withEmail } = await post(page, '/passkeys/login/options', { email });
  assert.equal(withEmail.userVerification, 'required');
  assert.equal(withEmail.allowCredentials.length, 1);
  for (const body of [{}, { email: 'nobody@example.com' }]) {
    const res = await post(page, '/passkeys/login/options', body);
    assert.equal(res.status, 200);
    assert.equal(res.body.allowCredentials, undefined);
  }
  assert.equal((await post(page, '/passkeys/login/options', { email: { a: 1 } })).status, 400);
});

test('a registration response works once, and only for the user who started it', async (t) => {
  const { page } = await openApp(t);
  await signUp(page);
  const { body: options } = await post(page, '/passkeys/register/options');
  const response = await useAuthenticator(page, 'startRegistration', options);
  await post(page, '/logout');
  await page.reload({ waitUntil: 'networkidle0' });
  await signUp(page);
  assert.equal((await post(page, '/passkeys/register/verify', response)).status, 400);

  const { body: own } = await post(page, '/passkeys/register/options');
  const ownResponse = await useAuthenticator(page, 'startRegistration', own);
  assert.equal((await post(page, '/passkeys/register/verify', ownResponse)).status, 201);
  assert.equal((await post(page, '/passkeys/register/verify', ownResponse)).status, 400);
});

test('rejects replayed, expired, borrowed and tampered sign-ins', async (t) => {
  const { page } = await openApp(t);
  const email = await signUp(page);
  await addPasskey(page);
  await signOut(page);
  const verify = (response, from = page) => post(from, '/passkeys/login/verify', response);
  const respond = async () =>
    useAuthenticator(page, 'startAuthentication', (await post(page, '/passkeys/login/options')).body);

  const used = await respond();
  const cookies = await page.cookies(`${dev.url}/passkeys/login/verify`);
  assert.deepEqual(await verify(used), { status: 200, body: { email } });
  await post(page, '/logout');
  // Put the challenge cookie back: the server itself must refuse the second use.
  await page.setCookie(...cookies.filter(({ name }) => name === 'passkey_challenge'));
  assert.equal((await verify(used)).status, 400);

  const expired = await respond();
  dev.db.prepare('UPDATE passkey_challenges SET expires_at = ?').run(Date.now() - 1);
  assert.equal((await verify(expired)).status, 400);

  const { page: other } = await openApp(t);
  assert.equal((await verify(await respond(), other)).status, 400);

  // Signed for an earlier challenge than the one now outstanding.
  const stale = await respond();
  await post(page, '/passkeys/login/options');
  assert.equal((await verify(stale)).status, 401);

  const tampered = await respond();
  const signature = Buffer.from(tampered.response.signature, 'base64url');
  signature[signature.length - 1] ^= 1;
  tampered.response.signature = signature.toString('base64url');
  assert.equal((await verify(tampered)).status, 401);

  for (const body of [{}, [], { id: 'unknown' }, { id: { a: 1 } }]) {
    await post(page, '/passkeys/login/options');
    assert.equal((await verify(body)).status, 401);
  }
  assert.deepEqual(await whoAmI(page), { error: 'Not signed in' });
});

test("a sign-in started for one email rejects another account's passkey", async (t) => {
  const { page: victim } = await openApp(t);
  const email = await signUp(victim);
  await addPasskey(victim);

  const { page } = await openApp(t);
  await signUp(page);
  await addPasskey(page);
  await signOut(page);
  const { body: options } = await post(page, '/passkeys/login/options', { email });
  delete options.allowCredentials;
  const response = await useAuthenticator(page, 'startAuthentication', options);
  assert.equal((await post(page, '/passkeys/login/verify', response)).status, 401);
});

test('rejects a sign-in without user verification', async (t) => {
  const { page, cdp, authenticatorId } = await openApp(t);
  await signUp(page);
  await addPasskey(page);
  await signOut(page);
  await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
  const { body: options } = await post(page, '/passkeys/login/options');
  options.userVerification = 'discouraged';
  const response = await useAuthenticator(page, 'startAuthentication', options);
  assert.equal((await post(page, '/passkeys/login/verify', response)).status, 401);
});

test('stores the new signature counter after a sign-in', async (t) => {
  const { page } = await openApp(t);
  const email = await signUp(page);
  await addPasskey(page);
  await signOut(page);
  const counter = () =>
    dev.db.prepare('SELECT counter FROM passkeys p JOIN users u ON u.id = p.user_id WHERE email = ?').get(email).counter;
  const before = counter();
  await page.locator('#passkey-login').click();
  await waitForText(page, '#who', `Signed in as ${email}`);
  assert.ok(counter() > before);
});

test('works at https://notes.example.com in production', async (t) => {
  const production = await startServer({ NODE_ENV: 'production' });
  const site = 'https://notes.example.com';
  // Plays the part of the TLS proxy: the browser sees the real origin, the local server answers.
  const proxy = async (page) => {
    await page.setRequestInterception(true);
    page.on('request', async (request) => {
      const url = new URL(request.url());
      assert.equal(url.origin, site);
      const cookies = await page.cookies(request.url());
      const res = await fetch(production.url + url.pathname, {
        method: request.method(),
        headers: { ...request.headers(), cookie: cookies.map(({ name, value }) => `${name}=${value}`).join('; ') },
        body: request.postData(),
      });
      await request.respond({
        status: res.status,
        headers: { 'content-type': res.headers.get('content-type') ?? '', 'set-cookie': res.headers.getSetCookie() },
        body: Buffer.from(await res.arrayBuffer()),
      });
    });
  };
  const { page } = await openApp(t, site, proxy);
  const email = await signUp(page);
  await addPasskey(page);
  await signOut(page);
  await page.locator('#passkey-login').click();
  await waitForText(page, '#who', `Signed in as ${email}`);
  assert.equal((await page.cookies()).find(({ name }) => name === 'sid').secure, true);
  assert.equal((await post(page, '/passkeys/login/options')).body.rpId, 'notes.example.com');
});
