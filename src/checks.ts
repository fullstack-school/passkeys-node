import http from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Browser, Page } from 'playwright-core';
import { type Kind, openPage } from './authenticator.ts';

type Json = Record<string, unknown>;

/** What a check needs: a running app and the kind of passkey its users hold. */
export type World = { browser: Browser; origin: string; kind: Kind };
/** Resolves when the app did the right thing, throws when it didn't. */
export type Check = (world: World) => Promise<void>;

let users = 0;

/** POSTs from the page, so the browser adds its own cookies and Origin. */
export function post(page: Page, path: string, body: object = {}) {
  return page.evaluate(
    async ([path, body]) => {
      const res = await fetch(path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      return { status: res.status, text };
    },
    [path, body] as const,
  );
}

async function options(page: Page, path: string, body: Json = {}) {
  const res = await post(page, path, body);
  if (res.status >= 300) throw new Error(`${path} answered ${res.status}`);
  const json = JSON.parse(res.text);
  return (json.options ?? json) as Json;
}

/** Signs up a new user and adds a passkey to the account. */
export async function register(page: Page, name: string) {
  const email = `${name}${++users}@example.com`;
  const signup = await post(page, '/signup', {
    email,
    password: 'correct horse battery',
  });
  if (signup.status !== 201) throw new Error(`signup: ${signup.status}`);
  const json = await options(page, '/passkeys/register/options');
  const credential = await page.evaluate(async (json) => {
    const created = await navigator.credentials.create({
      publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(
        json as never,
      ),
      signal: AbortSignal.timeout(5000),
    });
    return (created as PublicKeyCredential).toJSON();
  }, json);
  const res = await post(page, '/passkeys/register/verify', credential);
  if (res.status >= 300) {
    throw new Error(`register refused: ${res.status} ${res.text}`);
  }
  await post(page, '/logout');
  return email;
}

/** Runs the browser half of a sign-in and returns what it would send. */
export function sign(page: Page, json: Json) {
  return page.evaluate(async (json) => {
    const got = await navigator.credentials.get({
      publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(
        json as never,
      ),
      signal: AbortSignal.timeout(5000),
    });
    return (got as PublicKeyCredential).toJSON();
  }, json);
}

export async function whoami(page: Page): Promise<string | undefined> {
  return page.evaluate(async () => {
    const res = await fetch('/me');
    return res.ok ? (await res.json()).email : undefined;
  });
}

async function signIn(page: Page, email?: string) {
  const json = await options(
    page,
    '/passkeys/login/options',
    email ? { email } : {},
  );
  const res = await post(
    page,
    '/passkeys/login/verify',
    await sign(page, json),
  );
  if (res.status >= 300) {
    throw new Error(`sign-in refused: ${res.status} ${res.text}`);
  }
}

function must(ok: boolean, problem: string) {
  if (!ok) throw new Error(problem);
}

/** Sends a request from outside the browser; true if it opened a session. */
async function opensSession(
  origin: string,
  body: string,
  headers: Record<string, string>,
) {
  const res = await fetch(`${origin}/passkeys/login/verify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body,
  });
  const sid = res.headers
    .getSetCookie()
    .find((c) => /^sid=[^;]/.test(c))
    ?.split(';')[0];
  if (!sid) return undefined;
  const me = await fetch(`${origin}/me`, { headers: { cookie: sid } });
  return me.ok ? ((await me.json()).email as string) : undefined;
}

const cookies = async (page: Page) =>
  (await page.context().cookies())
    .map((c) => `${c.name}=${c.value}`)
    .join('; ');

export const CHECKS: Record<string, Check> = {
  'signs in twice': async ({ browser, origin, kind }) => {
    const page = await openPage(browser, origin, kind);
    try {
      const email = await register(page, 'ada');
      for (const typed of [undefined, email]) {
        await signIn(page, typed);
        must((await whoami(page)) === email, 'not signed in as the owner');
        await post(page, '/logout');
      }
    } finally {
      await page.context().close();
    }
  },

  // #region replay
  'a replayed sign-in is refused': async ({ browser, origin, kind }) => {
    const page = await openPage(browser, origin, kind);
    try {
      await register(page, 'ada');
      const json = await options(page, '/passkeys/login/options');
      const cookie = await cookies(page);
      const body = JSON.stringify(await sign(page, json));
      const send = () => opensSession(origin, body, { cookie, origin });
      must(Boolean(await send()), 'the first sign-in failed');
      must(!(await send()), 'the same request signed in again');
    } finally {
      await page.context().close();
    }
  },
  // #endregion replay

  'a sign-in made for another browser is refused': async (world) => {
    const { browser, origin, kind } = world;
    const page = await openPage(browser, origin, kind);
    const other = await openPage(browser, origin, kind);
    try {
      await register(page, 'ada');
      const signed = await sign(
        page,
        await options(page, '/passkeys/login/options'),
      );
      await options(other, '/passkeys/login/options');
      await post(other, '/passkeys/login/verify', signed);
      must(!(await whoami(other)), 'the other browser was signed in');
    } finally {
      await page.context().close();
      await other.context().close();
    }
  },

  // #region origin
  'a sign-in from another origin is refused': async (world) => {
    const { browser, origin, kind } = world;
    // Same host, another port: the browser allows the RP ID there.
    const evil = http.createServer((_req, res) => {
      res.setHeader('content-type', 'text/html').end('<p>evil');
    });
    await new Promise<void>((ok) => evil.listen(0, 'localhost', ok));
    const { port } = evil.address() as AddressInfo;
    const evilOrigin = `http://localhost:${port}`;
    const page = await openPage(browser, origin, kind);
    try {
      await register(page, 'ada');
      const json = await options(page, '/passkeys/login/options');
      const cookie = await cookies(page);
      await page.goto(evilOrigin);
      const body = JSON.stringify(await sign(page, json));
      const email = await opensSession(origin, body, {
        cookie,
        origin: evilOrigin,
      });
      must(!email, `a page on ${evilOrigin} signed in`);
    } finally {
      await page.context().close();
      evil.closeAllConnections();
      evil.close();
    }
  },
  // #endregion origin

  "nobody signs in to another user's account": async (world) => {
    const { browser, origin, kind } = world;
    const ada = await openPage(browser, origin, kind);
    const bob = await openPage(browser, origin, kind);
    try {
      const email = await register(ada, 'ada');
      await register(bob, 'bob');
      const json = await options(bob, '/passkeys/login/options', { email });
      // Bob drops Ada's passkeys from the list and signs with his own.
      const signed = await sign(bob, { ...json, allowCredentials: [] });
      await post(bob, '/passkeys/login/verify', signed);
      must((await whoami(bob)) !== email, "Bob is in Ada's account");
    } finally {
      await ada.context().close();
      await bob.context().close();
    }
  },

  'a device with no fingerprint or PIN signs in': async (world) => {
    const { browser, origin } = world;
    const page = await openPage(browser, origin, 'unverified');
    try {
      const email = await register(page, 'ada');
      await signIn(page, email);
      must((await whoami(page)) === email, 'not signed in as the owner');
    } finally {
      await page.context().close();
    }
  },
};
