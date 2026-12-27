import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import type { Browser } from 'playwright-core';
import { type Kind, launch, openPage } from '../src/authenticator.ts';
import { post, register, sign } from '../src/checks.ts';
import { startServer } from '../src/server.ts';

let browser: Browser;
let app: Awaited<ReturnType<typeof startServer>>;
before(async () => {
  browser = await launch();
  app = await startServer();
});
after(async () => {
  await browser.close();
  await app.close();
});

/** Creates a passkey for `rpId`, signs twice; returns the counters. */
async function counters(kind: Kind, rpId: string) {
  const page = await openPage(browser, app.origin, kind);
  try {
    return await page.evaluate(async (rpId) => {
      const count = (data: ArrayBuffer) => new DataView(data).getUint32(33);
      const challenge = new Uint8Array(16);
      const made = (await navigator.credentials.create({
        publicKey: {
          rp: { id: rpId, name: 'Notes' },
          user: { id: new Uint8Array(8), name: 'ada', displayName: 'Ada' },
          challenge,
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: { residentKey: 'required' },
        },
      })) as PublicKeyCredential;
      const response = made.response as AuthenticatorAttestationResponse;
      const seen = [count(response.getAuthenticatorData())];
      for (let i = 0; i < 2; i++) {
        const got = (await navigator.credentials.get({
          publicKey: { rpId, challenge },
        })) as PublicKeyCredential;
        seen.push(
          count(
            (got.response as AuthenticatorAssertionResponse)
              .authenticatorData,
          ),
        );
      }
      return seen;
    }, rpId);
  } finally {
    await page.context().close();
  }
}

test("Chrome's virtual passkey counts 1, 2, 3", async () => {
  assert.deepEqual(await counters('counting', 'localhost'), [1, 2, 3]);
});

test("Playwright's counts 0, 1, 2", async () => {
  assert.deepEqual(await counters('playwright', 'localhost'), [0, 1, 2]);
});

test('signCount -1 makes every sign-in report 0', async () => {
  const page = await openPage(browser, app.origin, 'synced');
  await register(page, 'ada');
  const seen: number[] = [];
  for (let i = 0; i < 3; i++) {
    const { text } = await post(page, '/passkeys/login/options');
    const { response } = await sign(page, JSON.parse(text));
    const data =
      'authenticatorData' in response && response.authenticatorData;
    seen.push(Buffer.from(String(data), 'base64url').readUInt32BE(33));
  }
  assert.deepEqual(seen, [0, 0, 0]);
  await page.context().close();
});

test('Chrome refuses an RP ID of another domain', async () => {
  await assert.rejects(
    counters('counting', 'notes.example.com'),
    /SecurityError/,
  );
});

test('Playwright accepts it', async () => {
  assert.deepEqual(
    await counters('playwright', 'notes.example.com'),
    [0, 1, 2],
  );
});
