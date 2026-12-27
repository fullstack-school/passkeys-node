import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Browser } from 'playwright-core';
import { launch } from '../src/authenticator.ts';
import { CHECKS } from '../src/checks.ts';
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

// #region suite
for (const kind of ['counting', 'synced'] as const) {
  describe(`with a ${kind} passkey`, () => {
    for (const [name, check] of Object.entries(CHECKS)) {
      test(name, () => check({ browser, origin: app.origin, kind }));
    }
  });
}
// #endregion suite

test('the buttons on the page work', async () => {
  const { openPage } = await import('../src/authenticator.ts');
  const page = await openPage(browser, app.origin, 'synced');
  await page.fill('[name=email]', 'grace@example.com');
  await page.fill('[name=password]', 'correct horse battery');
  await page.click('text=Sign up');
  await page.getByText('Signed in as grace@example.com').waitFor();
  const added = page.waitForResponse('**/passkeys/register/verify');
  await page.click('#add');
  assert.equal((await added).status(), 200);
  await page.click('#logout');
  await page.getByText('Not signed in').waitFor();
  await page.click('#passkey');
  await page.getByText('Signed in as grace@example.com').waitFor();
  await page.context().close();
});
