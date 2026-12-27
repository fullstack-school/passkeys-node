import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  type Browser,
  type BrowserContext,
  chromium,
  type Page,
} from 'playwright-core';

/**
 * counting: Chrome's virtual authenticator as it comes, 1, 2, 3…
 * synced: the same one, reporting 0 every time.
 * unverified: a device with no fingerprint, face or PIN set up.
 * playwright: Playwright's own `context.credentials`.
 */
export type Kind = 'counting' | 'synced' | 'unverified' | 'playwright';

export function launch(): Promise<Browser> {
  const found = [
    process.env.CHROME,
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ].find((path) => path && fs.existsSync(path));
  if (!found) throw new Error('No Chrome found: set CHROME to its path');
  return chromium.launch({
    executablePath: found,
    args: [
      '--no-sandbox',
      // For an RP ID on another domain Chrome asks that domain for permission; keep that off the network.
      '--host-resolver-rules=MAP *.example.com ~NOTFOUND',
    ],
  });
}

// #region virtualPasskey
/** Gives the page a virtual authenticator, Chrome's own. */
export async function addAuthenticator(
  context: BrowserContext,
  page: Page,
  kind: 'counting' | 'synced' | 'unverified',
) {
  const chrome = await context.newCDPSession(page);
  await chrome.send('WebAuthn.enable');
  const { authenticatorId } = await chrome.send(
    'WebAuthn.addVirtualAuthenticator',
    {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: kind !== 'unverified',
        isUserVerified: kind !== 'unverified',
        defaultBackupEligibility: kind === 'synced',
        defaultBackupState: kind === 'synced',
      },
    },
  );
  if (kind === 'synced') await neverCount(chrome, authenticatorId, page);
}
// #endregion virtualPasskey

type Session = Awaited<ReturnType<BrowserContext['newCDPSession']>>;

// #region neverCount
/** Makes every passkey report a counter of 0, the way a synced one does. */
async function neverCount(
  chrome: Session,
  authenticatorId: string,
  page: Page,
) {
  await page.route('**/passkeys/register/verify', async (route) => {
    // Sign-in: -1 takes the counter away, so each one reports 0.
    const { credentials } = await chrome.send('WebAuthn.getCredentials', {
      authenticatorId,
    });
    for (const { credentialId } of credentials) {
      await chrome.send('WebAuthn.setCredentialProperties', {
        authenticatorId,
        credentialId,
        signCount: -1,
      } as never);
    }
    // Registration: Chrome has already reported 1. With attestation "none"
    // nothing signs that number, so the test can write 0 over it.
    const body = route.request().postDataJSON();
    const bytes = Buffer.from(body.response.attestationObject, 'base64url');
    const rpIdHash = crypto.hash('sha256', 'localhost', 'buffer');
    bytes.writeUInt32BE(0, bytes.indexOf(rpIdHash) + 33);
    body.response.attestationObject = bytes.toString('base64url');
    await route.continue({ postData: JSON.stringify(body) });
  });
}
// #endregion neverCount

/** A fresh browser profile on the app's page, with one kind of passkey. */
export async function openPage(browser: Browser, origin: string, kind: Kind) {
  const context = await browser.newContext();
  const page = await context.newPage();
  if (kind === 'playwright') await context.credentials.install();
  else await addAuthenticator(context, page, kind);
  await page.goto(origin);
  return page;
}
