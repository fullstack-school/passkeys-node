import { spawn } from 'node:child_process';
import { once } from 'node:events';
import type { Browser } from 'playwright-core';
import { launch, openPage } from './authenticator.ts';
import { CHECKS, post } from './checks.ts';

export const RUNS = [1, 2, 3, 4, 5, 6];
/** The prompt gave the agents http://localhost:3000, and some check for it. */
export const ORIGIN = 'http://localhost:3000';

/** Starts one run's server as it was written, with an empty database. */
export async function startRun(dir: URL) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: dir,
    env: { ...process.env, PORT: '3000', DB_PATH: ':memory:' },
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  const started = await Promise.race([
    once(child.stdout, 'data').then(() => true),
    once(child, 'exit').then(() => false),
  ]);
  if (!started) throw new Error(`${dir} didn't start: is 3000 in use?`);
  return async () => {
    const gone = once(child, 'exit');
    child.kill();
    await gone;
  };
}

/** The checks one run fails, holding a counting or a synced passkey. */
export async function checkRun(browser: Browser, n: number) {
  const stop = await startRun(
    new URL(`../agent-runs/run-${n}/`, import.meta.url),
  );
  try {
    const page = await openPage(browser, ORIGIN, 'counting');
    const { text } = await post(page, '/passkeys/login/options');
    await page.context().close();
    const { userVerification } = JSON.parse(text);
    const failed: string[] = [];
    for (const kind of ['counting', 'synced'] as const) {
      for (const [name, check] of Object.entries(CHECKS)) {
        // Asking for verification and then requiring it is a choice, not a bug.
        if (userVerification === 'required' && name.includes('or PIN'))
          continue;
        await check({ browser, origin: ORIGIN, kind }).catch(
          (error: Error) => {
            failed.push(`${kind}: ${name}: ${error.message.split('\n')[0]}`);
          },
        );
      }
    }
    return { userVerification: userVerification as string, failed };
  } finally {
    await stop();
  }
}

if (import.meta.main) {
  const browser = await launch();
  console.log('run  verification  checks failed');
  for (const n of RUNS) {
    const { userVerification, failed } = await checkRun(browser, n);
    console.log(
      `${n}    ${userVerification.padEnd(14)}${failed.length || 'none'}`,
    );
    for (const line of failed) console.log(`     ${line}`);
  }
  await browser.close();
}
