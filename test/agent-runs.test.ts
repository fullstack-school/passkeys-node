import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import type { Browser } from 'playwright-core';
import { checkRun, ORIGIN, RUNS, startRun } from '../src/agent-runs.ts';
import { PLANTS, withCopy } from '../src/agent-suites.ts';
import { type Kind, launch } from '../src/authenticator.ts';
import { CHECKS } from '../src/checks.ts';

let browser: Browser;
before(async () => {
  browser = await launch();
});
after(() => browser.close());

for (const n of RUNS) {
  test(`run ${n} passes every check and requires verification`, async () => {
    assert.deepEqual(await checkRun(browser, n), {
      userVerification: 'required',
      failed: [],
    });
  });
}

/** True when the check passes on a run's server with a bug planted. */
const holds = (
  n: number,
  bug: 'reuse' | 'strict',
  name: string,
  kind: Kind,
) =>
  withCopy(n, PLANTS[n]?.[bug], async (copy) => {
    const stop = await startRun(copy);
    try {
      await CHECKS[name]?.({ browser, origin: ORIGIN, kind });
      return true;
    } catch {
      return false;
    } finally {
      await stop();
    }
  });

for (const n of Object.keys(PLANTS).map(Number)) {
  test(`run ${n}: both planted bugs are real for a synced passkey`, async () => {
    const replay = 'a replayed sign-in is refused';
    assert.equal(await holds(n, 'reuse', replay, 'counting'), true);
    assert.equal(await holds(n, 'reuse', replay, 'synced'), false);
    const twice = 'signs in twice';
    assert.equal(await holds(n, 'strict', twice, 'counting'), true);
    assert.equal(await holds(n, 'strict', twice, 'synced'), false);
  });
}
