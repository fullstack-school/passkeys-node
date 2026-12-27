import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import type { Browser } from 'playwright-core';
import { launch } from '../src/authenticator.ts';
import { failures, KINDS } from '../src/bug-table.ts';
import { BUGS, plant } from '../src/bugs.ts';

let browser: Browser;
before(async () => {
  browser = await launch();
});
after(() => browser.close());

const REPLAY = 'a replayed sign-in is refused';
const OTHER = 'a sign-in made for another browser is refused';
const ORIGIN = 'a sign-in from another origin is refused';
const OWNER = "nobody signs in to another user's account";
const NO_PIN = 'a device with no fingerprint or PIN signs in';
const TWICE = 'signs in twice';

/** The checks each bug fails, with each kind of passkey. */
const EXPECTED: Record<string, Record<string, string[]>> = {
  'challenge can be used again': { synced: [REPLAY] },
  'challenge taken from the request': {
    counting: [OTHER],
    synced: [OTHER],
    playwright: [OTHER],
  },
  'origin taken from the request': {
    counting: [ORIGIN],
    synced: [ORIGIN],
    playwright: [ORIGIN],
  },
  'user taken from the email': {
    counting: [OWNER],
    synced: [OWNER],
    playwright: [OWNER],
  },
  'counter must go up': { synced: [TWICE, REPLAY] },
  'verification required, never asked for': {
    counting: [NO_PIN],
    synced: [NO_PIN],
  },
  'RP ID of another domain': {
    counting: [TWICE, REPLAY, OTHER, ORIGIN, OWNER, NO_PIN],
    synced: [TWICE, REPLAY, OTHER, ORIGIN, OWNER, NO_PIN],
  },
};

test('every bug is listed', () => {
  assert.deepEqual(Object.keys(EXPECTED), Object.keys(BUGS));
});

// Each run has its own server and browser profiles, so four at a time is safe.
describe('planted bugs', { concurrency: 4 }, () => {
  for (const [name, expected] of Object.entries(EXPECTED)) {
    for (const kind of KINDS) {
      const checks = expected[kind] ?? [];
      test(`${name}, ${kind}: ${checks.length ? 'red' : 'green'}`, async () => {
        const failed = await failures(browser, kind, await plant(name));
        assert.deepEqual(Object.keys(failed), checks);
      });
    }
  }
});
