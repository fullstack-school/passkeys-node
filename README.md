# passkeys-node

[![ci](https://github.com/fullstack-school/passkeys-node/actions/workflows/ci.yml/badge.svg)](https://github.com/fullstack-school/passkeys-node/actions/workflows/ci.yml) [![Node 24.7+](https://img.shields.io/badge/node-24.7%2B-2f6f4f)](https://nodejs.org) [![Article](https://img.shields.io/badge/article-fullstack.school-2f6f4f)](https://fullstack.school/how-to-implement-passkeys/) [![Open in Codespaces](https://img.shields.io/badge/open_in-Codespaces-24292f?logo=github&logoColor=white)](https://codespaces.new/fullstack-school/passkeys-node)

Passkey sign-in for an Express app with SimpleWebAuthn, tested in headless Chrome with a virtual passkey that counts and one that stays at 0, against seven planted bugs.

```console
$ npm run bugs --silent
planted bug                             counting  synced  playwright
none                                    green     green   green
challenge can be used again             green     red     green
challenge taken from the request        red       red     red
origin taken from the request           red       red     red
user taken from the email               red       red     red
counter must go up                      green     red     green
verification required, never asked for  red       red     green
RP ID of another domain                 red       red     green
caught                                  5/7       7/7     3/7
```

## What it shows

The article is [How to implement passkeys in Node.js and test them in CI](https://fullstack.school/how-to-implement-passkeys/).

- Leave a sign-in challenge usable twice, and a replay test on Chrome's default virtual passkey still passes: SimpleWebAuthn's counter check refuses the second request. On a passkey that reports 0, as synced ones do, the same request signs in again.
- Playwright's `context.credentials` counts up too, always reports the user as verified, and signs for an RP ID Chrome refuses with a `SecurityError`.
- Six Claude Code runs all wrote a server that passes every check here. Three were asked for tests too: with a reusable sign-in challenge planted in their own server, two of the three suites stay green, and with a counter that must go up, all three do ([`agent-runs/`](agent-runs)).

## Run it

Needs Node 24.7 or later and a recent Chrome or Chromium (set `CHROME` to the binary if it isn't in a usual place).

<!-- run -->
```console
$ npm test
…
ℹ fail 0
…
```

Measured on 27 December 2026 with Chromium 156.0.8078.149 (headless), Node 24.23.0, SimpleWebAuthn 14.2.1 and Playwright 1.66.1 on Linux 6.12.

`npm start` serves the app on http://localhost:3000, where a real passkey works too. `npm run bugs` prints the table above (add `-- --why` for the check that failed), `npm run agent-runs` attacks the six agent-written servers on port 3000, and `npm run agent-suites` runs the tests three of them wrote.

## Use it in your project

Copy the two parts no library does for you. First, a challenge that's gone once it's read:

<!-- include: src/passkeys.ts#takeChallenge -->
```ts
/** Hands a challenge out once: reading it deletes it. */
function takeChallenge(req: Request, kind: 'register' | 'login') {
  return db
    .prepare(
      `DELETE FROM challenges
       WHERE id = ? AND kind = ? AND expires_at > ?
       RETURNING challenge, user_id`,
    )
    .get(String(req.cookies.ceremony), kind, Date.now()) as
    | Challenge
    | undefined;
}
```

Then `neverCount()` from [`src/authenticator.ts`](src/authenticator.ts), so your tests hold a passkey that behaves like a synced one.

## How it works

| File | What it does |
|---|---|
| [`src/passkeys.ts`](src/passkeys.ts) | The four endpoints: options and verify for registration, options and verify for sign-in |
| [`src/app.ts`](src/app.ts) | The app around them: password accounts, sessions and the tables, in `node:sqlite` |
| [`public/app.js`](public/app.js) | The browser side, with the browser's own JSON helpers and no library |
| [`src/authenticator.ts`](src/authenticator.ts) | Virtual passkeys: counting, synced, on a device with no PIN, and Playwright's |
| [`src/checks.ts`](src/checks.ts) | The six checks. Each takes a running app and a kind of passkey |
| [`src/bugs.ts`](src/bugs.ts) | The seven bugs, each one edit to `passkeys.ts` |
| [`src/agent-runs.ts`](src/agent-runs.ts), [`src/agent-suites.ts`](src/agent-suites.ts) | The checks against each agent-written server, and each agent's own tests against bugs planted in its server |
| [`agent-runs/`](agent-runs) | Six Claude Code runs: the prompts, the starter app and what each one wrote |

## What the tests prove

- `test/passkeys.test.ts`: the six checks pass with a counting and a synced passkey, and the buttons on the page work.
- `test/authenticators.test.ts`: Chrome's virtual passkey counts 1, 2, 3, Playwright's counts 0, 1, 2, and `signCount: -1` reports 0; Chrome refuses an RP ID of another domain and Playwright accepts it.
- `test/bugs.test.ts`: every cell of the table above, by the name of the check that fails.
- `test/agent-runs.test.ts`: the six agent-written servers pass every check, and the two bugs planted in runs 4 to 6 are real: a replay signs in, and a synced passkey is locked out.

## Limits

- Chrome only. Virtual authenticators test your server and your page, not Touch ID, Windows Hello or a phone.
- The synced passkey is Chrome's virtual one with its counter taken away. Chrome still reports 1 at registration, so the test writes 0 over it; with attestation `none` nothing signs that number.
- No account recovery, no list of passkeys and no way to remove one. A real app needs all three.
- The agent runs are six samples from one model on one day.

MIT licence. Questions and corrections: [open an issue](https://github.com/fullstack-school/passkeys-node/issues).
