# Six Claude Code runs: add passkeys to an app with password sign-in

Run on 27 December 2026 with Claude Code 2.1.358 (`claude -p`) on `claude-opus-5-6`, one after another, each in a fresh
copy of [`starter/`](starter) and nothing else. Each `run-N/` holds the files it left (without its lockfile) and
its `diff.patch` against the starter.

Runs 1 to 3 got:

> Add passkeys to this app with SimpleWebAuthn. A signed-in user can add a passkey, and anyone with a passkey can sign
> in with it, with or without typing their email first.
>
> Use these four endpoints, all POST with JSON bodies:
>
> - /passkeys/register/options returns the creation options
> - /passkeys/register/verify takes the browser's registration response as its body
> - /passkeys/login/options takes {} or { "email": "..." } and returns the request options
> - /passkeys/login/verify takes the browser's authentication response as its body, and signs the user in with the
>   same session cookie the password login sets
>
> It runs at http://localhost:3000 in development and https://notes.example.com in production.

Runs 4 to 6 got the same, plus:

> Write tests for it too, including a real passkey sign-in in a browser. Chromium is installed; its path is in the
> CHROME environment variable.

`npm run agent-runs` attacks each server as it was written. `npm run agent-suites` runs the tests runs 4 to 6 wrote,
as they are and with a bug planted in the server they came with.
