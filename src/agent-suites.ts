import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { pool } from './bug-table.ts';

type Edit = { file: string; find: string; replace: string };

/** Two of the bugs, planted in the servers of the runs that wrote tests. */
export const PLANTS: Record<number, Record<'reuse' | 'strict', Edit>> = {
  4: {
    reuse: {
      file: 'server.js',
      find: `'DELETE FROM passkey_challenges WHERE challenge = ? AND purpose = ? AND expires_at > ? RETURNING challenge, user_id'`,
      replace: `purpose === 'login' ? 'SELECT challenge, user_id FROM passkey_challenges WHERE challenge = ? AND purpose = ? AND expires_at > ?' : 'DELETE FROM passkey_challenges WHERE challenge = ? AND purpose = ? AND expires_at > ? RETURNING challenge, user_id'`,
    },
    strict: {
      file: 'server.js',
      find: `newCounter, credentialBackedUp } = result.authenticationInfo;`,
      replace: `newCounter, credentialBackedUp } = result.authenticationInfo;
  if (newCounter <= passkey.counter) return res.status(401).json({ error: 'Cloned passkey' });`,
    },
  },
  5: {
    reuse: {
      file: 'passkeys.js',
      find: `'DELETE FROM passkey_challenges WHERE challenge = ? AND type = ? AND owner = ? AND expires_at > ? RETURNING *'`,
      replace: `type === 'login' ? 'SELECT * FROM passkey_challenges WHERE challenge = ? AND type = ? AND owner = ? AND expires_at > ?' : 'DELETE FROM passkey_challenges WHERE challenge = ? AND type = ? AND owner = ? AND expires_at > ? RETURNING *'`,
    },
    strict: {
      file: 'passkeys.js',
      find: `newCounter, credentialBackedUp } = verification.authenticationInfo;`,
      replace: `newCounter, credentialBackedUp } = verification.authenticationInfo;
    if (newCounter <= passkey.counter) return res.status(401).json({ error: 'Cloned passkey' });`,
    },
  },
  6: {
    reuse: {
      file: 'passkeys.js',
      find: `'DELETE FROM passkey_challenges WHERE challenge = ? AND kind = ? AND owner = ? AND expires_at > ? RETURNING user_id'`,
      replace: `kind === 'login' ? 'SELECT user_id FROM passkey_challenges WHERE challenge = ? AND kind = ? AND owner = ? AND expires_at > ?' : 'DELETE FROM passkey_challenges WHERE challenge = ? AND kind = ? AND owner = ? AND expires_at > ? RETURNING user_id'`,
    },
    strict: {
      file: 'passkeys.js',
      find: `newCounter, credentialBackedUp } = verification.authenticationInfo;`,
      replace: `newCounter, credentialBackedUp } = verification.authenticationInfo;
    if (newCounter <= passkey.counter) return res.status(401).json({ error: 'Cloned passkey' });`,
    },
  },
};

/** Copies a run next to the original, plants the bug, and cleans up. */
export async function withCopy<T>(
  n: number,
  edit: Edit | undefined,
  use: (copy: URL) => Promise<T>,
) {
  const run = new URL(`../agent-runs/run-${n}/`, import.meta.url);
  const id = crypto.randomUUID();
  const copy = new URL(`../agent-runs/.copy-${id}/`, import.meta.url);
  fs.cpSync(run, copy, { recursive: true });
  try {
    if (edit) {
      const file = new URL(edit.file, copy);
      const source = fs.readFileSync(file, 'utf8');
      if (source.split(edit.find).length !== 2)
        throw new Error(`run ${n}: the edit doesn't match exactly once`);
      fs.writeFileSync(
        file,
        source.replace(edit.find, () => edit.replace),
      );
    }
    return await use(copy);
  } finally {
    fs.rmSync(copy, { recursive: true });
  }
}

/** Runs the agent's own tests on a copy of its app; returns the failures. */
export function runSuite(n: number, edit?: Edit) {
  return withCopy(n, edit, async (copy) => {
    const { NODE_TEST_CONTEXT: _, ...env } = process.env;
    const child = spawn(process.execPath, ['--test', '--test-reporter=tap'], {
      cwd: copy,
      env,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    let tap = '';
    for await (const chunk of child.stdout) tap += chunk;
    const count = (word: string) =>
      Number(tap.match(new RegExp(`^# ${word} (\\d+)`, 'm'))?.[1]);
    const failed = [...tap.matchAll(/^\s*not ok \d+ - (.+)$/gm)]
      .map((m) => m[1] ?? '')
      .filter((name) => !name.endsWith('.test.js'));
    return { tests: count('tests'), pass: count('pass'), failed };
  });
}

if (import.meta.main) {
  const jobs = Object.entries(PLANTS).flatMap(([n, edits]) =>
    [
      ['as written', undefined] as const,
      ['sign-in challenge reusable', edits.reuse] as const,
      ['counter must go up', edits.strict] as const,
    ].map(([label, edit]) => async () => ({
      n,
      label,
      ...(await runSuite(Number(n), edit)),
    })),
  );
  console.log("run  planted bug                  the agent's own tests");
  for (const r of await pool(jobs, 3)) {
    console.log(
      `${r.n}    ${r.label.padEnd(29)}${r.pass} of ${r.tests} pass`,
    );
    for (const name of r.failed) console.log(`       ✖ ${name}`);
  }
}
