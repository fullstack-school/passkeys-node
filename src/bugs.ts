import fs from 'node:fs';
import type { Passkeys } from './server.ts';

/** Each bug is one edit to passkeys.ts, so the diff is the bug. */
export const BUGS: Record<string, { find: string; replace: string }> = {
  'challenge can be used again': {
    find: `DELETE FROM challenges
         WHERE id = ? AND kind = ? AND expires_at > ?
         RETURNING challenge, user_id`,
    replace: `SELECT challenge, user_id FROM challenges
         WHERE id = ? AND kind = ? AND expires_at > ?`,
  },
  'challenge taken from the request': {
    find: `      expectedChallenge: saved.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {`,
    replace: `      expectedChallenge: () => true,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {`,
  },
  'origin taken from the request': {
    find: `      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {`,
    replace: `      expectedOrigin: String(req.headers.origin),
      expectedRPID: rpID,
      credential: {`,
  },
  'user taken from the email': {
    find: `    if (saved.user_id !== null && saved.user_id !== passkey.user_id) {
      return res.status(401).json({ error: 'sign-in failed' });
    }`,
    replace: `    if (saved.user_id !== null) passkey.user_id = saved.user_id;`,
  },
  'counter must go up': {
    find: `    const { newCounter } = result.authenticationInfo;
`,
    replace: `    const { newCounter } = result.authenticationInfo;
    if (newCounter <= passkey.counter) {
      return res.status(401).json({ error: 'cloned passkey' });
    }
`,
  },
  'verification required, never asked for': {
    find: `        counter: passkey.counter,
      },
      requireUserVerification: false,`,
    replace: `        counter: passkey.counter,
      },`,
  },
  'RP ID of another domain': {
    find: `const rpID = new URL(origin).hostname;`,
    replace: `const rpID = 'notes.example.com';`,
  },
};

/** Loads passkeys.ts with one bug planted. */
export async function plant(name: string): Promise<Passkeys> {
  const { find, replace } = BUGS[name] ?? {};
  const file = new URL('./passkeys.ts', import.meta.url);
  const source = fs.readFileSync(file, 'utf8');
  if (!find || replace === undefined || source.split(find).length !== 2) {
    throw new Error(`"${name}" doesn't match passkeys.ts exactly once`);
  }
  const copy = new URL(`./.bug-${crypto.randomUUID()}.ts`, import.meta.url);
  fs.writeFileSync(
    copy,
    source.replace(find, () => replace),
  );
  try {
    return (await import(copy.href)).passkeys;
  } finally {
    fs.rmSync(copy);
  }
}
