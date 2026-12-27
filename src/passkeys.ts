import crypto from 'node:crypto';
import {
  type AuthenticatorTransport,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { type Request, type Response, Router } from 'express';
import type { Accounts } from './app.ts';

type Challenge = { challenge: string; user_id: number | null };
type Passkey = {
  id: string;
  user_id: number;
  public_key: Uint8Array<ArrayBuffer>;
  counter: number;
  transports: string;
};

export function passkeys({ db, origin, userFor, startSession }: Accounts) {
  const router = Router();
  const rpID = new URL(origin).hostname;

  /** Remembers a challenge for this browser, for five minutes. */
  function saveChallenge(
    res: Response,
    kind: 'register' | 'login',
    challenge: string,
    userId: number | null,
  ) {
    const id = crypto.randomBytes(32).toString('base64url');
    db.prepare('INSERT INTO challenges VALUES (?, ?, ?, ?, ?)').run(
      id,
      kind,
      challenge,
      userId,
      Date.now() + 5 * 60_000,
    );
    res.cookie('ceremony', id, {
      httpOnly: true,
      sameSite: 'strict',
      secure: origin.startsWith('https:'),
    });
  }

  // #region takeChallenge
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
  // #endregion takeChallenge

  const passkeysOf = (userId: number) =>
    (
      db
        .prepare('SELECT * FROM passkeys WHERE user_id = ?')
        .all(userId) as Passkey[]
    ).map((p) => ({
      id: p.id,
      transports: JSON.parse(p.transports) as AuthenticatorTransport[],
    }));

  // #region register
  router.post('/register/options', async (req, res) => {
    const user = userFor(req.cookies.sid);
    if (!user) return res.status(401).json({ error: 'not signed in' });
    const row = db
      .prepare('SELECT webauthn_id FROM users WHERE id = ?')
      .get(user.id) as { webauthn_id: Uint8Array<ArrayBuffer> };
    const options = await generateRegistrationOptions({
      rpName: 'Notes',
      rpID,
      userID: row.webauthn_id,
      userName: user.email,
      excludeCredentials: passkeysOf(user.id),
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: 'preferred',
      },
    });
    saveChallenge(res, 'register', options.challenge, user.id);
    res.json(options);
  });

  router.post('/register/verify', async (req, res) => {
    const user = userFor(req.cookies.sid);
    const saved = takeChallenge(req, 'register');
    if (!user || saved?.user_id !== user.id) {
      return res.status(401).json({ error: 'start again' });
    }
    const result = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: saved.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: false,
    }).catch(() => undefined);
    if (!result?.verified) {
      return res.status(400).json({ error: 'passkey not verified' });
    }
    const { credential } = result.registrationInfo;
    db.prepare('INSERT INTO passkeys VALUES (?, ?, ?, ?, ?)').run(
      credential.id,
      user.id,
      credential.publicKey,
      credential.counter,
      JSON.stringify(credential.transports ?? []),
    );
    res.json({ ok: true });
  });
  // #endregion register

  // #region loginOptions
  router.post('/login/options', async (req, res) => {
    const email = req.body?.email;
    const user = email
      ? (db
          .prepare('SELECT id FROM users WHERE email = ?')
          .get(String(email)) as { id: number } | undefined)
      : undefined;
    const options = await generateAuthenticationOptions({
      rpID,
      allowCredentials: user ? passkeysOf(user.id) : [],
      userVerification: 'preferred',
    });
    saveChallenge(res, 'login', options.challenge, user?.id ?? null);
    res.json(options);
  });
  // #endregion loginOptions

  // #region loginVerify
  router.post('/login/verify', async (req, res) => {
    const saved = takeChallenge(req, 'login');
    const passkey = db
      .prepare('SELECT * FROM passkeys WHERE id = ?')
      .get(String(req.body?.id)) as Passkey | undefined;
    if (!saved || !passkey) {
      return res.status(401).json({ error: 'sign-in failed' });
    }
    if (saved.user_id !== null && saved.user_id !== passkey.user_id) {
      return res.status(401).json({ error: 'sign-in failed' });
    }
    const result = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: saved.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      credential: {
        id: passkey.id,
        publicKey: passkey.public_key,
        counter: passkey.counter,
      },
      requireUserVerification: false,
    }).catch(() => undefined);
    if (!result?.verified) {
      return res.status(401).json({ error: 'sign-in failed' });
    }
    const { newCounter } = result.authenticationInfo;
    db.prepare('UPDATE passkeys SET counter = ? WHERE id = ?').run(
      newCounter,
      passkey.id,
    );
    startSession(res, passkey.user_id);
    res.json({ ok: true });
  });
  // #endregion loginVerify

  return router;
}
