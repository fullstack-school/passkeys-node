import crypto from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { Router } from 'express';

const rpName = 'Notes';
const CEREMONY_MS = 5 * 60 * 1000;
const LOGIN_COOKIE = 'passkey_login';

export function passkeyRoutes({ db, origin, requireUser, startSession }) {
  const rpID = new URL(origin).hostname;

  db.exec(`
    CREATE TABLE IF NOT EXISTS passkeys (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      public_key BLOB NOT NULL,
      counter INTEGER NOT NULL,
      transports TEXT NOT NULL,
      device_type TEXT NOT NULL,
      backed_up INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS passkeys_user_id ON passkeys(user_id);
    -- The random ID authenticators store for each user. It must stay the same across a user's passkeys.
    CREATE TABLE IF NOT EXISTS passkey_user_handles (
      user_id INTEGER PRIMARY KEY REFERENCES users(id),
      handle TEXT NOT NULL UNIQUE
    );
    -- owner is the cookie value of the browser that asked for the challenge.
    CREATE TABLE IF NOT EXISTS passkey_challenges (
      challenge TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      owner TEXT NOT NULL,
      user_id INTEGER REFERENCES users(id),
      expires_at INTEGER NOT NULL
    );
  `);

  function saveChallenge({ challenge, kind, owner, userId = null }) {
    db.prepare('DELETE FROM passkey_challenges WHERE expires_at <= ?').run(Date.now());
    db.prepare('INSERT INTO passkey_challenges (challenge, kind, owner, user_id, expires_at) VALUES (?, ?, ?, ?, ?)')
      .run(challenge, kind, owner, userId, Date.now() + CEREMONY_MS);
  }

  // Deletes the challenge as it reads it, so each one works once at most.
  function takeChallenge({ challenge, kind, owner }) {
    return db
      .prepare('DELETE FROM passkey_challenges WHERE challenge = ? AND kind = ? AND owner = ? AND expires_at > ? RETURNING user_id')
      .get(challenge, kind, owner, Date.now());
  }

  function userHandle(userId) {
    db.prepare('INSERT OR IGNORE INTO passkey_user_handles (user_id, handle) VALUES (?, ?)')
      .run(userId, crypto.randomBytes(32).toString('base64url'));
    return db.prepare('SELECT handle FROM passkey_user_handles WHERE user_id = ?').get(userId).handle;
  }

  function credentialDescriptors(userId) {
    return db
      .prepare('SELECT id, transports FROM passkeys WHERE user_id = ?')
      .all(userId)
      .map(({ id, transports }) => ({ id, transports: JSON.parse(transports) }));
  }

  const router = Router();

  router.post('/register/options', requireUser, async (req, res) => {
    const options = await generateRegistrationOptions({
      rpName,
      rpID,
      userID: new Uint8Array(Buffer.from(userHandle(req.user.id), 'base64url')),
      userName: req.user.email,
      userDisplayName: req.user.email,
      timeout: CEREMONY_MS,
      excludeCredentials: credentialDescriptors(req.user.id),
      // A discoverable passkey is what makes sign-in without an email possible. User verification
      // is required because the passkey is the only thing the user signs in with.
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    saveChallenge({ challenge: options.challenge, kind: 'register', owner: req.cookies.sid, userId: req.user.id });
    res.json(options);
  });

  router.post('/register/verify', requireUser, async (req, res) => {
    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: req.body,
        expectedChallenge: (challenge) =>
          takeChallenge({ challenge, kind: 'register', owner: req.cookies.sid })?.user_id === req.user.id,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true,
      });
    } catch (error) {
      console.warn('Passkey registration rejected:', error.message);
    }
    if (!verification?.verified) return res.status(400).json({ error: 'Could not add this passkey' });

    const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
    const { changes } = db
      .prepare(`INSERT INTO passkeys (id, user_id, public_key, counter, transports, device_type, backed_up, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`)
      .run(
        credential.id,
        req.user.id,
        credential.publicKey,
        credential.counter,
        JSON.stringify(credential.transports ?? []),
        credentialDeviceType,
        Number(credentialBackedUp),
        Date.now(),
      );
    if (!changes) return res.status(409).json({ error: 'This passkey is already registered' });
    res.status(201).json({ verified: true });
  });

  router.post('/login/options', async (req, res) => {
    const { email } = req.body ?? {};
    if (email !== undefined && typeof email !== 'string') {
      return res.status(400).json({ error: 'Email must be a string' });
    }
    const user = email && db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    const allowCredentials = user ? credentialDescriptors(user.id) : [];
    const limited = allowCredentials.length > 0;

    // An email without passkeys gets the same answer as no email: the browser offers any passkey it has.
    const options = await generateAuthenticationOptions({
      rpID,
      allowCredentials,
      timeout: CEREMONY_MS,
      userVerification: 'required',
    });

    // Keep an existing cookie so that sign-ins open in two tabs don't break each other.
    const existing = req.cookies[LOGIN_COOKIE];
    const owner = typeof existing === 'string' && existing ? existing : crypto.randomBytes(32).toString('base64url');
    saveChallenge({ challenge: options.challenge, kind: 'login', owner, userId: limited ? user.id : null });
    res.cookie(LOGIN_COOKIE, owner, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production',
      path: '/passkeys/login',
      maxAge: CEREMONY_MS,
    });
    res.json(options);
  });

  router.post('/login/verify', async (req, res) => {
    const passkey = db
      .prepare(`SELECT p.*, u.email, h.handle FROM passkeys p
        JOIN users u ON u.id = p.user_id
        JOIN passkey_user_handles h ON h.user_id = p.user_id
        WHERE p.id = ?`)
      .get(String(req.body?.id));
    let verification;
    try {
      if (!passkey) throw new Error('unknown passkey');
      const handle = req.body.response?.userHandle;
      if (handle && handle !== passkey.handle) throw new Error('user handle does not match the passkey');
      verification = await verifyAuthenticationResponse({
        response: req.body,
        expectedChallenge: (challenge) => {
          const saved = takeChallenge({ challenge, kind: 'login', owner: String(req.cookies[LOGIN_COOKIE]) });
          // When the options were limited to one user's passkeys, only those will do.
          return Boolean(saved) && (saved.user_id === null || saved.user_id === passkey.user_id);
        },
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true,
        credential: {
          id: passkey.id,
          publicKey: passkey.public_key,
          counter: passkey.counter,
          transports: JSON.parse(passkey.transports),
        },
      });
    } catch (error) {
      console.warn('Passkey sign-in rejected:', error.message);
    }
    if (!verification?.verified) return res.status(401).json({ error: 'Could not sign in with this passkey' });

    const { newCounter, credentialBackedUp } = verification.authenticationInfo;
    db.prepare('UPDATE passkeys SET counter = ?, backed_up = ? WHERE id = ?')
      .run(newCounter, Number(credentialBackedUp), passkey.id);
    startSession(res, passkey.user_id);
    res.json({ verified: true, email: passkey.email });
  });

  return router;
}
