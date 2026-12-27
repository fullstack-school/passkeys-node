import crypto from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { decodeClientDataJSON } from '@simplewebauthn/server/helpers';
import express from 'express';

const CEREMONY_MS = 5 * 60 * 1000;
const LOGIN_COOKIE = 'passkey_login';

export function passkeyRoutes({ db, origin, secureCookies, requireUser, startSession }) {
  const rpID = new URL(origin).hostname;

  db.exec(`
    -- The random user handle that authenticators store alongside each passkey.
    CREATE TABLE IF NOT EXISTS passkey_users (
      user_id INTEGER PRIMARY KEY REFERENCES users(id),
      handle TEXT NOT NULL UNIQUE
    );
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
    -- owner is the session (register) or the login cookie (login) the challenge was issued to.
    CREATE TABLE IF NOT EXISTS passkey_challenges (
      challenge TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      owner TEXT NOT NULL,
      email TEXT,
      expires_at INTEGER NOT NULL
    );
  `);

  function saveChallenge({ challenge, type, owner, email = null }) {
    db.prepare('DELETE FROM passkey_challenges WHERE expires_at <= ?').run(Date.now());
    db.prepare('INSERT INTO passkey_challenges (challenge, type, owner, email, expires_at) VALUES (?, ?, ?, ?, ?)').run(
      challenge,
      type,
      owner,
      email,
      Date.now() + CEREMONY_MS,
    );
  }

  // Finds the challenge a response answers and deletes it, so each one gets a single attempt.
  function takeChallenge({ response, type, owner }) {
    let challenge;
    try {
      ({ challenge } = decodeClientDataJSON(response.response.clientDataJSON));
    } catch {
      return undefined;
    }
    if (typeof challenge !== 'string' || typeof owner !== 'string') return undefined;
    return db
      .prepare('DELETE FROM passkey_challenges WHERE challenge = ? AND type = ? AND owner = ? AND expires_at > ? RETURNING *')
      .get(challenge, type, owner, Date.now());
  }

  function userHandle(userId) {
    db.prepare('INSERT OR IGNORE INTO passkey_users (user_id, handle) VALUES (?, ?)').run(
      userId,
      crypto.randomBytes(32).toString('base64url'),
    );
    return db.prepare('SELECT handle FROM passkey_users WHERE user_id = ?').get(userId).handle;
  }

  function descriptors(email) {
    return db
      .prepare('SELECT p.id, p.transports FROM passkeys p JOIN users u ON u.id = p.user_id WHERE u.email = ?')
      .all(email)
      .map(({ id, transports }) => ({ id, transports: JSON.parse(transports) }));
  }

  const router = express.Router();

  router.post('/register/options', requireUser, async (req, res) => {
    const options = await generateRegistrationOptions({
      rpName: 'Notes',
      rpID,
      userID: new Uint8Array(Buffer.from(userHandle(req.user.id), 'base64url')),
      userName: req.user.email,
      userDisplayName: req.user.email,
      timeout: CEREMONY_MS,
      excludeCredentials: descriptors(req.user.email),
      // Discoverable, so it works without an email; user-verified, because it replaces the password.
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    saveChallenge({ challenge: options.challenge, type: 'register', owner: req.cookies.sid });
    res.json(options);
  });

  router.post('/register/verify', requireUser, async (req, res) => {
    const fail = () => res.status(400).json({ error: 'Could not verify this passkey. Please try again.' });
    const saved = takeChallenge({ response: req.body, type: 'register', owner: req.cookies.sid });
    if (!saved) return fail();

    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: req.body,
        expectedChallenge: saved.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true,
      });
    } catch (error) {
      console.warn('Passkey registration rejected:', error.message);
      return fail();
    }
    if (!verification.verified) return fail();

    const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
    const { changes } = db
      .prepare(
        `INSERT INTO passkeys (id, user_id, public_key, counter, transports, device_type, backed_up, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
      )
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
    const email = req.body?.email;
    if (email !== undefined && (typeof email !== 'string' || !email)) {
      return res.status(400).json({ error: 'Email must be a non-empty string' });
    }
    const options = await generateAuthenticationOptions({
      rpID,
      timeout: CEREMONY_MS,
      userVerification: 'required',
      allowCredentials: email === undefined ? [] : descriptors(email),
    });
    // Reusing the cookie lets sign-ins in two tabs run side by side.
    const owner = req.cookies[LOGIN_COOKIE] || crypto.randomBytes(32).toString('base64url');
    saveChallenge({ challenge: options.challenge, type: 'login', owner: String(owner), email });
    res.cookie(LOGIN_COOKIE, owner, {
      httpOnly: true,
      sameSite: 'strict',
      secure: secureCookies,
      path: '/passkeys/login',
      maxAge: CEREMONY_MS,
    });
    res.json(options);
  });

  router.post('/login/verify', async (req, res) => {
    const fail = () => res.status(401).json({ error: 'Could not sign in with this passkey' });
    const saved = takeChallenge({ response: req.body, type: 'login', owner: req.cookies[LOGIN_COOKIE] });
    if (!saved || typeof req.body.id !== 'string') return fail();

    const passkey = db
      .prepare(
        `SELECT p.*, u.email, h.handle FROM passkeys p
         JOIN users u ON u.id = p.user_id
         JOIN passkey_users h ON h.user_id = p.user_id
         WHERE p.id = ?`,
      )
      .get(req.body.id);
    if (!passkey) return fail();

    // With an email, the passkey must be that account's. Without one, the authenticator must name the account.
    if (saved.email !== null && saved.email !== passkey.email) return fail();
    const handle = req.body.response.userHandle;
    if (handle ? handle !== passkey.handle : saved.email === null) return fail();

    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response: req.body,
        expectedChallenge: saved.challenge,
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
      return fail();
    }
    if (!verification.verified) return fail();

    const { newCounter, credentialBackedUp } = verification.authenticationInfo;
    db.prepare('UPDATE passkeys SET counter = ?, backed_up = ? WHERE id = ?').run(
      newCounter,
      Number(credentialBackedUp),
      passkey.id,
    );
    startSession(res, passkey.user_id);
    res.json({ verified: true, email: passkey.email });
  });

  return router;
}
