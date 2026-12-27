import crypto from 'node:crypto';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import cookieParser from 'cookie-parser';
import express from 'express';

const port = process.env.PORT ?? 3000;
const production = process.env.NODE_ENV === 'production';

// Passkeys are tied to rpID for good: changing it makes every existing passkey unusable.
const rpID = production ? 'notes.example.com' : 'localhost';
const origin = production ? 'https://notes.example.com' : `http://localhost:${port}`;

const db = new DatabaseSync(process.env.DB_PATH ?? 'app.db');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    expires_at INTEGER NOT NULL
  );
  -- The random ID authenticators store for a user, so that it reveals nothing about them.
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
  CREATE INDEX IF NOT EXISTS passkeys_user_id ON passkeys (user_id);
  -- user_id is NULL for a sign-in where we don't yet know who the user is.
  CREATE TABLE IF NOT EXISTS passkey_challenges (
    challenge TEXT PRIMARY KEY,
    purpose TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id),
    expires_at INTEGER NOT NULL
  );
`);

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));
app.use('/vendor/simplewebauthn', express.static(path.dirname(fileURLToPath(import.meta.resolve('@simplewebauthn/browser')))));

function hashPassword(password, salt = crypto.randomBytes(16)) {
  return `${salt.toString('hex')}:${crypto.scryptSync(password, salt, 32).toString('hex')}`;
}

function checkPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  const actual = crypto.scryptSync(password, Buffer.from(salt, 'hex'), 32);
  return crypto.timingSafeEqual(actual, Buffer.from(hash, 'hex'));
}

function startSession(res, userId) {
  const id = crypto.randomBytes(32).toString('base64url');
  const maxAge = 7 * 24 * 60 * 60 * 1000;
  db.prepare('INSERT INTO sessions (id, user_id, expires_at) VALUES (?, ?, ?)').run(id, userId, Date.now() + maxAge);
  res.cookie('sid', id, { httpOnly: true, sameSite: 'lax', secure: production, maxAge });
}

function requireUser(req, res, next) {
  const user = db
    .prepare('SELECT u.id, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.expires_at > ?')
    .get(req.cookies.sid ?? '', Date.now());
  if (!user) return res.status(401).json({ error: 'Not signed in' });
  req.user = user;
  next();
}

app.post('/signup', (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'Email and a password of 8 characters or more are required' });
  }
  const taken = db.prepare('SELECT 1 FROM users WHERE email = ?').get(email);
  if (taken) return res.status(409).json({ error: 'Email already in use' });
  const { lastInsertRowid } = db
    .prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)')
    .run(email, hashPassword(password));
  startSession(res, lastInsertRowid);
  res.status(201).json({ email });
});

app.post('/login', (req, res) => {
  const { email, password } = req.body ?? {};
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(String(email));
  if (!user || !checkPassword(String(password), user.password_hash)) {
    return res.status(401).json({ error: 'Wrong email or password' });
  }
  startSession(res, user.id);
  res.json({ email: user.email });
});

app.post('/logout', (req, res) => {
  db.prepare('DELETE FROM sessions WHERE id = ?').run(req.cookies.sid ?? '');
  res.clearCookie('sid');
  res.json({ ok: true });
});

app.get('/me', requireUser, (req, res) => res.json({ email: req.user.email }));

const challengeMaxAge = 5 * 60 * 1000;
const challengeCookie = { httpOnly: true, sameSite: 'strict', secure: production, path: '/passkeys' };

// The cookie ties a challenge to the browser that asked for it.
function saveChallenge(res, challenge, purpose, userId) {
  const now = Date.now();
  db.prepare('DELETE FROM passkey_challenges WHERE expires_at <= ?').run(now);
  db.prepare('INSERT INTO passkey_challenges (challenge, purpose, user_id, expires_at) VALUES (?, ?, ?, ?)').run(
    challenge,
    purpose,
    userId,
    now + challengeMaxAge,
  );
  res.cookie('passkey_challenge', challenge, { ...challengeCookie, maxAge: challengeMaxAge });
}

// Deletes the challenge as it reads it, so each one gets a single attempt.
function takeChallenge(req, res, purpose) {
  res.clearCookie('passkey_challenge', challengeCookie);
  return db
    .prepare('DELETE FROM passkey_challenges WHERE challenge = ? AND purpose = ? AND expires_at > ? RETURNING challenge, user_id')
    .get(req.cookies.passkey_challenge ?? '', purpose, Date.now());
}

function passkeyDescriptors(userId) {
  return db
    .prepare('SELECT id, transports FROM passkeys WHERE user_id = ?')
    .all(userId)
    .map(({ id, transports }) => ({ id, transports: JSON.parse(transports) }));
}

function passkeyUserHandle(userId) {
  db.prepare('INSERT INTO passkey_users (user_id, handle) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING').run(
    userId,
    crypto.randomBytes(32).toString('base64url'),
  );
  return db.prepare('SELECT handle FROM passkey_users WHERE user_id = ?').get(userId).handle;
}

app.post('/passkeys/register/options', requireUser, async (req, res) => {
  const options = await generateRegistrationOptions({
    rpName: 'Notes',
    rpID,
    userID: new Uint8Array(Buffer.from(passkeyUserHandle(req.user.id), 'base64url')),
    userName: req.user.email,
    userDisplayName: req.user.email,
    timeout: challengeMaxAge,
    excludeCredentials: passkeyDescriptors(req.user.id),
    // A resident key makes sign-in without an email possible. User verification (PIN or
    // biometrics) is required because the passkey stands in for the password.
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  saveChallenge(res, options.challenge, 'register', req.user.id);
  res.json(options);
});

app.post('/passkeys/register/verify', requireUser, async (req, res) => {
  const saved = takeChallenge(req, res, 'register');
  if (!saved || saved.user_id !== req.user.id) {
    return res.status(400).json({ error: 'This passkey request has expired. Try again.' });
  }

  let result;
  try {
    result = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: saved.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
    });
  } catch (error) {
    console.warn('Passkey registration rejected:', error.message);
  }
  if (!result?.verified) return res.status(400).json({ error: 'Could not verify the passkey' });

  const { credential, credentialDeviceType, credentialBackedUp } = result.registrationInfo;
  const transports = Array.isArray(credential.transports) ? credential.transports : [];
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
      JSON.stringify(transports),
      credentialDeviceType,
      Number(credentialBackedUp),
      Date.now(),
    );
  if (!changes) return res.status(409).json({ error: 'This passkey is already registered' });
  res.status(201).json({ verified: true });
});

app.post('/passkeys/login/options', async (req, res) => {
  const email = req.body?.email;
  if (email !== undefined && typeof email !== 'string') {
    return res.status(400).json({ error: 'Email must be a string' });
  }
  const user = email && db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  const passkeys = user ? passkeyDescriptors(user.id) : [];
  // An unknown email, or one without passkeys, gets the same answer as no email at all.
  const known = passkeys.length > 0;
  const options = await generateAuthenticationOptions({
    rpID,
    timeout: challengeMaxAge,
    allowCredentials: known ? passkeys : undefined,
    userVerification: 'required',
  });
  saveChallenge(res, options.challenge, 'login', known ? user.id : null);
  res.json(options);
});

app.post('/passkeys/login/verify', async (req, res) => {
  const saved = takeChallenge(req, res, 'login');
  if (!saved) return res.status(400).json({ error: 'This passkey request has expired. Try again.' });

  const id = req.body?.id;
  const passkey =
    typeof id === 'string' &&
    db
      .prepare(
        `SELECT p.*, u.email, h.handle FROM passkeys p
         JOIN users u ON u.id = p.user_id JOIN passkey_users h ON h.user_id = p.user_id WHERE p.id = ?`,
      )
      .get(id);
  const userHandle = req.body?.response?.userHandle;

  let result;
  if (
    passkey &&
    (saved.user_id === null || saved.user_id === passkey.user_id) &&
    (!userHandle || userHandle === passkey.handle)
  ) {
    try {
      result = await verifyAuthenticationResponse({
        response: req.body,
        expectedChallenge: saved.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        credential: { id: passkey.id, publicKey: passkey.public_key, counter: passkey.counter },
        requireUserVerification: true,
      });
    } catch (error) {
      console.warn('Passkey sign-in rejected:', error.message);
    }
  }
  if (!result?.verified) return res.status(401).json({ error: 'Could not sign in with that passkey' });

  const { newCounter, credentialBackedUp } = result.authenticationInfo;
  db.prepare('UPDATE passkeys SET counter = ?, backed_up = ? WHERE id = ?').run(
    newCounter,
    Number(credentialBackedUp),
    passkey.id,
  );
  startSession(res, passkey.user_id);
  res.json({ email: passkey.email });
});

app.listen(port, () => console.log(`http://localhost:${port}`));
