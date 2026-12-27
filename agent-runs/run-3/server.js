import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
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
  CREATE TABLE IF NOT EXISTS passkey_challenges (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    challenge TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id),
    expires_at INTEGER NOT NULL
  );
`);

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));
app.use('/vendor/simplewebauthn', express.static('node_modules/@simplewebauthn/browser/dist/bundle'));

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

const challengeCookie = { httpOnly: true, sameSite: 'lax', secure: production, path: '/passkeys' };

// Remembers a challenge for this browser. userId is null when we don't yet know who is signing in.
function saveChallenge(res, type, challenge, userId) {
  const id = crypto.randomBytes(32).toString('base64url');
  const maxAge = 5 * 60 * 1000;
  db.prepare('DELETE FROM passkey_challenges WHERE expires_at <= ?').run(Date.now());
  db.prepare('INSERT INTO passkey_challenges (id, type, challenge, user_id, expires_at) VALUES (?, ?, ?, ?, ?)').run(
    id,
    type,
    challenge,
    userId,
    Date.now() + maxAge,
  );
  res.cookie('passkey_challenge', id, { ...challengeCookie, maxAge });
}

// Deletes the challenge as it reads it, so each one can be used only once, whether or not verification succeeds.
function takeChallenge(req, res, type) {
  res.clearCookie('passkey_challenge', challengeCookie);
  return db
    .prepare('DELETE FROM passkey_challenges WHERE id = ? AND type = ? AND expires_at > ? RETURNING challenge, user_id')
    .get(String(req.cookies.passkey_challenge ?? ''), type, Date.now());
}

// A random, stable ID for the authenticator to store, so it never holds our internal user ID.
function passkeyUserHandle(userId) {
  db.prepare('INSERT INTO passkey_users (user_id, handle) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING').run(
    userId,
    crypto.randomBytes(32).toString('base64url'),
  );
  return db.prepare('SELECT handle FROM passkey_users WHERE user_id = ?').get(userId).handle;
}

function passkeyDescriptors(userId) {
  return db
    .prepare('SELECT id, transports FROM passkeys WHERE user_id = ?')
    .all(userId)
    .map(({ id, transports }) => ({ id, transports: JSON.parse(transports) }));
}

app.post('/passkeys/register/options', requireUser, async (req, res) => {
  const options = await generateRegistrationOptions({
    rpName: 'Notes',
    rpID,
    userID: new Uint8Array(Buffer.from(passkeyUserHandle(req.user.id), 'base64url')),
    userName: req.user.email,
    userDisplayName: req.user.email,
    excludeCredentials: passkeyDescriptors(req.user.id),
    // Discoverable, so it works without an email; user-verified, because it replaces the password.
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  saveChallenge(res, 'register', options.challenge, req.user.id);
  res.json(options);
});

app.post('/passkeys/register/verify', requireUser, async (req, res) => {
  const response = req.body ?? {};
  const saved = takeChallenge(req, res, 'register');
  if (!saved || saved.user_id !== req.user.id) {
    return res.status(400).json({ error: 'Passkey request expired, please try again' });
  }

  let result;
  try {
    result = await verifyRegistrationResponse({
      response,
      expectedChallenge: saved.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
    });
  } catch (error) {
    console.warn('Passkey registration failed:', error.message);
  }
  if (!result?.verified) return res.status(400).json({ error: 'Could not verify the passkey' });

  const { credential, credentialDeviceType, credentialBackedUp } = result.registrationInfo;
  const transports = Array.isArray(response.response.transports)
    ? response.response.transports.filter((transport) => typeof transport === 'string')
    : [];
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
  if (!changes) return res.status(409).json({ error: 'Passkey already registered' });
  res.status(201).json({ verified: true });
});

app.post('/passkeys/login/options', async (req, res) => {
  const { email } = req.body ?? {};
  if (email !== undefined && typeof email !== 'string') {
    return res.status(400).json({ error: 'Email must be a string' });
  }
  const user = email && db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  const passkeys = user ? passkeyDescriptors(user.id) : [];
  // With no email, or no passkeys for it, the browser offers whichever passkeys it has for this site.
  const options = await generateAuthenticationOptions({
    rpID,
    allowCredentials: passkeys.length ? passkeys : undefined,
    userVerification: 'required',
  });
  saveChallenge(res, 'login', options.challenge, passkeys.length ? user.id : null);
  res.json(options);
});

app.post('/passkeys/login/verify', async (req, res) => {
  const response = req.body ?? {};
  const saved = takeChallenge(req, res, 'login');
  if (!saved) return res.status(400).json({ error: 'Passkey request expired, please try again' });

  const passkey = db
    .prepare(
      `SELECT p.*, u.email, h.handle FROM passkeys p
       JOIN users u ON u.id = p.user_id
       JOIN passkey_users h ON h.user_id = p.user_id
       WHERE p.id = ?`,
    )
    .get(String(response.id));
  if (!passkey) return res.status(401).json({ error: 'Passkey not recognized' });

  // The passkey must belong to the user it claims, and to the user whose email was entered, if any.
  // Authenticators may leave out the user handle only when we listed the allowed passkeys.
  const userHandle = response.response?.userHandle;
  const ownerMatches =
    saved.user_id === null
      ? userHandle === passkey.handle
      : saved.user_id === passkey.user_id && (!userHandle || userHandle === passkey.handle);

  let result;
  if (ownerMatches) {
    try {
      result = await verifyAuthenticationResponse({
        response,
        expectedChallenge: saved.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        credential: { id: passkey.id, publicKey: passkey.public_key, counter: passkey.counter },
        requireUserVerification: true,
      });
    } catch (error) {
      console.warn('Passkey sign-in failed:', error.message);
    }
  }
  if (!result?.verified) return res.status(401).json({ error: 'Could not verify the passkey' });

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
