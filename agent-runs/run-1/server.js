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

const production = process.env.NODE_ENV === 'production';

// Passkeys are bound to the RP ID: changing it makes every registered passkey unusable.
const rpID = production ? 'notes.example.com' : 'localhost';
const origin = production ? 'https://notes.example.com' : 'http://localhost:3000';
const challengeMaxAge = 5 * 60 * 1000;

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
  CREATE TABLE IF NOT EXISTS passkey_user_handles (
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
    backed_up INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS passkeys_user_id ON passkeys (user_id);
  CREATE TABLE IF NOT EXISTS passkey_challenges (
    challenge TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id),
    email TEXT,
    expires_at INTEGER NOT NULL
  );
`);

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));
app.use(
  '/vendor/simplewebauthn',
  express.static(path.dirname(fileURLToPath(import.meta.resolve('@simplewebauthn/browser')))),
);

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

const challengeCookie = { httpOnly: true, sameSite: 'strict', secure: production, path: '/passkeys' };

// The cookie ties a challenge to the browser that asked for it; the row makes it expire and work only once.
function saveChallenge(res, kind, challenge, { userId = null, email = null } = {}) {
  db.prepare('DELETE FROM passkey_challenges WHERE expires_at <= ?').run(Date.now());
  db.prepare('INSERT INTO passkey_challenges (challenge, kind, user_id, email, expires_at) VALUES (?, ?, ?, ?, ?)').run(
    challenge,
    kind,
    userId,
    email,
    Date.now() + challengeMaxAge,
  );
  res.cookie('passkey_challenge', challenge, { ...challengeCookie, maxAge: challengeMaxAge });
}

function takeChallenge(req, res, kind) {
  res.clearCookie('passkey_challenge', challengeCookie);
  return db
    .prepare('DELETE FROM passkey_challenges WHERE challenge = ? AND kind = ? AND expires_at > ? RETURNING *')
    .get(String(req.cookies.passkey_challenge ?? ''), kind, Date.now());
}

function passkeyDescriptors(userId) {
  return db
    .prepare('SELECT id, transports FROM passkeys WHERE user_id = ?')
    .all(userId)
    .map(({ id, transports }) => ({ id, transports: JSON.parse(transports) }));
}

// A stable random ID, so authenticators can recognise the account without being given personal data.
function passkeyUserHandle(userId) {
  db.prepare('INSERT OR IGNORE INTO passkey_user_handles (user_id, handle) VALUES (?, ?)').run(
    userId,
    crypto.randomBytes(32).toString('base64url'),
  );
  return db.prepare('SELECT handle FROM passkey_user_handles WHERE user_id = ?').get(userId).handle;
}

app.post('/passkeys/register/options', requireUser, async (req, res) => {
  const options = await generateRegistrationOptions({
    rpName: 'Notes',
    rpID,
    userID: new Uint8Array(Buffer.from(passkeyUserHandle(req.user.id), 'base64url')),
    userName: req.user.email,
    timeout: challengeMaxAge,
    excludeCredentials: passkeyDescriptors(req.user.id),
    // A discoverable credential is what allows signing in without typing an email.
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  });
  saveChallenge(res, 'register', options.challenge, { userId: req.user.id });
  res.json(options);
});

app.post('/passkeys/register/verify', requireUser, async (req, res) => {
  const saved = takeChallenge(req, res, 'register');
  if (!saved || saved.user_id !== req.user.id) {
    return res.status(400).json({ error: 'Passkey request expired, please try again' });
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
    console.warn('Passkey registration failed:', error.message);
  }
  if (!result?.verified) return res.status(400).json({ error: 'Could not verify passkey' });

  const { credential, credentialDeviceType, credentialBackedUp } = result.registrationInfo;
  // Transports are unsigned hints from the browser, so check their shape before storing them.
  const transports = Array.isArray(credential.transports)
    ? credential.transports.filter((transport) => typeof transport === 'string')
    : [];
  const { changes } = db
    .prepare(
      `INSERT INTO passkeys (id, user_id, public_key, counter, transports, device_type, backed_up)
       VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
    )
    .run(
      credential.id,
      req.user.id,
      credential.publicKey,
      credential.counter,
      JSON.stringify(transports),
      credentialDeviceType,
      Number(credentialBackedUp),
    );
  if (!changes) return res.status(409).json({ error: 'Passkey already registered' });
  res.status(201).json({ verified: true });
});

app.post('/passkeys/login/options', async (req, res) => {
  const { email } = req.body ?? {};
  if (email !== undefined && typeof email !== 'string') {
    return res.status(400).json({ error: 'Email must be a string' });
  }
  // An unknown email gets the same answer as an account without passkeys.
  const user = email && db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  const allowCredentials = user ? passkeyDescriptors(user.id) : [];
  const options = await generateAuthenticationOptions({
    rpID,
    timeout: challengeMaxAge,
    userVerification: 'required',
    allowCredentials: allowCredentials.length ? allowCredentials : undefined,
  });
  saveChallenge(res, 'login', options.challenge, { email: email || null });
  res.json(options);
});

app.post('/passkeys/login/verify', async (req, res) => {
  const saved = takeChallenge(req, res, 'login');
  if (!saved) return res.status(400).json({ error: 'Passkey request expired, please try again' });

  const passkey = db
    .prepare(
      `SELECT p.*, u.email, h.handle FROM passkeys p
       JOIN users u ON u.id = p.user_id
       JOIN passkey_user_handles h ON h.user_id = p.user_id
       WHERE p.id = ?`,
    )
    .get(String(req.body?.id));
  if (!passkey) return res.status(401).json({ error: 'Passkey not recognised' });

  let result;
  try {
    result = await verifyAuthenticationResponse({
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
    console.warn('Passkey sign-in failed:', error.message);
  }
  const userHandle = req.body.response?.userHandle;
  if (!result?.verified || (userHandle && userHandle !== passkey.handle)) {
    return res.status(401).json({ error: 'Could not verify passkey' });
  }
  if (saved.email && saved.email !== passkey.email) {
    return res.status(401).json({ error: 'That passkey belongs to a different account' });
  }

  const { newCounter, credentialBackedUp } = result.authenticationInfo;
  db.prepare('UPDATE passkeys SET counter = ?, backed_up = ? WHERE id = ?').run(
    newCounter,
    Number(credentialBackedUp),
    passkey.id,
  );
  startSession(res, passkey.user_id);
  res.json({ verified: true, email: passkey.email });
});

const port = process.env.PORT ?? 3000;
app.listen(port, () => console.log(`http://localhost:${port}`));
