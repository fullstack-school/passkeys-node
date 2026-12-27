import crypto from 'node:crypto';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import cookieParser from 'cookie-parser';
import express from 'express';
import { passkeyRoutes } from './passkeys.js';

const port = process.env.PORT ?? 3000;
const production = process.env.NODE_ENV === 'production';
// Passkeys are bound to this origin's hostname: changing it invalidates every existing passkey.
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

app.use('/passkeys', passkeyRoutes({ db, origin, secureCookies: production, requireUser, startSession }));

app.listen(port, () => console.log(`http://localhost:${port}`));
