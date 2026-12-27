import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import cookieParser from 'cookie-parser';
import express, { type Response, type Router } from 'express';

export type Accounts = {
  db: DatabaseSync;
  /** Where the app runs, such as http://localhost:3000. Never read from a request. */
  origin: string;
  userFor(sid: unknown): { id: number; email: string } | undefined;
  startSession(res: Response, userId: number): void;
};

// #region schema
const SCHEMA = `
  CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    webauthn_id BLOB NOT NULL UNIQUE
  );
  CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id)
  );
  CREATE TABLE passkeys (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    public_key BLOB NOT NULL,
    counter INTEGER NOT NULL,
    transports TEXT NOT NULL
  );
  CREATE TABLE challenges (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    challenge TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id),
    expires_at INTEGER NOT NULL
  );
`;
// #endregion schema

const hash = (password: string, salt: string) =>
  crypto.scryptSync(password, salt, 32).toString('hex');

/** A small app with password accounts; `passkeys` adds the four endpoints. */
export function createApp(
  origin: string,
  passkeys: (accounts: Accounts) => Router,
) {
  const db = new DatabaseSync(':memory:');
  db.exec(SCHEMA);

  const accounts: Accounts = {
    db,
    origin,
    userFor(sid) {
      return db
        .prepare(
          `SELECT u.id, u.email FROM sessions s
           JOIN users u ON u.id = s.user_id WHERE s.id = ?`,
        )
        .get(String(sid)) as { id: number; email: string } | undefined;
    },
    startSession(res, userId) {
      const sid = crypto.randomBytes(32).toString('base64url');
      db.prepare('INSERT INTO sessions VALUES (?, ?)').run(sid, userId);
      res.cookie('sid', sid, {
        httpOnly: true,
        sameSite: 'lax',
        secure: origin.startsWith('https:'),
      });
    },
  };

  const app = express();
  app.use(express.json());
  app.use(cookieParser());
  app.use(express.static(new URL('../public', import.meta.url).pathname));

  app.post('/signup', (req, res) => {
    const { email, password } = req.body ?? {};
    if (typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'email and password required' });
    }
    if (db.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) {
      return res.status(409).json({ error: 'email in use' });
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const { lastInsertRowid } = db
      .prepare(
        `INSERT INTO users (email, password_hash, webauthn_id)
         VALUES (?, ?, ?)`,
      )
      .run(email, `${salt}:${hash(password, salt)}`, crypto.randomBytes(32));
    accounts.startSession(res, Number(lastInsertRowid));
    res.status(201).json({ email });
  });

  app.post('/login', (req, res) => {
    const user = db
      .prepare('SELECT id, password_hash FROM users WHERE email = ?')
      .get(String(req.body?.email)) as
      | { id: number; password_hash: string }
      | undefined;
    const [salt = '', stored = ''] = user?.password_hash.split(':') ?? [];
    const given = hash(String(req.body?.password), salt);
    if (!user || given !== stored) {
      return res.status(401).json({ error: 'wrong email or password' });
    }
    accounts.startSession(res, user.id);
    res.json({ ok: true });
  });

  app.post('/logout', (req, res) => {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(
      String(req.cookies.sid),
    );
    res.clearCookie('sid').json({ ok: true });
  });

  app.get('/me', (req, res) => {
    const user = accounts.userFor(req.cookies.sid);
    if (!user) return res.status(401).json({ error: 'not signed in' });
    res.json({ email: user.email });
  });

  app.use('/passkeys', passkeys(accounts));
  return app;
}
