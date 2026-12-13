import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AuthError";
  }
}

const KEY_LEN = 32;
const MAX_FAILURES = 5;
const LOCK_MS = 15 * 60 * 1000;

export function openAuth(path = ":memory:") {
  const db = new DatabaseSync(path);
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      salt TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS login_guards (
      email TEXT PRIMARY KEY,
      failures INTEGER NOT NULL,
      locked_until INTEGER NOT NULL
    );
  `);
  return db;
}

function hashPassword(password: string, salt: Buffer) {
  return scryptSync(password, salt, KEY_LEN);
}

function normalizeEmail(email: string) {
  return email.trim().toLowerCase();
}

export function register(db: DatabaseSync, email: string, password: string) {
  const normalized = normalizeEmail(email);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) throw new AuthError("Email invalid.");
  if (password.length < 10) throw new AuthError("Parola trebuie să aibă cel puțin 10 caractere.");
  const salt = randomBytes(16);
  const hash = hashPassword(password, salt);
  try {
    const info = db
      .prepare("INSERT INTO users (email, password_hash, salt) VALUES (?, ?, ?)")
      .run(normalized, hash.toString("base64"), salt.toString("base64"));
    return { id: Number(info.lastInsertRowid), email: normalized };
  } catch (error) {
    if (error instanceof Error && /UNIQUE/.test(error.message)) {
      throw new AuthError("Există deja un cont cu acest email.");
    }
    throw error;
  }
}

function tokenHash(token: string) {
  return scryptSync(token, "acces-session", KEY_LEN).toString("base64");
}

export function login(db: DatabaseSync, email: string, password: string, now = Date.now()) {
  const normalized = normalizeEmail(email);
  const guard = db.prepare("SELECT failures, locked_until FROM login_guards WHERE email = ?").get(normalized) as
    | { failures: number; locked_until: number }
    | undefined;
  if (guard && guard.locked_until > now) throw new AuthError("Contul este blocat temporar.");

  const user = db.prepare("SELECT id, password_hash, salt FROM users WHERE email = ?").get(normalized) as
    | { id: number; password_hash: string; salt: string }
    | undefined;
  const salt = user ? Buffer.from(user.salt, "base64") : Buffer.alloc(16);
  const actual = user ? Buffer.from(user.password_hash, "base64") : Buffer.alloc(KEY_LEN);
  const expected = hashPassword(password, salt);
  const sameLength = actual.length === expected.length;
  const matches = sameLength && timingSafeEqual(actual, expected) && user !== undefined;

  if (!matches) {
    const failures = (guard?.failures ?? 0) + 1;
    const lockedUntil = failures >= MAX_FAILURES ? now + LOCK_MS : 0;
    db.prepare(
      `INSERT INTO login_guards (email, failures, locked_until) VALUES (?, ?, ?)
       ON CONFLICT(email) DO UPDATE SET failures = excluded.failures, locked_until = excluded.locked_until`,
    ).run(normalized, failures, lockedUntil);
    throw new AuthError(lockedUntil ? "Prea multe încercări. Cont blocat 15 minute." : "Email sau parolă greșită.");
  }

  db.prepare("DELETE FROM login_guards WHERE email = ?").run(normalized);
  const token = randomBytes(32).toString("base64url");
  db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)").run(
    tokenHash(token),
    user.id,
    now + 7 * 24 * 60 * 60 * 1000,
  );
  return { token, userId: user.id };
}

export function userFromToken(db: DatabaseSync, token: string, now = Date.now()) {
  const row = db
    .prepare(
      `SELECT u.id, u.email, s.expires_at
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`,
    )
    .get(tokenHash(token)) as { id: number; email: string; expires_at: number } | undefined;
  if (!row || row.expires_at <= now) return null;
  return { id: row.id, email: row.email };
}
