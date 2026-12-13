import assert from "node:assert/strict";
import test from "node:test";
import { AuthError, login, openAuth, register, userFromToken } from "./auth.ts";

test("register and login return a session that resolves the user", () => {
  const db = openAuth();
  register(db, "Maria@Example.com", "parola-lunga");
  const session = login(db, "maria@example.com", "parola-lunga");
  assert.equal(userFromToken(db, session.token)?.email, "maria@example.com");
});

test("a short password and a duplicate email are refused", () => {
  const db = openAuth();
  assert.throws(() => register(db, "a@b.co", "scurta"), /10 caractere/);
  register(db, "a@b.co", "parola-lunga");
  assert.throws(() => register(db, "a@b.co", "parola-lunga"), /deja un cont/);
});

test("five bad passwords lock the account", () => {
  const db = openAuth();
  register(db, "ana@example.com", "parola-lunga");
  for (let i = 0; i < 4; i += 1) {
    assert.throws(() => login(db, "ana@example.com", "gresita-111"), /greșită/);
  }
  assert.throws(() => login(db, "ana@example.com", "gresita-111"), /blocat/);
  assert.throws(() => login(db, "ana@example.com", "parola-lunga"), /blocat/);
});

test("an expired session is rejected", () => {
  const db = openAuth();
  register(db, "ana@example.com", "parola-lunga");
  const session = login(db, "ana@example.com", "parola-lunga", 1_000);
  assert.equal(userFromToken(db, session.token, 1_000 + 8 * 24 * 60 * 60 * 1000), null);
});
