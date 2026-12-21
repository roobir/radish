// OIDC state. Pending sign-ins and authorization codes live in memory (seconds to minutes; a
// restart only means signing in again). Single sign-on sessions and refresh tokens live in
// SQLite, keyed by the SHA-256 of the random value the browser or client holds.
// Codes are single use for 60 s; presenting one twice revokes every token it produced
// (RFC 6749 4.1.2). Refresh tokens rotate on every use; presenting a used one revokes the
// whole family (RFC 9700 4.14.2), since one of the two holders is an attacker.
import { randomToken, sha256 } from '../lib/secrets.js';
import { now } from '../db/database.js';

const CODE_MS = 60_000;
const PENDING_MS = 15 * 60_000;
const MAX_ENTRIES = 10_000;

function boundedMap() {
  const map = new Map();
  const sweep = () => { for (const [key, value] of map) if (value.expires <= Date.now()) map.delete(key); };
  return {
    put(key, value, ms) {
      if (map.size >= MAX_ENTRIES) sweep();
      if (map.size >= MAX_ENTRIES) map.delete(map.keys().next().value);
      map.set(key, { ...value, expires: Date.now() + ms });
    },
    get(key) { const value = map.get(key); return value && value.expires > Date.now() ? value : null; },
    delete: (key) => map.delete(key),
  };
}

export function createOidcStore({ db, sessionHours }) {
  const pending = boundedMap();
  const codes = boundedMap();

  function createPending(request) {
    const id = randomToken(18);
    pending.put(id, request, PENDING_MS);
    return id;
  }

  function issueCode(grant) {
    const code = randomToken(32);
    codes.put(sha256(code), { ...grant, used: false }, CODE_MS);
    return code;
  }

  // Returns the grant, or {reused: grant} the second time (the caller revokes its family).
  function redeemCode(code) {
    const grant = codes.get(sha256(String(code ?? '')));
    if (!grant) return null;
    if (grant.used) return { reused: grant };
    grant.used = true;
    return grant;
  }

  function createSession({ username, source, sub, authTime, clientIp }) {
    const token = randomToken(32);
    db.run('DELETE FROM oidc_sessions WHERE expires_at < ?', now());
    db.run('INSERT INTO oidc_sessions (token_hash, username, source, sub, auth_time, created_at, expires_at, client_ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      sha256(token), username, source, sub, authTime, now(), new Date(Date.now() + sessionHours * 3_600_000).toISOString(), clientIp);
    return token;
  }

  const session = (token) => (token ? db.get('SELECT * FROM oidc_sessions WHERE token_hash = ? AND expires_at >= ?', sha256(token), now()) ?? null : null);

  // Signing out ends the session and every refresh token issued under it.
  function endSession(token) {
    if (!token) return;
    const hash = sha256(token);
    db.run('DELETE FROM oidc_sessions WHERE token_hash = ?', hash);
    db.run('UPDATE oidc_refresh_tokens SET revoked = 1 WHERE session_hash = ?', hash);
  }

  // family: reuse the caller's family when rotating; expiresAt: the family's fixed end.
  function issueRefresh({ family = randomToken(12), clientId, sessionHash = null, username, source, sub, scope, authTime, expiresAt }) {
    const token = randomToken(32);
    db.run(`INSERT INTO oidc_refresh_tokens (token_hash, family, client_id, session_hash, username, source, sub, scope, auth_time, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, sha256(token), family, clientId, sessionHash, username, source, sub, scope, authTime, now(), expiresAt);
    return { token, family };
  }

  // Returns {row} for a live token (now marked used), or {error, row?}. A reused token revokes
  // its family before returning.
  function useRefresh(token, clientId) {
    const row = db.get('SELECT * FROM oidc_refresh_tokens WHERE token_hash = ?', sha256(String(token ?? '')));
    if (!row || row.client_id !== clientId) return { error: 'unknown refresh token' };
    if (row.used_at) { revokeFamily(row.family); return { error: 'refresh token was already used; every token in its family is revoked', row }; }
    if (row.revoked) return { error: 'refresh token was revoked', row };
    if (row.expires_at < now()) return { error: 'refresh token expired: sign in again', row };
    db.run('UPDATE oidc_refresh_tokens SET used_at = ? WHERE token_hash = ?', now(), row.token_hash);
    return { row };
  }

  // A refresh that could not be decided (directory unreachable) hands the token back unused.
  const releaseRefresh = (row) => db.run('UPDATE oidc_refresh_tokens SET used_at = NULL WHERE token_hash = ? AND revoked = 0', row.token_hash);
  const revokeFamily = (family) => db.run('UPDATE oidc_refresh_tokens SET revoked = 1 WHERE family = ?', family);
  // Re-read after an await: a reuse elsewhere (revokeFamily) or a sign-out (endSession) may have
  // revoked this token while its refresh was being decided.
  const stillLive = (row) => db.get('SELECT revoked FROM oidc_refresh_tokens WHERE token_hash = ?', row.token_hash)?.revoked === 0;

  function prune() {
    db.run('DELETE FROM oidc_sessions WHERE expires_at < ?', now());
    db.run('DELETE FROM oidc_refresh_tokens WHERE expires_at < ?', now());
  }

  return {
    createPending, pending: (id) => pending.get(String(id ?? '')), dropPending: (id) => pending.delete(String(id ?? '')),
    issueCode, redeemCode, createSession, session, endSession, issueRefresh, useRefresh, releaseRefresh, revokeFamily, stillLive, prune,
  };
}
