// GUI administrator authentication: first-run setup (guarded by a one-time setup token), login
// with optional TOTP, server-side sessions in SQLite (only a SHA-256 of the cookie is stored),
// CSRF tokens, same-origin checks, lockout after repeated failures and role checks.
import { HttpError } from './http.js';
import { sha256, randomToken, safeEqual } from '../lib/secrets.js';
import { hashPassword, verifyPassword, passwordProblems, DUMMY_HASH } from '../lib/passwords.js';
import { totpStep } from '../lib/totp.js';
import { now } from '../db/database.js';

export const ROLES = ['readonly', 'operator', 'admin', 'superadmin'];
const rank = (role) => ROLES.indexOf(role);
const LOCK_AFTER = 5;
const LOCK_MS = 5 * 60_000;

export function createAuth({ db, box, config, audit, clientIp = (request) => request.socket.remoteAddress ?? '', log = console }) {
  const cookieName = config.secureCookies ? '__Host-radish' : 'radish';
  const setupToken = config.setupToken || randomToken(18);
  const failures = new Map();
  // Last TOTP step each admin signed in with: a code seen once (shoulder-surfed, phished) is refused.
  const usedTotpSteps = new Map();
  const needsSetup = () => !db.get('SELECT 1 AS one FROM admins LIMIT 1');
  if (needsSetup()) log.warn(`radish: no administrators yet. Open the GUI and use setup token: ${setupToken}`);

  const cookie = (value, maxAge) => `${cookieName}=${value}; Path=/; HttpOnly; SameSite=Strict${config.secureCookies ? '; Secure' : ''}; Max-Age=${maxAge}`;

  function sessionFrom(context) {
    const token = context.cookies[cookieName];
    if (!token) return null;
    const row = db.get(`SELECT s.csrf, s.expires_at, a.id, a.username, a.role, a.must_change_password, a.totp_secret_enc, a.disabled
      FROM web_sessions s JOIN admins a ON a.id = s.admin_id WHERE s.token_hash = ?`, sha256(token));
    if (!row || row.disabled || row.expires_at < now()) return null;
    return { tokenHash: sha256(token), csrf: row.csrf, admin: { id: row.id, username: row.username, role: row.role, mustChange: Boolean(row.must_change_password), totp: Boolean(row.totp_secret_enc) } };
  }

  function sameOrigin(context) {
    const origin = context.request.headers.origin;
    if (!origin) return true;
    try { return new URL(origin).host === context.request.headers.host; } catch { return false; }
  }

  // Middleware: authenticated session with at least `role`; CSRF + origin on writes.
  const requireRole = (role) => (context) => {
    const session = sessionFrom(context);
    if (!session) throw new HttpError(401, 'not signed in');
    if (context.request.method !== 'GET') {
      if (!sameOrigin(context)) throw new HttpError(403, 'cross-origin request refused');
      if (!safeEqual(context.request.headers['x-csrf-token'] ?? '', session.csrf)) throw new HttpError(403, 'missing or wrong CSRF token, reload the page');
    }
    const allowedWhileChanging = context.url.pathname === '/api/me/password' || context.url.pathname === '/api/logout';
    if (session.admin.mustChange && !allowedWhileChanging) throw new HttpError(403, 'change your password first');
    if (rank(session.admin.role) < rank(role)) throw new HttpError(403, `needs the ${role} role`);
    context.session = session;
    context.admin = session.admin;
    return undefined;
  };

  function startSession(context, admin) {
    const token = randomToken();
    const csrf = randomToken(24);
    const expires = new Date(Date.now() + config.sessionHours * 3_600_000).toISOString();
    db.run('DELETE FROM web_sessions WHERE expires_at < ?', now());
    db.run('INSERT INTO web_sessions (token_hash, admin_id, csrf, created_at, expires_at, client_ip) VALUES (?, ?, ?, ?, ?, ?)',
      sha256(token), admin.id, csrf, now(), expires, clientIp(context.request));
    db.run('UPDATE admins SET last_login_at = ? WHERE id = ?', now(), admin.id);
    context.response.setHeader('set-cookie', cookie(token, config.sessionHours * 3600));
    return csrf;
  }

  // Sign-in and setup carry no CSRF token yet, so they get the origin check alone: another site
  // must not be able to sign a browser into Radish (login CSRF).
  const refuseCrossOrigin = (context) => { if (!sameOrigin(context)) throw new HttpError(403, 'cross-origin request refused'); };

  function login(context) {
    refuseCrossOrigin(context);
    const { username = '', password = '', code = '' } = context.body;
    const ip = clientIp(context.request);
    const key = `${ip}|${String(username).toLowerCase()}`;
    // Forget expired entries so a scan of many user names cannot grow the map without bound.
    if (failures.size > 1000) for (const [k, v] of failures) if (v.until <= Date.now()) failures.delete(k);
    const entry = failures.get(key);
    if (entry && entry.count >= LOCK_AFTER && entry.until > Date.now()) throw new HttpError(429, 'too many failed sign-ins, wait 5 minutes');
    const admin = db.get('SELECT * FROM admins WHERE username = ?', String(username));
    const passwordOk = verifyPassword(String(password), admin?.password_hash ?? DUMMY_HASH) && admin && !admin.disabled;
    if (passwordOk && admin.totp_secret_enc && !code) throw new HttpError(401, 'one-time code required', { totp: true });
    const step = admin?.totp_secret_enc ? totpStep(box.decrypt(admin.totp_secret_enc), code) : null;
    const totpOk = !admin?.totp_secret_enc || (step !== null && step > (usedTotpSteps.get(admin.id) ?? -1));
    if (!passwordOk || !totpOk) {
      failures.set(key, { count: (entry?.count ?? 0) + 1, until: Date.now() + LOCK_MS });
      audit.record(String(username).slice(0, 64), 'login failed', 'admin', username, ip);
      throw new HttpError(401, 'wrong user name, password or code');
    }
    failures.delete(key);
    if (step !== null) usedTotpSteps.set(admin.id, step);
    audit.record(admin.username, 'login', 'admin', admin.username, ip);
    const csrf = startSession(context, admin);
    return { ok: true, csrf, admin: { username: admin.username, role: admin.role, mustChange: Boolean(admin.must_change_password) } };
  }

  function setup(context) {
    refuseCrossOrigin(context);
    if (!needsSetup()) throw new HttpError(409, 'Radish is already set up');
    const { token = '', username = '', password = '' } = context.body;
    if (!safeEqual(String(token).trim(), setupToken)) throw new HttpError(403, 'wrong setup token (see the Radish log or RADISH_SETUP_TOKEN)');
    if (!/^[A-Za-z0-9._@-]{3,64}$/.test(username)) throw new HttpError(400, 'user name: 3-64 letters, digits, . _ @ -');
    const problems = passwordProblems(password);
    if (problems.length) throw new HttpError(400, `password needs ${problems.join(', ')}`);
    db.run('INSERT INTO admins (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)', username, hashPassword(password), 'superadmin', now());
    audit.record(username, 'setup', 'admin', username, 'first superadmin created');
    return login({ ...context, body: { username, password } });
  }

  function logout(context) {
    const session = sessionFrom(context);
    if (session) db.run('DELETE FROM web_sessions WHERE token_hash = ?', session.tokenHash);
    context.response.setHeader('set-cookie', cookie('', 0));
    return { ok: true };
  }

  function status(context) {
    const session = sessionFrom(context);
    return { needsSetup: needsSetup(), authenticated: Boolean(session), admin: session?.admin ?? null, csrf: session?.csrf ?? null };
  }

  // Long-lived responses (the live log stream) re-check that their session still exists, has not
  // expired and belongs to an enabled administrator.
  function sessionActive(tokenHash) {
    return Boolean(db.get(`SELECT 1 AS one FROM web_sessions s JOIN admins a ON a.id = s.admin_id
      WHERE s.token_hash = ? AND s.expires_at >= ? AND a.disabled = 0`, tokenHash, now()));
  }

  return { requireRole, login, setup, logout, status, sessionActive };
}
