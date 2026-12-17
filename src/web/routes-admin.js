// Administration API: GUI administrators (onboarding by a superadmin, roles, forced password
// change), the signed-in admin's own password and TOTP, and global settings.
import { HttpError } from './http.js';
import { ROLES } from './auth.js';
import { hashPassword, verifyPassword, passwordProblems } from '../lib/passwords.js';
import { newTotpSecret, verifyTotp, otpauthUri } from '../lib/totp.js';
import { now } from '../db/database.js';
import { isTimeZone } from '../policy/clock.js';
import { checkCaBundle } from '../lib/pem.js';

const USERNAME = /^[A-Za-z0-9._@-]{3,64}$/;
export const DEFAULT_SETTINGS = { serverAddress: '', timeZone: '', logRetentionDays: 30, lockout: { attempts: 5, minutes: 15 }, syslog: { enabled: false, host: '', port: 514, protocol: 'udp', format: 'rfc5424', caPem: '' } };

export function registerAdmin(app, { db, box, requireRole, audit, onSettingsChanged }) {
  const listAdmins = () => db.all('SELECT id, username, role, disabled, must_change_password, created_at, last_login_at, totp_secret_enc IS NOT NULL AS totp FROM admins ORDER BY username')
    .map((row) => ({ ...row, disabled: Boolean(row.disabled), must_change_password: Boolean(row.must_change_password), totp: Boolean(row.totp) }));
  const superadmins = () => db.get("SELECT COUNT(*) AS n FROM admins WHERE role = 'superadmin' AND disabled = 0").n;
  const pendingTotp = new Map();

  app.get('/api/admins', requireRole('superadmin'), () => ({ items: listAdmins(), roles: ROLES }));

  app.post('/api/admins', requireRole('superadmin'), ({ body, admin }) => {
    if (!USERNAME.test(body.username ?? '')) throw new HttpError(400, 'user name: 3-64 letters, digits, . _ @ -');
    if (!ROLES.includes(body.role)) throw new HttpError(400, `role must be one of ${ROLES.join(', ')}`);
    const problems = passwordProblems(body.password);
    if (problems.length) throw new HttpError(400, `temporary password needs ${problems.join(', ')}`);
    try {
      db.run('INSERT INTO admins (username, password_hash, role, must_change_password, created_at) VALUES (?, ?, ?, 1, ?)', body.username, hashPassword(body.password), body.role, now());
    } catch { throw new HttpError(409, `administrator ${body.username} already exists`); }
    audit.record(admin.username, 'create', 'admin', body.username, `role ${body.role}`);
    return { items: listAdmins() };
  });

  app.put('/api/admins/:id', requireRole('superadmin'), ({ params, body, admin }) => {
    const target = db.get('SELECT * FROM admins WHERE id = ?', Number(params.id));
    if (!target) throw new HttpError(404, 'administrator not found');
    const role = body.role ?? target.role;
    const disabled = body.disabled === undefined ? target.disabled : body.disabled ? 1 : 0;
    if (!ROLES.includes(role)) throw new HttpError(400, `role must be one of ${ROLES.join(', ')}`);
    const losesSuper = target.role === 'superadmin' && (role !== 'superadmin' || disabled);
    if (losesSuper && superadmins() <= 1) throw new HttpError(400, 'keep at least one active superadmin');
    db.run('UPDATE admins SET role = ?, disabled = ? WHERE id = ?', role, disabled, target.id);
    if (body.password) {
      const problems = passwordProblems(body.password);
      if (problems.length) throw new HttpError(400, `password needs ${problems.join(', ')}`);
      db.run('UPDATE admins SET password_hash = ?, must_change_password = 1 WHERE id = ?', hashPassword(body.password), target.id);
    }
    if (body.resetTotp) db.run('UPDATE admins SET totp_secret_enc = NULL WHERE id = ?', target.id);
    if (disabled || body.password) db.run('DELETE FROM web_sessions WHERE admin_id = ?', target.id);
    audit.record(admin.username, 'update', 'admin', target.username, { role, disabled: Boolean(disabled), passwordReset: Boolean(body.password), totpReset: Boolean(body.resetTotp) });
    return { items: listAdmins() };
  });

  app.delete('/api/admins/:id', requireRole('superadmin'), ({ params, admin }) => {
    const target = db.get('SELECT * FROM admins WHERE id = ?', Number(params.id));
    if (!target) throw new HttpError(404, 'administrator not found');
    if (target.id === admin.id) throw new HttpError(400, 'you cannot delete yourself');
    if (target.role === 'superadmin' && superadmins() <= 1) throw new HttpError(400, 'keep at least one active superadmin');
    db.run('DELETE FROM admins WHERE id = ?', target.id);
    audit.record(admin.username, 'delete', 'admin', target.username);
    return { items: listAdmins() };
  });

  app.post('/api/me/password', requireRole('readonly'), ({ body, admin, session }) => {
    const row = db.get('SELECT * FROM admins WHERE id = ?', admin.id);
    if (!verifyPassword(String(body.current ?? ''), row.password_hash)) throw new HttpError(400, 'current password is wrong');
    const problems = passwordProblems(body.password);
    if (problems.length) throw new HttpError(400, `new password needs ${problems.join(', ')}`);
    if (body.password === body.current) throw new HttpError(400, 'choose a different password');
    db.run('UPDATE admins SET password_hash = ?, must_change_password = 0 WHERE id = ?', hashPassword(body.password), admin.id);
    db.run('DELETE FROM web_sessions WHERE admin_id = ? AND token_hash != ?', admin.id, session.tokenHash);
    audit.record(admin.username, 'change password', 'admin', admin.username);
    return { ok: true };
  });

  // Enrolment needs the current password, and an enrolled device can only be replaced after a
  // superadmin reset: a stolen session cookie alone must not be able to take over the second factor.
  app.post('/api/me/totp/start', requireRole('readonly'), ({ body, admin }) => {
    const row = db.get('SELECT password_hash, totp_secret_enc FROM admins WHERE id = ?', admin.id);
    if (row.totp_secret_enc) throw new HttpError(409, 'TOTP is already on; a superadmin can reset it if you lose your device');
    if (!verifyPassword(String(body.password ?? ''), row.password_hash)) throw new HttpError(400, 'current password is wrong');
    const secret = newTotpSecret();
    pendingTotp.set(admin.id, { secret, expires: Date.now() + 10 * 60_000 });
    return { secret, uri: otpauthUri(secret, admin.username) };
  });

  app.post('/api/me/totp/confirm', requireRole('readonly'), ({ body, admin }) => {
    const pending = pendingTotp.get(admin.id);
    if (!pending || pending.expires < Date.now()) throw new HttpError(400, 'start TOTP enrolment again');
    if (!verifyTotp(pending.secret, body.code)) throw new HttpError(400, 'code does not match, check the clock on your phone');
    db.run('UPDATE admins SET totp_secret_enc = ? WHERE id = ?', box.encrypt(pending.secret), admin.id);
    pendingTotp.delete(admin.id);
    audit.record(admin.username, 'enable totp', 'admin', admin.username);
    return { ok: true };
  });

  app.get('/api/settings', requireRole('readonly'), () => ({ ...DEFAULT_SETTINGS, ...db.getSetting('settings', {}) }));

  app.put('/api/settings', requireRole('superadmin'), ({ body, admin }) => {
    const current = { ...DEFAULT_SETTINGS, ...db.getSetting('settings', {}) };
    const next = { ...current };
    if (body.serverAddress !== undefined) next.serverAddress = String(body.serverAddress).trim().slice(0, 253);
    if (body.timeZone !== undefined) {
      const zone = String(body.timeZone).trim();
      if (zone && (zone.length > 64 || !isTimeZone(zone))) throw new HttpError(400, 'time zone: an IANA name such as Asia/Dubai or UTC, or empty for the server clock');
      next.timeZone = zone;
    }
    if (body.logRetentionDays !== undefined) {
      const days = Number(body.logRetentionDays);
      if (!Number.isInteger(days) || days < 1 || days > 3650) throw new HttpError(400, 'log retention: 1-3650 days');
      next.logRetentionDays = days;
    }
    if (body.lockout) {
      const attempts = Number(body.lockout.attempts);
      const minutes = Number(body.lockout.minutes);
      if (!Number.isInteger(attempts) || attempts < 0 || attempts > 100) throw new HttpError(400, 'lockout attempts: 0 (off) to 100');
      if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) throw new HttpError(400, 'lockout minutes: 1-1440');
      next.lockout = { attempts, minutes };
    }
    if (body.syslog) {
      const { enabled, host = '', port = 514, protocol = 'udp', format = 'rfc5424', caPem = '' } = body.syslog;
      if (!['udp', 'tcp', 'tls'].includes(protocol)) throw new HttpError(400, 'syslog protocol: udp, tcp or tls');
      if (!['rfc5424', 'json'].includes(format)) throw new HttpError(400, 'syslog format: rfc5424 or json');
      if (!Number.isInteger(Number(port)) || port < 1 || port > 65535) throw new HttpError(400, 'syslog port: 1-65535');
      if (enabled && !/^[A-Za-z0-9.:-]{1,253}$/.test(host)) throw new HttpError(400, 'syslog host: a host name or IP');
      const caProblem = checkCaBundle(String(caPem));
      if (caProblem) throw new HttpError(400, `syslog CA certificate: ${caProblem}`);
      next.syslog = { enabled: Boolean(enabled), host, port: Number(port), protocol, format, caPem: String(caPem).trim() };
    }
    db.setSetting('settings', next);
    audit.record(admin.username, 'update', 'settings', 'global', next);
    onSettingsChanged(next);
    return next;
  });
}
