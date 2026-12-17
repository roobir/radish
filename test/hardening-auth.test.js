// GUI sign-in hardening in 0.1.8: the real client IP behind trusted proxies only, origin checks
// on sign-in and setup, TOTP enrolment that needs the password, and the session check that
// ends the live log stream of a revoked administrator.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRadish } from '../src/app.js';
import { createClientIp, parseTrustedProxies } from '../src/web/client-ip.js';
import { testConfig, quietLog, client } from './helpers.js';

async function signedIn(t, overrides = {}) {
  const config = await testConfig({ radiusEnabled: false, ...overrides });
  const radish = createRadish(config, quietLog);
  const { http } = await radish.start();
  t.after(() => radish.stop());
  const base = `http://127.0.0.1:${http.port}`;
  const api = client(base);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' })).status, 200);
  return { radish, base, api };
}

const loginFrom = (base, forwardedFor, password, extra = {}) => fetch(`${base}/api/login`, {
  method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': forwardedFor, ...extra },
  body: JSON.stringify({ username: 'root-admin', password }),
}).then((response) => response.status);

test('client IP: X-Forwarded-For only from trusted proxies, walked from the right', () => {
  const request = (socket, header) => ({ socket: { remoteAddress: socket }, headers: header === undefined ? {} : { 'x-forwarded-for': header } });
  const untrusting = createClientIp([]);
  assert.equal(untrusting(request('::ffff:10.0.0.9', '198.51.100.1')), '10.0.0.9', 'no trusted proxies: header ignored');
  const ip = createClientIp(parseTrustedProxies('10.42.0.0/16, 192.0.2.250'));
  assert.equal(ip(request('203.0.113.9', '198.51.100.1')), '203.0.113.9', 'peer is not a proxy: header ignored');
  assert.equal(ip(request('10.42.0.7', '198.51.100.1')), '198.51.100.1');
  assert.equal(ip(request('10.42.0.7', '6.6.6.6, 198.51.100.1, 192.0.2.250')), '198.51.100.1', 'a spoofed left-most hop is not believed');
  assert.equal(ip(request('10.42.0.7', 'garbage, 198.51.100.1')), '198.51.100.1');
  assert.equal(ip(request('10.42.0.7', 'not-an-ip')), '10.42.0.7', 'malformed hop: stay at the proxy');
  assert.equal(ip(request('10.42.0.7')), '10.42.0.7');
  assert.throws(() => parseTrustedProxies('10.0.0.0/33'), /RADISH_TRUSTED_PROXIES/);
});

test('behind a trusted proxy the sign-in lockout is per real client', async (t) => {
  const { base } = await signedIn(t, { trustedProxies: ['127.0.0.1'] });
  for (let i = 0; i < 5; i++) assert.equal(await loginFrom(base, '198.51.100.7', `wrong-${i}`), 401);
  assert.equal(await loginFrom(base, '198.51.100.7', 'Super-Secret-123'), 429, 'the attacker is locked');
  assert.equal(await loginFrom(base, '198.51.100.8', 'Super-Secret-123'), 200, 'the real admin is not');
});

test('without trusted proxies a forged X-Forwarded-For cannot dodge the lockout', async (t) => {
  const { base } = await signedIn(t);
  for (let i = 0; i < 5; i++) assert.equal(await loginFrom(base, `198.51.100.${i}`, `wrong-${i}`), 401);
  assert.equal(await loginFrom(base, '198.51.100.99', 'Super-Secret-123'), 429);
});

test('sign-in from another origin is refused, same origin and no Origin header still work', async (t) => {
  const { base } = await signedIn(t);
  assert.equal(await loginFrom(base, '', 'Super-Secret-123', { origin: 'https://evil.example' }), 403);
  assert.equal(await loginFrom(base, '', 'Super-Secret-123', { origin: base }), 200);
  assert.equal(await loginFrom(base, '', 'Super-Secret-123'), 200);
});

test('TOTP enrolment needs the current password and cannot replace an enrolled device', async (t) => {
  const { api } = await signedIn(t);
  assert.equal((await api.post('/api/me/totp/start', {})).status, 400);
  assert.equal((await api.post('/api/me/totp/start', { password: 'wrong-password' })).status, 400);
  const started = await api.post('/api/me/totp/start', { password: 'Super-Secret-123' });
  assert.equal(started.status, 200);
  const { totpCode } = await import('../src/lib/totp.js');
  assert.equal((await api.post('/api/me/totp/confirm', { code: totpCode(started.data.secret) })).status, 200);
  assert.equal((await api.post('/api/me/totp/start', { password: 'Super-Secret-123' })).status, 409);
});

test('a session stops counting as active when it expires or its admin is disabled', async (t) => {
  const { radish } = await signedIn(t);
  const { sha256 } = await import('../src/lib/secrets.js');
  const row = radish.db.get("SELECT s.token_hash FROM web_sessions s JOIN admins a ON a.id = s.admin_id WHERE a.username = 'root-admin'");
  const { createAuth } = await import('../src/web/auth.js');
  const auth = createAuth({ db: radish.db, box: radish.box, config: { secureCookies: false, sessionHours: 8 }, audit: { record() {} }, log: quietLog });
  assert.equal(auth.sessionActive(row.token_hash), true);
  assert.equal(auth.sessionActive(sha256('not-a-session')), false);
  radish.db.run("UPDATE web_sessions SET expires_at = '2000-01-01T00:00:00.000Z' WHERE token_hash = ?", row.token_hash);
  assert.equal(auth.sessionActive(row.token_hash), false, 'expired');
  radish.db.run("UPDATE web_sessions SET expires_at = '2999-01-01T00:00:00.000Z' WHERE token_hash = ?", row.token_hash);
  radish.db.run("UPDATE admins SET disabled = 1 WHERE username = 'root-admin'");
  assert.equal(auth.sessionActive(row.token_hash), false, 'disabled admin');
});
