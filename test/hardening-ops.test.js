// Policy and operations hardening in 0.1.8: the simulator changes nothing, unknown protocols are
// refused, the Settings time zone drives time.* conditions, imports refuse dangling result names,
// syslog over TLS trusts a pasted CA, and FreeRADIUS restarts back off only while crashing.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import tls from 'node:tls';
import { openDatabase, now } from '../src/db/database.js';
import { createSecretBox } from '../src/lib/secrets.js';
import { hashPassword } from '../src/lib/passwords.js';
import { createIdentity } from '../src/policy/identity.js';
import { createEngine } from '../src/policy/engine.js';
import { timeOf, isTimeZone } from '../src/policy/clock.js';
import { checkCaBundle } from '../src/lib/pem.js';
import { createSyslogForwarder } from '../src/logs/syslog.js';
import { createCertificateStore } from '../src/radius/certificates.js';
import { createSupervisor } from '../src/radius/supervisor.js';
import { seed } from '../src/seed.js';
import { tempDir } from './helpers.js';

function labEngine(timeZone = () => '') {
  const db = openDatabase(':memory:');
  seed(db, 'lab');
  db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', 'waf1', hashPassword('Lab-Passw0rd!'), '["waf-admins"]', now(), now());
  const identity = createIdentity({ db, box: createSecretBox(crypto.randomBytes(32)), lockout: () => ({ attempts: 2, minutes: 15 }) });
  return { db, engine: createEngine({ db, identity, timeZone }) };
}
const request = (protocol = 'radius') => ({ request: { protocol, service: 'device-admin', method: 'pap' }, device: { name: 'bigip1', vendor: 'f5-bigip', ip: '10.1.1.5' },
  identity: { username: 'waf1' }, endpoint: {}, radius: {}, tacacs: {} });

test('a simulation with wrong passwords changes no lockout counter, timestamp or rule hit', async () => {
  const { db, engine } = labEngine();
  const before = db.get('SELECT failed_count, locked_until, last_auth_at FROM users');
  const hits = () => db.get('SELECT SUM(hits) AS n FROM policy_rules').n;
  const hitsBefore = hits();
  for (let i = 0; i < 3; i++) assert.equal((await engine.decide(request(), { password: 'wrong', dryRun: true })).reasonCode, 'BAD_PASSWORD');
  assert.equal((await engine.decide(request(), { password: 'Lab-Passw0rd!', dryRun: true })).outcome, 'accept', 'not locked by the simulations');
  assert.deepEqual(db.get('SELECT failed_count, locked_until, last_auth_at FROM users'), before);
  assert.equal(hits(), hitsBefore);
  for (let i = 0; i < 2; i++) await engine.decide(request(), { password: 'wrong' });
  assert.equal((await engine.decide(request(), { password: 'Lab-Passw0rd!' })).reasonCode, 'ACCOUNT_LOCKED', 'real logins still lock');
});

test('a protocol without a result type is refused before any identity source is asked', async () => {
  const { db, engine } = labEngine();
  const decision = await engine.decide(request('kerberos'), { password: 'wrong' });
  assert.equal(decision.outcome, 'reject');
  assert.equal(decision.reasonCode, 'UNKNOWN_PROTOCOL');
  assert.equal(db.get('SELECT failed_count FROM users').failed_count, 0);
});

test('time.* conditions follow the Settings time zone, or the server clock when unset', async () => {
  const instant = new Date('2026-12-17T22:30:00Z');
  assert.deepEqual(timeOf(instant, 'Asia/Dubai'), { hour: 2, weekday: 'fri' });
  assert.deepEqual(timeOf(instant, 'UTC'), { hour: 22, weekday: 'thu' });
  assert.deepEqual(timeOf(new Date('2026-12-17T00:15:00Z'), 'UTC'), { hour: 0, weekday: 'thu' }, 'midnight is hour 0, not 24');
  assert.deepEqual(timeOf(instant, ''), { hour: instant.getHours(), weekday: instant.toLocaleDateString('en-US', { weekday: 'short' }).toLowerCase() });
  assert.ok(isTimeZone('Asia/Dubai') && !isTimeZone('Mars/Base'));
  const context = request();
  const before = timeOf(new Date(), 'Asia/Dubai');
  await labEngine(() => 'Asia/Dubai').engine.decide(context, { password: 'Lab-Passw0rd!' });
  const after = timeOf(new Date(), 'Asia/Dubai');
  assert.ok([before, after].some((expected) => expected.hour === context.time.hour && expected.weekday === context.time.weekday), JSON.stringify(context.time));
});

test('syslog over TLS trusts a pasted CA; a bad bundle is refused when saving', async (t) => {
  const store = createCertificateStore({ dataDir: tempDir(), serverName: 'localhost' });
  const paths = store.ensure();
  const caPem = fs.readFileSync(paths.ca, 'utf8');
  assert.equal(checkCaBundle(''), '');
  assert.equal(checkCaBundle(caPem), '');
  assert.match(checkCaBundle('hello'), /PEM blocks/);
  assert.match(checkCaBundle(`${caPem}\nextra text`), /no other text/);
  assert.match(checkCaBundle('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----'), /not a valid certificate/);
  const lines = [];
  const server = tls.createServer({ key: fs.readFileSync(paths.key), cert: fs.readFileSync(paths.cert) }, (socket) => socket.on('data', (chunk) => lines.push(chunk.toString())));
  await new Promise((resolve) => server.listen(0, resolve));
  t.after(() => server.close());
  const send = async (settings) => {
    const syslog = createSyslogForwarder({ warn() {} });
    syslog.configure({ enabled: true, host: 'localhost', port: server.address().port, protocol: 'tls', format: 'json', ...settings });
    syslog.forward({ ts: now(), protocol: 'radius', kind: 'authentication', outcome: 'pass', username: 'ann' });
    for (let i = 0; i < 100 && !lines.length && !syslog.stats().lastError; i++) await new Promise((r) => setTimeout(r, 20));
    return syslog.stats();
  };
  assert.match((await send({})).lastError, /certificate/i, 'the built-in CA is not a public root');
  assert.equal(lines.length, 0);
  assert.equal((await send({ caPem })).lastError, '');
  assert.match(lines.join(''), /"username":"ann"/);
});

test('FreeRADIUS restarts back off while crashing and start fast again after a stable run', async (t) => {
  const run = async (stableRunMs) => {
    const delays = [];
    const dir = tempDir();
    // node rejects radiusd's command-line flags and exits at once: a crashing radiusd.
    const config = { radiusEnabled: true, runDir: dir, radiusAuthPort: 0, radiusAcctPort: 0, radiusDebug: false, freeradius: { bin: process.execPath, libDir: dir, dictDir: dir } };
    const log = { warn() {}, error: (text) => { const m = /restarting in (\d+)s/.exec(text); if (m) delays.push(Number(m[1])); } };
    const supervisor = createSupervisor({ config, restBase: 'http://127.0.0.1:1/x', certs: () => ({ ca: 'ca', cert: 'cert', key: 'key' }), log, stableRunMs });
    supervisor.start();
    for (let i = 0; i < 400 && delays.length < 2; i++) await new Promise((r) => setTimeout(r, 25));
    await supervisor.stop();
    return delays.slice(0, 2);
  };
  assert.deepEqual(await run(60_000), [2, 4], 'crash after crash doubles the wait');
  assert.deepEqual(await run(0), [2, 2], 'every run counted as stable: the wait starts again at 2 s');
});
