// Fixes from the 0.2.0 code review: TACACS+ enable passwords count toward the lockout, an
// admin's TOTP code cannot be replayed, and a hand-edited import with missing columns or a
// malformed identity source list is handled cleanly instead of failing half-way.
import test from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase } from '../src/db/database.js';
import { createSecretBox } from '../src/lib/secrets.js';
import { hashPassword } from '../src/lib/passwords.js';
import { createIdentity } from '../src/policy/identity.js';
import { totpCode } from '../src/lib/totp.js';
import { createRadish } from '../src/app.js';
import { testConfig, quietLog, client } from './helpers.js';
import crypto from 'node:crypto';

test('wrong TACACS+ enable passwords lock the account like wrong login passwords', () => {
  const db = openDatabase(':memory:');
  const identity = createIdentity({ db, box: createSecretBox(crypto.randomBytes(32)), lockout: () => ({ attempts: 3, minutes: 15 }) });
  const t = new Date().toISOString();
  db.run('INSERT INTO users (username, password_hash, enable_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', 'eve', hashPassword('login-pass-1'), hashPassword('enable-pass-1'), t, t);
  for (let i = 0; i < 3; i += 1) assert.equal(identity.checkEnable('eve', 'guess').ok, false);
  const locked = identity.checkEnable('eve', 'enable-pass-1');
  assert.equal(locked.ok, false, 'the right enable password is refused while locked');
  assert.equal(locked.locked, true);
  db.run("UPDATE users SET locked_until = NULL WHERE username = 'eve'");
  assert.equal(identity.checkEnable('eve', 'enable-pass-1').ok, true);
  assert.equal(db.get("SELECT failed_count FROM users WHERE username = 'eve'").failed_count, 0, 'success resets the counter');
});

async function started(t) {
  const config = await testConfig({ radiusEnabled: false });
  const radish = createRadish(config, quietLog);
  const { http } = await radish.start();
  t.after(() => radish.stop());
  const base = `http://127.0.0.1:${http.port}`;
  const api = client(base);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' })).status, 200);
  return { api, base, radish };
}

test('an admin TOTP code works once; replaying it is refused', async (t) => {
  const { api, base } = await started(t);
  const start = await api.post('/api/me/totp/start', { password: 'Super-Secret-123' });
  assert.equal((await api.post('/api/me/totp/confirm', { code: totpCode(start.data.secret) })).status, 200);
  const code = totpCode(start.data.secret);
  const first = await client(base).post('/api/login', { username: 'root-admin', password: 'Super-Secret-123', code });
  assert.equal(first.status, 200);
  const replay = await client(base).post('/api/login', { username: 'root-admin', password: 'Super-Secret-123', code });
  assert.equal(replay.status, 401, 'the same code is refused the second time');
});

test('import: a missing column keeps its default, a string identity source list is refused', async (t) => {
  const { api, radish } = await started(t);
  const ok = await api.post('/api/import', { format: 'radish-config/1', policy_sets: [{ name: 'Hand written', conditions: { match: 'all', items: [] } }] });
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  const row = radish.db.get("SELECT enabled, identity_sources, position FROM policy_sets WHERE name = 'Hand written'");
  assert.deepEqual([row.enabled, JSON.parse(row.identity_sources), row.position], [1, ['internal'], 100]);
  const bad = await api.post('/api/import', { format: 'radish-config/1', policy_sets: [{ name: 'Broken', identity_sources: 'internal' }] });
  assert.equal(bad.status, 400);
  assert.match(bad.data.error, /identity_sources/);
  const noName = await api.post('/api/import', { format: 'radish-config/1', devices: [{ address: '10.0.0.1', vendor: 'generic' }] });
  assert.equal(noName.status, 400);
  assert.match(noName.data.error, /missing name/);
});
