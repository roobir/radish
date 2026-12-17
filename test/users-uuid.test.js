// Stable user identities (0.1.8, groundwork for OIDC): users of an older database get a uuid on
// the first start, new users get one on any insert path, nobody can change it, and export /
// import carry it without ever moving one person's identity to another.
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openDatabase } from '../src/db/database.js';
import { createRadish } from '../src/app.js';
import { testConfig, quietLog, client, tempDir } from './helpers.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

test('users of a 0.1.7 database get a uuid on first open, once, and keep their data', () => {
  const file = path.join(tempDir(), 'radish-0.1.7.db');
  const old = new DatabaseSync(file);
  old.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT, nt_hash_enc TEXT, enable_hash TEXT,
    groups TEXT NOT NULL DEFAULT '[]', allow_peap INTEGER NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, expires_at TEXT,
    failed_count INTEGER NOT NULL DEFAULT 0, locked_until TEXT, last_auth_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`);
  for (const name of ['waf1', 'noc1', 'fgt-admin']) old.prepare("INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, 'scrypt$keep', '[\"g\"]', 't', 't')").run(name);
  old.close();
  const db = openDatabase(file);
  const first = db.all('SELECT username, uuid, password_hash, groups, email, display_name FROM users ORDER BY id');
  assert.equal(first.length, 3);
  for (const user of first) {
    assert.match(user.uuid, UUID, user.username);
    assert.equal(user.password_hash, 'scrypt$keep');
    assert.equal(user.groups, '["g"]');
    assert.equal(user.email, '');
    assert.equal(user.display_name, '');
  }
  assert.equal(new Set(first.map((user) => user.uuid)).size, 3);
  db.close();
  const again = openDatabase(file);
  assert.deepEqual(again.all('SELECT username, uuid FROM users ORDER BY id').map((row) => ({ ...row })), first.map(({ username, uuid }) => ({ username, uuid })), 'a restart never re-assigns');
  assert.throws(() => again.run("UPDATE users SET uuid = '00000000-0000-4000-8000-000000000000' WHERE username = 'waf1'"), /a user uuid never changes/);
  again.close();
});

test('API: new users get a uuid, it survives a rename and cannot be set or changed', async (t) => {
  const config = await testConfig({ radiusEnabled: false });
  const radish = createRadish(config, quietLog);
  const { http } = await radish.start();
  t.after(() => radish.stop());
  const api = client(`http://127.0.0.1:${http.port}`);
  await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' });
  const created = await api.post('/api/r/users', { username: 'ann', password: 'Ann-Password-1', email: 'ann@example.com', display_name: 'Ann Example', uuid: '11111111-1111-4111-8111-111111111111' });
  assert.equal(created.status, 200, JSON.stringify(created.data));
  const { id, uuid } = created.data;
  assert.match(uuid, UUID);
  assert.notEqual(uuid, '11111111-1111-4111-8111-111111111111', 'a uuid in the request is ignored');
  assert.equal(created.data.email, 'ann@example.com');
  const renamed = await api.put(`/api/r/users/${id}`, { username: 'ann.example', uuid: '22222222-2222-4222-8222-222222222222' });
  assert.equal(renamed.data.username, 'ann.example');
  assert.equal(renamed.data.uuid, uuid);
  assert.equal((await api.post('/api/r/users', { username: 'bob', password: 'Bob-Password-1', email: 'not-an-email' })).status, 400);

  const exported = (await api.get('/api/export')).data;
  const ann = exported.users.find((user) => user.username === 'ann.example');
  assert.deepEqual({ uuid: ann.uuid, email: ann.email, display_name: ann.display_name }, { uuid, email: 'ann@example.com', display_name: 'Ann Example' });
  // Same person under a new name (uuid taken here) and a new person with a free exported uuid.
  const free = '33333333-3333-4333-8333-333333333333';
  exported.users = [{ ...ann, username: 'ann.copy' }, { username: 'carol', uuid: free, groups: [], enabled: true }, { ...ann, email: undefined, display_name: undefined, groups: ['changed'] }];
  const imported = await api.post('/api/import', exported);
  assert.equal(imported.status, 200, JSON.stringify(imported.data));
  assert.equal(imported.data.counts.users_with_new_uuid, 1);
  const byName = Object.fromEntries(radish.db.all('SELECT username, uuid, email, display_name, groups FROM users').map((row) => [row.username, row]));
  assert.notEqual(byName['ann.copy'].uuid, uuid, 'a taken uuid is never shared');
  assert.match(byName['ann.copy'].uuid, UUID);
  assert.equal(byName.carol.uuid, free);
  assert.equal(byName['ann.example'].uuid, uuid, 'an existing user keeps theirs');
  assert.equal(byName['ann.example'].email, 'ann@example.com', 'absent fields in an older export are kept');
  assert.equal(byName['ann.example'].groups, '["changed"]');
  assert.equal((await api.post('/api/import', { ...exported, users: [{ username: 'dave', uuid: 'nope' }] })).status, 400);
});
