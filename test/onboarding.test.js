// Internal-user lockout, schema migration of an older database, CSV bulk import and the
// validation that guards JSON configuration imports.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { openDatabase, now } from '../src/db/database.js';
import { createSecretBox } from '../src/lib/secrets.js';
import { hashPassword } from '../src/lib/passwords.js';
import { createIdentity } from '../src/policy/identity.js';
import { parseCsv } from '../src/lib/csv.js';
import { createRadish } from '../src/app.js';
import { testConfig, quietLog, client, tempDir } from './helpers.js';

test('internal users lock after repeated wrong passwords and unlock after the window', async () => {
  const db = openDatabase(':memory:');
  const identity = createIdentity({ db, box: createSecretBox(crypto.randomBytes(32)), lockout: () => ({ attempts: 3, minutes: 15 }) });
  db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', 'ops1', hashPassword('Right-Pass-1'), '[]', now(), now());
  for (let i = 0; i < 3; i++) assert.equal((await identity.authenticate(['internal'], 'ops1', 'wrong')).status, 'bad_password');
  assert.equal((await identity.authenticate(['internal'], 'ops1', 'Right-Pass-1')).status, 'locked', 'the right password is refused while locked');
  db.run("UPDATE users SET locked_until = '2000-01-01T00:00:00.000Z'");
  assert.equal((await identity.authenticate(['internal'], 'ops1', 'Right-Pass-1')).status, 'ok');
  const row = db.get('SELECT failed_count, last_auth_at FROM users');
  assert.equal(row.failed_count, 0);
  assert.ok(row.last_auth_at);
});

test('an older database gains the new columns on open', () => {
  const file = path.join(tempDir(), 'old.db');
  const old = new DatabaseSync(file);
  old.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT, nt_hash_enc TEXT, enable_hash TEXT, groups TEXT NOT NULL DEFAULT '[]', allow_peap INTEGER NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, expires_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)");
  old.close();
  const db = openDatabase(file);
  const columns = db.all('PRAGMA table_info(users)').map((c) => c.name);
  for (const column of ['failed_count', 'locked_until', 'last_auth_at']) assert.ok(columns.includes(column), column);
  db.close();
});

test('CSV parser handles quotes, commas, newlines and CRLF', () => {
  const { header, records } = parseCsv('username,description\r\n"a,b","say ""hi""\nthere"\r\n\r\nc,d\n');
  assert.deepEqual(header, ['username', 'description']);
  assert.equal(records[0].values.username, 'a,b');
  assert.equal(records[0].values.description, 'say "hi"\nthere');
  assert.equal(records[1].line, 3);
  assert.throws(() => parseCsv('a\n"unterminated'), /inside a quoted field/);
});

test('CSV import: all-or-nothing validation, dry run, create and update', async (t) => {
  const config = await testConfig({ radiusEnabled: false });
  const radish = createRadish(config, quietLog);
  const { http } = await radish.start();
  t.after(() => radish.stop());
  const api = client(`http://127.0.0.1:${http.port}`);
  await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' });
  assert.match((await api.get('/api/import/csv/users/template')).data.header, /^username,password/);

  const bad = await api.post('/api/import/csv/users', { csv: 'username,password,groups\nok1,Good-Pass-1,readonly\nbad user,short,\n' });
  assert.equal(bad.status, 400);
  assert.equal(bad.data.details[0].line, 3);
  assert.equal(radish.db.get('SELECT COUNT(*) AS n FROM users').n, 0, 'nothing written when a row fails');

  const csv = 'username,password,groups,description\nnoc1,Noc-Pass-111,readonly;netsec-admins,"NOC, shift A"\nnoc2,Noc-Pass-222,readonly,\n';
  assert.deepEqual((await api.post('/api/import/csv/users', { csv, dryRun: true })).data, { created: 2, updated: 0, dryRun: true });
  assert.equal(radish.db.get('SELECT COUNT(*) AS n FROM users').n, 0);
  assert.equal((await api.post('/api/import/csv/users', { csv })).data.created, 2);
  const noc1 = radish.db.get("SELECT * FROM users WHERE username = 'noc1'");
  assert.deepEqual(JSON.parse(noc1.groups), ['readonly', 'netsec-admins']);
  assert.equal(noc1.description, 'NOC, shift A');
  assert.equal((await api.post('/api/import/csv/users', { csv: 'username,description\nnoc1,updated\n' })).data.updated, 1);
  assert.match(radish.db.get("SELECT password_hash FROM users WHERE username = 'noc1'").password_hash, /^scrypt\$/, 'update without password keeps it');

  const devices = await api.post('/api/import/csv/devices', { csv: 'name,address,vendor,radius_secret\nbigip-9,10.9.9.9,f5-bigip,Csv-Radius-Secret-1\n' });
  assert.equal(devices.data.created, 1);
  assert.match(radish.db.get("SELECT radius_secret_enc FROM devices WHERE name = 'bigip-9'").radius_secret_enc, /^v1:/);
  assert.equal((await api.post('/api/import/csv/endpoints', { csv: 'mac,group_name\nAA-BB-CC-00-11-22,printers\n' })).data.created, 1);
  assert.equal((await api.post('/api/import/csv/radius_profiles', { csv: 'name\nx\n' })).status, 404);

  const exported = (await api.get('/api/export')).data;
  exported.policy_rules[0].conditions = { match: 'all', items: [{ attr: 'bad attr', op: 'nope', value: '' }] };
  exported.devices.push({ name: 'evil', address: 'not-an-ip', vendor: 'f5-bigip' });
  const refused = await api.post('/api/import', exported);
  assert.equal(refused.status, 400);
  assert.match(refused.data.error, /import refused/);
  assert.equal(radish.db.get("SELECT COUNT(*) AS n FROM devices WHERE name = 'evil'").n, 0);
});

test('adding a sample policy to a configured system only adds what is missing', async () => {
  const { seed, addPlan } = await import('../src/seed.js');
  const db = openDatabase(':memory:');
  seed(db, 'f5-waf');
  db.run("UPDATE radius_profiles SET description = 'edited' WHERE name = 'DenyAccess'");
  const added = db.transaction(() => addPlan(db, 'enterprise'));
  assert.ok(added.sets >= 4 && added.profiles > 0);
  assert.equal(db.get("SELECT description FROM radius_profiles WHERE name = 'DenyAccess'").description, 'edited');
  const order = db.all('SELECT name FROM policy_sets ORDER BY position, id').map((s) => s.name);
  assert.equal(order.at(-1), 'Default');
  assert.ok(order.indexOf('Panorama Admin') < order.indexOf('Default'));
  assert.deepEqual(db.transaction(() => addPlan(db, 'enterprise')), { profiles: 0, groups: 0, sets: 0 }, 'a second run adds nothing');
});
