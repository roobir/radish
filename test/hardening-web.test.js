// 0.1.8 changes seen through the web API: the simulator leaves users untouched, an import with a
// dangling result name is refused whole, Settings validate the time zone and syslog CA, the
// dashboard warns about ldap://, and the CSV log export defuses formula prefixes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRadish } from '../src/app.js';
import { testConfig, quietLog, client } from './helpers.js';

async function signedIn(t) {
  const config = await testConfig({ radiusEnabled: false });
  const radish = createRadish(config, quietLog);
  const { http } = await radish.start();
  t.after(() => radish.stop());
  const api = client(`http://127.0.0.1:${http.port}`);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' })).status, 200);
  return { radish, api };
}

test('the simulator does not lock out or touch the user it simulates', async (t) => {
  const { radish, api } = await signedIn(t);
  assert.equal((await api.post('/api/r/users', { username: 'waf1', password: 'Waf-Password-1', groups: ['waf-admins'] })).status, 200);
  for (let i = 0; i < 6; i++) assert.equal((await api.post('/api/simulate', { protocol: 'radius', method: 'pap', vendor: 'f5-bigip', username: 'waf1', password: 'wrong' })).data.reasonCode, 'BAD_PASSWORD');
  const row = radish.db.get("SELECT failed_count, locked_until, last_auth_at FROM users WHERE username = 'waf1'");
  assert.deepEqual({ ...row }, { failed_count: 0, locked_until: null, last_auth_at: null });
});

test('an import whose rule names a missing profile is refused and changes nothing', async (t) => {
  const { radish, api } = await signedIn(t);
  const exported = (await api.get('/api/export')).data;
  const rule = exported.policy_rules.find((item) => item.radius_profile);
  rule.radius_profile = 'Profile That Does Not Exist';
  exported.identity_groups.push({ name: 'added-by-the-refused-import', kind: 'user', description: '' });
  const refused = await api.post('/api/import', exported);
  assert.equal(refused.status, 400);
  assert.match(refused.data.error, /unknown RADIUS profile 'Profile That Does Not Exist'; nothing was imported/);
  assert.equal(radish.db.get("SELECT COUNT(*) AS n FROM identity_groups WHERE name = 'added-by-the-refused-import'").n, 0, 'rolled back');
});

test('settings refuse an unknown time zone and a broken syslog CA, and keep valid ones', async (t) => {
  const { api } = await signedIn(t);
  assert.equal((await api.put('/api/settings', { timeZone: 'Mars/Base' })).status, 400);
  assert.equal((await api.put('/api/settings', { syslog: { enabled: false, caPem: 'not a certificate' } })).status, 400);
  const saved = await api.put('/api/settings', { timeZone: 'Asia/Dubai' });
  assert.equal(saved.status, 200);
  assert.equal((await api.get('/api/settings')).data.timeZone, 'Asia/Dubai');
  assert.equal((await api.put('/api/settings', { timeZone: '' })).data.timeZone, '', 'empty = server clock again');
});

test('the dashboard and the LDAP test warn about ldap:// with passwords', async (t) => {
  const { api } = await signedIn(t);
  assert.deepEqual((await api.get('/api/dashboard')).data.warnings, []);
  const source = await api.post('/api/r/ldap_sources', { name: 'Lab AD', url: 'ldap://127.0.0.1:1', bind_dn: 'cn=svc,dc=lab', bind_password: 'Service-Pass-1', base_dn: 'dc=lab', timeout_ms: 500 });
  assert.equal(source.status, 200, JSON.stringify(source.data));
  const [warning] = (await api.get('/api/dashboard')).data.warnings;
  assert.match(warning, /^Lab AD: ldap:\/\/ sends the service account password and every user password unencrypted/);
  const tested = await api.post(`/api/ldap/${source.data.id}/test`, {});
  assert.equal(tested.data.ok, false);
  assert.equal(tested.data.warning, warning);
  await api.put(`/api/r/ldap_sources/${source.data.id}`, { url: 'ldaps://127.0.0.1:1' });
  assert.deepEqual((await api.get('/api/dashboard')).data.warnings, []);
});

test('the CSV log export defuses formula prefixes, tab and carriage return included', async (t) => {
  const { radish, api } = await signedIn(t);
  for (const username of ['=cmd()', '\tx', '\ry', '@SUM(1)', 'plain']) radish.logs.record({ protocol: 'radius', kind: 'authentication', outcome: 'fail', username });
  const csv = (await api.get('/api/logs/export.csv')).data;
  for (const cell of ["\"'=cmd()\"", "\"'\tx\"", "\"'\ry\"", "\"'@SUM(1)\"", '"plain"']) assert.ok(csv.includes(cell), JSON.stringify(cell));
});
