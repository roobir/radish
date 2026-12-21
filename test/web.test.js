// Web API end to end on a full Radish instance: first-run setup, sessions and CSRF, roles and
// onboarding, CRUD validation, secrets never returned, simulator, export/import, lockout.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRadish } from '../src/app.js';
import { testConfig, quietLog, client } from './helpers.js';

async function startRadish(t, overrides = {}) {
  const config = await testConfig({ radiusEnabled: false, ...overrides });
  const radish = createRadish(config, quietLog);
  const { http } = await radish.start();
  t.after(() => radish.stop());
  return { radish, base: `http://127.0.0.1:${http.port}`, config };
}

async function signedIn(t) {
  const started = await startRadish(t);
  const api = client(started.base);
  const setup = await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' });
  assert.equal(setup.status, 200);
  return { ...started, api };
}

test('setup needs the token, then sessions, CSRF and security headers apply', async (t) => {
  const { base } = await startRadish(t);
  const api = client(base);
  const first = await api.get('/api/session');
  assert.equal(first.data.needsSetup, true);
  assert.match(first.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(first.headers.get('x-frame-options'), 'DENY');
  assert.equal((await api.post('/api/setup', { token: 'wrong', username: 'root-admin', password: 'Super-Secret-123' })).status, 403);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'short' })).status, 400);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' })).status, 200);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'x2', password: 'Super-Secret-123' })).status, 409);
  api.setCsrf('');
  assert.equal((await api.post('/api/r/identity_groups', { name: 'no-csrf' })).status, 403);
  assert.equal((await client(base).get('/api/r/devices')).status, 401);
});

test('devices: validation, secrets stored encrypted and never returned, snippet hides secrets', async (t) => {
  const { api, radish } = await signedIn(t);
  assert.equal((await api.post('/api/r/devices', { name: 'bad', address: '10.0.0.300', vendor: 'f5-bigip' })).status, 400);
  const created = await api.post('/api/r/devices', { name: 'bigip-01', address: '10.10.1.5', vendor: 'f5-bigip', radius_secret: 'Lab-Radius-Secret-1', tacacs_key: 'Lab-Tacacs-Key-001' });
  assert.equal(created.status, 200, JSON.stringify(created.data));
  assert.equal(created.data.radius_secret_set, true);
  assert.ok(!JSON.stringify(created.data).includes('Lab-Radius-Secret-1'));
  const row = radish.db.get('SELECT radius_secret_enc FROM devices WHERE name = ?', 'bigip-01');
  assert.match(row.radius_secret_enc, /^v1:/);
  const updated = await api.put(`/api/r/devices/${created.data.id}`, { location: 'DC1', radius_secret: '' });
  assert.equal(updated.data.radius_secret_set, true, 'an empty secret on update keeps the old one');
  const snippet = await api.get(`/api/devices/${created.data.id}/snippet`);
  assert.match(snippet.data.radius, /create auth radius-server radish_primary/);
  assert.match(snippet.data.radius, /<radius-shared-secret>/);
  const revealed = await api.get(`/api/devices/${created.data.id}/snippet?reveal=1`);
  assert.match(revealed.data.radius, /Lab-Radius-Secret-1/);
  assert.equal((await api.post('/api/r/devices', { name: 'bigip-01', address: '10.10.1.6', vendor: 'f5-bigip' })).status, 409);
});

test('profiles: attribute names are checked against the FreeRADIUS dictionaries', async (t) => {
  const { api, config } = await signedIn(t);
  const good = await api.post('/api/r/radius_profiles', { name: 'Custom F5', vendor: 'f5-bigip', attributes: [{ name: 'F5-LTM-User-Role', value: '810' }] });
  assert.equal(good.status, 200);
  const typo = await api.post('/api/r/radius_profiles', { name: 'Typo', attributes: [{ name: 'F5-LTM-User-Roll', value: '800' }] });
  assert.equal(typo.status, config.freeradiusFound ? 400 : 200);
  if (config.freeradiusFound) assert.match(typo.data.error, /not in the FreeRADIUS dictionaries/);
  assert.equal((await api.post('/api/r/radius_profiles', { name: 'Bad name', attributes: [{ name: 'x y', value: '1' }] })).status, 400);
});

test('onboarding: a new admin must change the password and readonly cannot write', async (t) => {
  const { api, base } = await signedIn(t);
  assert.equal((await api.post('/api/admins', { username: 'noc-viewer', role: 'readonly', password: 'Temp-Password-123' })).status, 200);
  const viewer = client(base);
  assert.equal((await viewer.post('/api/login', { username: 'noc-viewer', password: 'Temp-Password-123' })).data.admin.mustChange, true);
  assert.equal((await viewer.get('/api/r/devices')).status, 403);
  assert.equal((await viewer.post('/api/me/password', { current: 'Temp-Password-123', password: 'Viewer-Password-456' })).status, 200);
  assert.equal((await viewer.get('/api/r/devices')).status, 200);
  assert.equal((await viewer.post('/api/r/identity_groups', { name: 'nope' })).status, 403);
  assert.equal((await viewer.get('/api/admins')).status, 403);
  const admins = (await api.get('/api/admins')).data.items;
  const self = admins.find((a) => a.username === 'root-admin');
  assert.equal((await api.put(`/api/admins/${self.id}`, { role: 'admin' })).status, 400, 'the last superadmin cannot demote itself');
});

test('simulator, export without secrets, and import round trip', async (t) => {
  const { api } = await signedIn(t);
  await api.post('/api/r/users', { username: 'waf1', password: 'Waf-Password-1', groups: ['waf-admins'] });
  await api.post('/api/r/devices', { name: 'bigip-02', address: '10.10.1.7', vendor: 'f5-bigip', radius_secret: 'Another-Secret-22' });
  const device = (await api.get('/api/r/devices')).data.items[0];
  const sim = await api.post('/api/simulate', { protocol: 'radius', method: 'pap', deviceId: device.id, username: 'waf1', password: 'Waf-Password-1' });
  assert.equal(sim.data.outcome, 'accept');
  assert.equal(sim.data.profile, 'F5 WAF Application Security Administrator');
  const exported = await api.get('/api/export');
  assert.equal(exported.data.format, 'radish-config/1');
  const text = JSON.stringify(exported.data);
  assert.ok(!text.includes('Another-Secret-22') && !text.includes('scrypt$') && !text.includes('v1:'));
  const imported = await api.post('/api/import', exported.data);
  assert.equal(imported.status, 200, JSON.stringify(imported.data));
  assert.ok(imported.data.counts.policy_rules > 0);
  const deviceAfter = (await api.get(`/api/r/devices/${device.id}`)).data;
  assert.equal(deviceAfter.radius_secret_set, true, 'import keeps existing secrets');
});

test('login lockout after repeated failures', async (t) => {
  const { base } = await signedIn(t);
  const attacker = client(base);
  for (let i = 0; i < 5; i++) assert.equal((await attacker.post('/api/login', { username: 'root-admin', password: `wrong-${i}` })).status, 401);
  assert.equal((await attacker.post('/api/login', { username: 'root-admin', password: 'Super-Secret-123' })).status, 429);
});

test('device types: catalogue, editable configuration with reset, per-device fill', async (t) => {
  const { api } = await signedIn(t);
  const { items } = (await api.get('/api/templates')).data;
  for (const key of ['f5-bigip', 'paloalto-panorama', 'checkpoint-sms', 'opnsense', 'proxmox-ve', 'linux-rhel']) assert.ok(items.some((i) => i.key === key && i.guide?.steps?.length), key);
  const device = (await api.post('/api/r/devices', { name: 'pve-01', address: '10.1.1.21', vendor: 'proxmox-ve', radius_secret: 'Proxmox-Secret-001' })).data;
  assert.equal((await api.put('/api/templates/proxmox-ve/config', { radius: 'radius {{server}} {{secret}}' })).data.customized, true);
  assert.equal((await api.get('/api/templates/proxmox-ve')).data.config.custom.radius, 'radius {{server}} {{secret}}');
  assert.match((await api.get(`/api/devices/${device.id}/snippet?reveal=1`)).data.radius, /radius .* Proxmox-Secret-001$/);
  assert.equal((await api.put('/api/templates/proxmox-ve/config', { radius: '', tacacs: '' })).data.customized, false);
  assert.match((await api.get(`/api/devices/${device.id}/snippet`)).data.radius, /pam_radius_auth/);
  assert.equal((await api.get('/api/templates/nope')).status, 404);

  // Policy tab: not covered, create the suggestion with a renamed group, then a duplicate name is refused.
  assert.deepEqual((await api.get('/api/templates/labber-pve')).data.policy.sets, []);
  const created = await api.post('/api/templates/labber-pve/policy', { groups: { 'labber-admins': 'NetSec-Labber-Admins' } });
  assert.deepEqual([created.status, created.data.sets, created.data.groups], [200, 1, 3]);
  const [set] = (await api.get('/api/templates/labber-pve')).data.policy.sets;
  // 0.2.5: the read-only rule gets an agent twin at the top of the set.
  assert.deepEqual(set.rules.map((r) => [r.name, r.radius]), [['Agents: Read-only', 'labber-pve read-only (Class labber-readonly)'], ['Admins', 'labber-pve admin (Class labber-admin)'], ['Operators', 'labber-pve operator (Class labber-operator)'], ['Read-only', 'labber-pve read-only (Class labber-readonly)'], ['Default', 'DenyAccess']]);
  assert.equal(set.rules[1].conditions.items[0].value, 'NetSec-Labber-Admins');
  assert.equal(created.data.agentRules, 1);
  assert.equal((await api.post('/api/templates/labber-pve/policy', {})).status, 409);
});

test('start fails fast and cleans up when a port is already taken', async () => {
  const net = await import('node:net');
  const config = await testConfig({ radiusEnabled: false });
  const blocker = net.createServer();
  await new Promise((resolve) => blocker.listen(config.httpPort, '127.0.0.1', resolve));
  try {
    const radish = createRadish(config, quietLog);
    await assert.rejects(radish.start(), /could not listen: .*EADDRINUSE/);
    await radish.stop();
  } finally {
    blocker.close();
  }
});
