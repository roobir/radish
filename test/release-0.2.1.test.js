// 0.2.1: lists come back by name (case-insensitive) instead of creation order; one names-only
// options request feeds every dropdown, with user and endpoint groups apart; renaming a group
// keeps its members; HEAD is answered like GET; the policy steps show the user's groups.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRadish } from '../src/app.js';
import { testConfig, quietLog, client } from './helpers.js';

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

test('lists are sorted by name, case-insensitive; policy sets keep their order', async (t) => {
  const { api } = await started(t);
  for (const [name, address] of [['zeta-fw', '192.0.2.3'], ['Alpha-sw', '192.0.2.1'], ['beta-rtr', '192.0.2.2']]) {
    assert.equal((await api.post('/api/r/devices', { name, address, vendor: 'generic' })).status, 200);
  }
  assert.deepEqual((await api.get('/api/r/devices')).data.items.map((d) => d.name), ['Alpha-sw', 'beta-rtr', 'zeta-fw']);
  const sets = (await api.get('/api/r/policy_sets')).data.items;
  assert.deepEqual(sets.map((s) => s.position), [...sets.map((s) => s.position)].sort((a, b) => a - b));
});

test('options: one request, names only, sorted, user and endpoint groups apart', async (t) => {
  const { api } = await started(t);
  await api.post('/api/r/identity_groups', { name: 'aaa-team', kind: 'user' });
  const options = (await api.get('/api/options')).data;
  const users = options.suggestions.user_groups;
  assert.equal(users[0], 'aaa-team');
  assert.deepEqual(users, [...users].sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' })));
  assert.ok(!users.includes('printers'), 'endpoint groups are not offered for users');
  assert.ok(options.suggestions.endpoint_groups.includes('printers'));
  assert.deepEqual(Object.keys(options.refs[`radius_profiles`][0]).sort(), ['id', 'name'], 'no full rows');
  assert.deepEqual(options.suggestions.identity_sources, ['internal']);
});

test('renaming an identity group keeps its users and endpoints in it', async (t) => {
  const { api, radish } = await started(t);
  const group = (await api.get('/api/r/identity_groups')).data.items.find((g) => g.name === 'netsec-admins');
  await api.post('/api/r/users', { username: 'carol', password: 'carol-password-1', groups: ['NetSec-Admins', 'corp-users'] });
  assert.equal((await api.put(`/api/r/identity_groups/${group.id}`, { name: 'netsec-administrators' })).status, 200);
  assert.deepEqual(JSON.parse(radish.db.get("SELECT groups FROM users WHERE username = 'carol'").groups), ['netsec-administrators', 'corp-users']);
  const printers = (await api.get('/api/r/identity_groups')).data.items.find((g) => g.name === 'printers');
  await api.post('/api/r/endpoints', { mac: 'aa:bb:cc:dd:ee:01', group_name: 'printers' });
  await api.put(`/api/r/identity_groups/${printers.id}`, { name: 'printers-floor1' });
  assert.equal(radish.db.get("SELECT group_name FROM endpoints WHERE mac = 'aa:bb:cc:dd:ee:01'").group_name, 'printers-floor1');
});

test('HEAD is answered like GET, without a body', async (t) => {
  const { base } = await started(t);
  const head = await fetch(`${base}/healthz`, { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');
  assert.equal((await fetch(`${base}/`, { method: 'HEAD' })).status, 200);
});

test('the policy steps name the groups the rules tested', async (t) => {
  const { api } = await started(t);
  await api.post('/api/r/users', { username: 'dave', password: 'dave-password-1', groups: ['corp-users'] });
  const result = await api.post('/api/simulate', { protocol: 'radius', method: 'pap', username: 'dave', password: 'dave-password-1' });
  assert.ok(result.data.steps.includes('Groups: corp-users'), result.data.steps.join(' | '));
});
