// Internal agents and the policy around them: where the "Agents: …" rules go and when they are
// made, device "last seen" and export/import of the 0.2.5 fields, sample plans, defaults.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startWithAgent } from './agents-helpers.js';

test('agents: agent rules go above a rule an admin put at position 1, and are added once', async (t) => {
  const { api, radish } = await startWithAgent(t);
  const set = (await api.post('/api/r/policy_sets', { name: 'Custom set', position: 50, conditions: { match: 'all', items: [{ attr: 'device.name', op: 'equals', value: 'nothing' }] } })).data;
  const profile = (await api.get('/api/r/radius_profiles')).data.items.find((item) => item.name === 'F5 Administrator');
  assert.equal((await api.post('/api/r/policy_rules', { policy_set_id: set.id, name: 'Writers', position: 1, radius_profile_id: profile.id, conditions: { match: 'all', items: [{ attr: 'identity.groups', op: 'equals', value: 'agents-readonly' }] } })).status, 200);
  assert.equal((await api.post('/api/r/policy_rules', { policy_set_id: set.id, name: 'Read-only', position: 2, radius_profile_id: profile.id })).status, 200);
  assert.equal((await api.post('/api/agents/readonly-rules')).data.added, 1);
  const names = radish.db.all('SELECT name FROM policy_rules WHERE policy_set_id = ? ORDER BY position, id', set.id).map((row) => row.name);
  assert.deepEqual(names, ['Agents: Read-only', 'Writers', 'Read-only']);
  assert.equal((await api.post('/api/agents/readonly-rules')).data.added, 0);
});

test('agents: can-i is not device traffic, flags survive export, samples get agent rules', async (t) => {
  const { api, call, radish } = await startWithAgent(t);
  await call('POST', '/api/agent/can-i', { device: 'core-sw1' });
  assert.equal((await api.post('/api/r/oidc_clients', { name: 'Jenkins', client_id: 'jenkins', app_type: 'jenkins', redirect_uris: ['https://jenkins.example.test/cb'], accept_agent_tokens: true })).status, 200);
  const devices = (await api.get('/api/r/devices')).data.items;
  assert.equal(devices.find((device) => device.name === 'core-sw1').last_seen_at, null);
  const profile = (await api.get('/api/r/radius_profiles')).data.items[0];
  assert.equal((await api.put(`/api/r/radius_profiles/${profile.id}`, { read_only: true })).status, 200);
  const exported = (await api.get('/api/export')).data;
  assert.ok(exported.radius_profiles.some((item) => item.read_only === 1));
  assert.equal(exported.oidc_clients[0].accept_agent_tokens, 1);
  // The lab seed already holds the enterprise sets; remove them so the sample adds them anew.
  const { SEED_PLANS } = await import('../src/seed-plans.js');
  for (const set of SEED_PLANS.enterprise.sets) radish.db.run('DELETE FROM policy_sets WHERE name = ?', set.name);
  const sample = await api.post('/api/samples/enterprise');
  assert.equal(sample.status, 200, JSON.stringify(sample.data));
  assert.ok(sample.data.agentRules > 0, 'new sample sets get their agent rules');
});

test('agents: disabled read-only rules get no twin; new agents default to agents-readonly; import keeps sources', async (t) => {
  const { api, radish, agent } = await startWithAgent(t);
  const set = (await api.post('/api/r/policy_sets', { name: 'Off rules', position: 60, conditions: { match: 'all', items: [{ attr: 'device.name', op: 'equals', value: 'nothing' }] } })).data;
  assert.equal((await api.post('/api/r/policy_rules', { policy_set_id: set.id, name: 'Read-only', enabled: false })).status, 200);
  assert.equal((await api.post('/api/agents/readonly-rules')).data.added, 0);
  const fresh = await api.post('/api/r/agents', { username: 'second-agent', allowed_sources: ['127.0.0.1'] });
  assert.deepEqual(fresh.data.groups, ['agents-readonly']);
  const exported = (await api.get('/api/export')).data;
  exported.users.find((user) => user.username === 'vibe-agent').allowed_sources = [];
  exported.users.push({ username: 'vibe-agent-person', groups: [] });
  assert.equal((await api.post('/api/import', exported)).status, 200);
  assert.equal(radish.db.get('SELECT allowed_sources FROM users WHERE id = ?', agent.id).allowed_sources, '["127.0.0.1"]');
});
