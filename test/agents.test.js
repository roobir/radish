// Internal agents (0.2.5) on a full Radish instance: generated credentials, scoped lists, source
// lock on every path, read-only by default, the briefing over REST and MCP, can-i, rotation and
// disabling. Client credentials: agents-oidc.test.js; policy rules and import: agents-policy.test.js.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startWithAgent } from './agents-helpers.js';

const deviceContext = (protocol, extra) => ({
  request: { protocol, service: 'device-admin', method: protocol === 'tacacs' ? 'ascii' : 'pap' },
  device: { name: 'bigip-01', vendor: 'f5-bigip', location: '', ip: '10.10.1.5' },
  identity: { username: 'vibe-agent' }, endpoint: {}, radius: {}, tacacs: {}, ...extra,
});

test('agents: generated credentials, required sources, kept apart from internal users', async (t) => {
  const { api, agent } = await startWithAgent(t);
  assert.match(agent.credentials.password, /^[A-Za-z0-9]{32}$/);
  assert.match(agent.credentials.token, /^rdsh_agent_[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(agent.allowed_sources, ['127.0.0.1']);
  assert.equal((await api.post('/api/r/agents', { username: 'no-sources', allowed_sources: [] })).status, 400);
  assert.equal((await api.post('/api/r/agents', { username: 'bad-sources', allowed_sources: ['not-an-ip'] })).status, 400);
  assert.deepEqual((await api.get('/api/r/agents')).data.items.map((item) => item.username), ['vibe-agent']);
  assert.ok(!(await api.get('/api/r/users')).data.items.some((item) => item.username === 'vibe-agent'));
  assert.equal((await api.get(`/api/r/users/${agent.id}`)).status, 404);
  assert.equal((await api.get(`/api/r/agents/${agent.id}`)).data.credentials, undefined);
  const csv = await api.post('/api/import/csv/users', { csv: 'username,password\nvibe-agent,Some-Password-1\n' });
  assert.equal(csv.status, 400);
  const exported = (await api.get('/api/export')).data.users.find((user) => user.username === 'vibe-agent');
  assert.equal(exported.kind, 'agent');
  assert.equal(JSON.stringify(exported).includes('api_token'), false);
});

test('agents: source lock on RADIUS and TACACS+, fail closed, no browser sign-in', async (t) => {
  const { radish, agent } = await startWithAgent(t);
  const decide = (context) => radish.engine.decide(context, { mode: 'password', password: agent.credentials.password, dryRun: true });
  assert.equal((await decide(deviceContext('radius', { radius: { 'Calling-Station-Id': '127.0.0.1' } }))).outcome, 'accept');
  const outside = await decide(deviceContext('radius', { radius: { 'Calling-Station-Id': '10.9.9.9' } }));
  assert.deepEqual([outside.outcome, outside.reasonCode], ['reject', 'AGENT_SOURCE']);
  assert.equal((await decide(deviceContext('radius', {}))).reasonCode, 'AGENT_SOURCE');
  assert.equal((await decide(deviceContext('radius', { radius: { 'Calling-Station-Id': 'aa-bb-cc-dd-ee-ff' } }))).reasonCode, 'AGENT_SOURCE');
  const tacacs = await decide(deviceContext('tacacs', { tacacs: { remote_address: '127.0.0.1' } }));
  assert.deepEqual([tacacs.outcome, tacacs.rule], ['accept', 'Agents: Read-only']);
  assert.equal((await decide(deviceContext('tacacs', { tacacs: { remote_address: '' } }))).reasonCode, 'AGENT_SOURCE');
  const browser = await decide({ ...deviceContext('oidc', { oidc: { client_id: 'x', client_ip: '127.0.0.1' } }), request: { protocol: 'oidc', service: 'app-login', method: 'password' } });
  assert.equal(browser.reasonCode, 'AGENT_BROWSER');
});

test('agents: read-only by default, briefing over REST, can-i with command sets', async (t) => {
  const { call, agentApi, api, radish } = await startWithAgent(t);
  const json = await agentApi(undefined, { accept: 'application/json' })('GET', '/api/agent/briefing');
  assert.equal(json.status, 200, JSON.stringify(json.data));
  assert.deepEqual(json.data.devices.map((d) => [d.name, d.access]), [['bigip-01', 'read-only'], ['core-sw1', 'read-only']]);
  assert.deepEqual(json.data.devices[0].via.map((v) => v.protocol), ['RADIUS', 'TACACS+']);
  const markdown = await call('GET', '/api/agent/briefing');
  assert.match(markdown.data, /# Radish briefing for vibe-agent/);
  assert.match(markdown.data, /### bigip-01 \(F5 BIG-IP\)/);
  assert.equal(/rdsh_agent_|password_hash/.test(markdown.data), false);
  assert.equal((await call('GET', '/api/agent/whoami')).data.username, 'vibe-agent');

  assert.deepEqual((await call('POST', '/api/agent/can-i', { device: 'core-sw1', command: 'configure terminal' })).data.allowed, false);
  assert.deepEqual((await call('POST', '/api/agent/can-i', { device: 'core-sw1', command: 'show version' })).data.allowed, true);
  assert.equal((await call('POST', '/api/agent/can-i', { device: 'not-there' })).data.allowed, false);

  // Out of agents-readonly and in no other group: nothing is open any more.
  const id = (await api.get('/api/r/agents')).data.items[0].id;
  assert.equal((await api.put(`/api/r/agents/${id}`, { groups: [] })).status, 200);
  assert.match((await call('GET', '/api/agent/briefing')).data, /Nothing is open to you yet/);
  const logged = radish.logs.query({ protocol: 'agent' });
  assert.ok(logged.some((entry) => entry.kind === 'briefing') && logged.some((entry) => entry.kind === 'check'));
});

test('agents: API source lock, wrong tokens, rotation and disable', async (t) => {
  const { call, agentApi, api, agent } = await startWithAgent(t, { sources: ['10.0.0.0/8'] });
  assert.equal((await call('GET', '/api/agent/whoami')).status, 401, 'called from 127.0.0.1, outside 10.0.0.0/8');
  assert.equal((await api.put(`/api/r/agents/${agent.id}`, { allowed_sources: ['127.0.0.0/8'] })).status, 200);
  assert.equal((await call('GET', '/api/agent/whoami')).status, 200);
  assert.equal((await agentApi('rdsh_agent_wrong')('GET', '/api/agent/whoami')).status, 401);
  assert.equal((await agentApi(agent.credentials.password)('GET', '/api/agent/whoami')).status, 401, 'the device password is not an API token');

  const rotated = await api.post(`/api/agents/${agent.id}/rotate`, { credential: 'token' });
  assert.equal(rotated.status, 200);
  assert.equal((await call('GET', '/api/agent/whoami')).status, 401, 'old token stops at once');
  assert.equal((await agentApi(rotated.data.token)('GET', '/api/agent/whoami')).status, 200);
  const password = await api.post(`/api/agents/${agent.id}/rotate`, { credential: 'password' });
  assert.match(password.data.password, /^[A-Za-z0-9]{32}$/);
  assert.notEqual(password.data.password, agent.credentials.password);

  assert.equal((await api.put(`/api/r/agents/${agent.id}`, { enabled: false })).status, 200);
  assert.equal((await agentApi(rotated.data.token)('GET', '/api/agent/whoami')).status, 401);
  const preview = await api.get(`/api/agents/${agent.id}/briefing`);
  assert.equal(preview.status, 200);
  assert.match(preview.data.markdown, /# Radish briefing for vibe-agent/);
});

test('agents: MCP endpoint (initialize, tools, briefing, origin check)', async (t) => {
  const { call, agentApi } = await startWithAgent(t);
  const rpc = (body, caller = call) => caller('POST', '/mcp', body);
  const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } });
  assert.deepEqual([init.status, init.data.result.serverInfo.name, init.data.result.protocolVersion], [200, 'radish', '2025-06-18']);
  assert.equal((await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
  const tools = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.deepEqual(tools.data.result.tools.map((tool) => tool.name), ['radish_whoami', 'radish_briefing', 'radish_can_i_access']);
  const briefing = await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'radish_briefing', arguments: {} } });
  assert.match(briefing.data.result.content[0].text, /### core-sw1/);
  const can = await rpc({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'radish_can_i_access', arguments: { device: 'core-sw1', command: 'reload' } } });
  assert.equal(JSON.parse(can.data.result.content[0].text).allowed, false);
  assert.equal((await rpc({ jsonrpc: '2.0', id: 5, method: 'nope' })).data.error.code, -32601);
  assert.equal((await rpc({ jsonrpc: '2.0', id: 6, method: 'ping' }, agentApi(undefined, { origin: 'https://evil.example' }))).status, 403);
  assert.equal((await rpc({ jsonrpc: '2.0', id: 7, method: 'ping' }, agentApi('rdsh_agent_nope'))).status, 401);
});
