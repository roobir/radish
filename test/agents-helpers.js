// Shared setup for the agent tests: a full Radish instance (lab seed, so the suggested policies
// carry "Agents: Read-only" rules), two devices, and one internal agent with its credentials.
// call(method, path, body) talks to the agent API with the agent's token.
import assert from 'node:assert/strict';
import { createRadish } from '../src/app.js';
import { testConfig, quietLog, client } from './helpers.js';

export async function startWithAgent(t, { sources = ['127.0.0.1'], groups = ['agents-readonly'] } = {}) {
  const config = await testConfig({ radiusEnabled: false });
  const radish = createRadish(config, quietLog);
  const ports = await radish.start();
  t.after(() => radish.stop());
  const base = `http://127.0.0.1:${ports.http.port}`;
  const api = client(base);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' })).status, 200);
  for (const device of [
    { name: 'bigip-01', address: '10.10.1.5', vendor: 'f5-bigip', radius_secret: 'Lab-Radius-Secret-1', tacacs_key: 'Lab-Tacacs-Key-001' },
    { name: 'core-sw1', address: '10.10.2.1', vendor: 'cisco-ios', tacacs_key: 'Lab-Tacacs-Key-002' },
  ]) assert.equal((await api.post('/api/r/devices', device)).status, 200);
  const created = await api.post('/api/r/agents', { username: 'vibe-agent', groups, allowed_sources: sources });
  assert.equal(created.status, 200, JSON.stringify(created.data));
  const agentApi = (token = created.data.credentials.token, extra = {}) => async (method, path, body) => {
    const response = await fetch(base + path, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', ...extra }, body: body ? JSON.stringify(body) : undefined });
    const text = await response.text();
    let data; try { data = JSON.parse(text); } catch { data = text; }
    return { status: response.status, data };
  };
  return { radish, base, api, ports, agent: created.data, call: agentApi(), agentApi };
}

