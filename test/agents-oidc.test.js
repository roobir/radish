// OIDC client credentials for internal agents: a short access token for one application that
// accepts agent tokens, decided by the policy (read-only twin of "Jenkins viewers"); refused for
// people's clients, applications that do not accept agents, other sources and wrong tokens.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startWithAgent } from './agents-helpers.js';
import { verifyWithJwks } from './oidc-helpers.js';

const REDIRECT = 'https://jenkins.example.test/securityRealm/finishLogin';

async function tokenRequest(base, { username = 'vibe-agent', token, resource = 'jenkins', extra = {} }) {
  const response = await fetch(`${base}/oidc/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', authorization: `Basic ${Buffer.from(`${username}:${token}`).toString('base64')}` },
    body: new URLSearchParams({ grant_type: 'client_credentials', resource, ...extra }),
  });
  return { status: response.status, data: await response.json() };
}

test('agents: client credentials give a short token only for apps that accept agents', async (t) => {
  const { api, agent, ports, call } = await startWithAgent(t);
  const oidcBase = `http://127.0.0.1:${ports.oidc.port}`;
  const app = await api.post('/api/r/oidc_clients', { name: 'Jenkins', client_id: 'jenkins', app_type: 'jenkins', redirect_uris: [REDIRECT] });
  assert.equal(app.status, 200, JSON.stringify(app.data));
  const token = agent.credentials.token;

  // The app does not accept agent tokens yet.
  assert.equal((await tokenRequest(oidcBase, { token })).data.error, 'invalid_target');
  assert.equal((await api.put(`/api/r/oidc_clients/${app.data.id}`, { accept_agent_tokens: true })).status, 200);
  // The lab's "Applications (OIDC)" set has "Jenkins viewers"; its agent twin decides.
  const issued = await tokenRequest(oidcBase, { token });
  assert.equal(issued.status, 200, JSON.stringify(issued.data));
  assert.deepEqual([issued.data.token_type, issued.data.expires_in, issued.data.refresh_token, issued.data.id_token], ['Bearer', 600, undefined, undefined]);
  const { header, payload } = await verifyWithJwks(oidcBase, issued.data.access_token);
  assert.equal(header.typ, 'at+jwt');
  assert.deepEqual([payload.aud, payload.agent, payload.azp, payload.sub, payload.roles], ['jenkins', true, 'vibe-agent', agent.uuid, ['jenkins-viewer']]);

  // The briefing lists the application with its token instructions.
  const briefing = await call('GET', '/api/agent/briefing');
  assert.match(briefing.data, /### Jenkins \(Jenkins\)/);
  assert.match(briefing.data, /grant_type=client_credentials&resource=jenkins/);

  assert.equal((await tokenRequest(oidcBase, { token: 'rdsh_agent_wrong' })).status, 401);
  assert.equal((await tokenRequest(oidcBase, { token, username: 'someone-else' })).status, 401);
  assert.equal((await tokenRequest(oidcBase, { token, extra: { client_id: 'jenkins' } })).data.error, 'invalid_request');
  assert.equal((await tokenRequest(oidcBase, { token, resource: 'nope' })).data.error, 'invalid_target');
  // A normal client's secret is no agent token: client credentials stay agents-only.
  const secret = (await api.post(`/api/oidc/clients/${app.data.id}/secret`)).data.clientSecret;
  const asClient = await tokenRequest(oidcBase, { username: 'jenkins', token: secret });
  assert.deepEqual([asClient.status, asClient.data.error], [401, 'invalid_client']);

  // Out of every group: the policy refuses and says why.
  assert.equal((await api.put(`/api/r/agents/${agent.id}`, { groups: [] })).status, 200);
  const refused = await tokenRequest(oidcBase, { token });
  assert.deepEqual([refused.status, refused.data.error], [400, 'invalid_grant']);
  const discovery = await (await fetch(`${oidcBase}/.well-known/openid-configuration`)).json();
  assert.ok(discovery.grant_types_supported.includes('client_credentials'));
});
