// OIDC administration: configured issuer, client secrets (hashed, shown once, public clients
// have none), signing-key rotation keeping the old key published, the simulator's claims,
// export/import of applications and OIDC results without secrets, and the claim helpers.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startOidc, pkce, signIn, token, verifyWithJwks, REDIRECT } from './oidc-helpers.js';
import { subjectOf, filterGroups } from '../src/oidc/decide.js';

test('a configured issuer is used everywhere; secrets are stored hashed and shown once', async (t) => {
  const { oidcBase, api, app, radish, secret } = await startOidc(t, (config) => ({ oidc: { ...config.oidc, issuer: 'https://sso.example.test' } }));
  const meta = await (await fetch(`${oidcBase}/.well-known/openid-configuration`)).json();
  assert.equal(meta.issuer, 'https://sso.example.test');
  assert.equal(meta.authorization_endpoint, 'https://sso.example.test/oidc/authorize');
  const row = radish.db.get('SELECT secret_hash FROM oidc_clients WHERE id = ?', app.id);
  assert.notEqual(row.secret_hash, secret);
  assert.match(row.secret_hash, /^[0-9a-f]{64}$/);
  const listed = await api.get('/api/r/oidc_clients');
  assert.equal(listed.data.items[0].secret_set, true);
  assert.equal(JSON.stringify(listed.data).includes(secret), false, 'the secret never comes back');
  const info = await api.get('/api/oidc/info');
  assert.equal(info.data.issuerConfigured, true);
  const spa = await api.post('/api/r/oidc_clients', { name: 'SPA', client_id: 'spa-app', public_client: true, redirect_uris: ['https://spa.example.test/cb'] });
  assert.equal(spa.status, 200);
  assert.equal((await api.post(`/api/oidc/clients/${spa.data.id}/secret`)).status, 400, 'public clients have no secret');
  const bad = await api.post('/api/r/oidc_clients', { name: 'Bad', client_id: 'bad-app', redirect_uris: ['https://x.example/cb#frag', 'javascript:alert(1)'] });
  assert.equal(bad.status, 400);
  assert.match(bad.data.error, /fragment/);
  assert.match(bad.data.error, /https:\/\/ or http:\/\//);
  assert.equal((await api.post('/api/r/oidc_clients', { name: 'Bad2', client_id: 'bad2', redirect_uris: ['https://x.example/cb'], groups_filter: '([' })).status, 400, 'groups filter must be a valid regex');
});

test('key rotation: new tokens use the new key, the old key stays in the JWKS', async (t) => {
  const { oidcBase, api, secret } = await startOidc(t);
  const before = await (await fetch(`${oidcBase}/oidc/jwks`)).json();
  const rotated = await api.post('/api/oidc/keys/rotate');
  assert.equal(rotated.status, 200);
  const after = await (await fetch(`${oidcBase}/oidc/jwks`)).json();
  assert.equal(after.keys.length, 2);
  assert.ok(after.keys.some((key) => key.kid === before.keys[0].kid), 'previous key still published');
  const { verifier, challenge } = pkce();
  const signed = await signIn(oidcBase, { params: { code_challenge: challenge, code_challenge_method: 'S256' } });
  const tokens = await token(oidcBase, { grant_type: 'authorization_code', code: signed.code, redirect_uri: REDIRECT, code_verifier: verifier }, { secret });
  const { header } = await verifyWithJwks(oidcBase, tokens.data.id_token);
  assert.equal(header.kid, rotated.data.keys.find((key) => key.active).kid);
});

test('simulator shows the claims an application would receive; nothing changes', async (t) => {
  const { api, app, radish } = await startOidc(t);
  const result = await api.post('/api/simulate', { protocol: 'oidc', clientId: app.id, username: 'alice', password: 'alice-password-1' });
  assert.equal(result.data.outcome, 'accept');
  assert.equal(result.data.rule, 'Jenkins admins');
  assert.deepEqual(result.data.claims.roles, ['jenkins-admin']);
  const wrong = await api.post('/api/simulate', { protocol: 'oidc', clientId: app.id, username: 'alice', password: 'nope-nope-nope' });
  assert.equal(wrong.data.outcome, 'reject');
  assert.equal(radish.db.get("SELECT failed_count FROM users WHERE username = 'alice'").failed_count, 0, 'dry run');
  assert.equal(radish.logs.query({ protocol: 'oidc' }).length, 0, 'nothing logged');
});

test('export carries applications and OIDC results without secrets; import restores them', async (t) => {
  const { api, radish } = await startOidc(t);
  const exported = await api.get('/api/export');
  assert.ok(exported.data.oidc_clients.some((client) => client.client_id === 'jenkins'));
  assert.equal(JSON.stringify(exported.data).includes('secret_hash'), false);
  assert.ok(exported.data.policy_rules.some((rule) => rule.oidc_profile === 'Jenkins admin'));
  radish.db.run('DELETE FROM policy_rules');
  radish.db.run('DELETE FROM oidc_clients');
  const imported = await api.post('/api/import', exported.data);
  assert.equal(imported.status, 200, JSON.stringify(imported.data));
  assert.equal(radish.db.get("SELECT secret_hash FROM oidc_clients WHERE client_id = 'jenkins'").secret_hash, null, 'secret must be set again');
  const rule = radish.db.get("SELECT r.oidc_profile_id, p.name FROM policy_rules r JOIN oidc_profiles p ON p.id = r.oidc_profile_id WHERE r.name = 'Jenkins admins'");
  assert.equal(rule.name, 'Jenkins admin');
  const broken = await api.post('/api/import', { ...exported.data, oidc_clients: [{ name: 'X', client_id: 'x!', redirect_uris: ['ftp://x'] }] });
  assert.equal(broken.status, 400);
});

test('claim helpers: stable subjects for directory users, capped group filters', () => {
  const one = subjectOf({ username: 'Carol' }, 'ldap:Corp AD');
  assert.equal(one, subjectOf({ username: 'carol' }, 'ldap:Corp AD'), 'case does not change the subject');
  assert.notEqual(one, subjectOf({ username: 'carol' }, 'ldap:Other'), 'another source is another person');
  assert.match(one, /^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(subjectOf({ username: 'x', uuid: 'fixed-uuid' }, 'internal'), 'fixed-uuid');
  assert.deepEqual(filterGroups(['jenkins-admins', 'Domain Users'], '^jenkins-'), ['jenkins-admins']);
  assert.deepEqual(filterGroups(['a'], '('), [], 'a broken pattern passes nothing');
  assert.deepEqual(filterGroups(['a'], ''), ['a']);
});
