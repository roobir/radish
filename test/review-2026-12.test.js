// Fixes from the 2026-12-20 security review: password simulations are audited and rate-limited,
// imports apply the GUI's rules to LDAP sources and shell profiles, an uploaded EAP certificate
// must be signed by the CA bundle (a matching name is not enough), and a refresh token revoked
// while its refresh is being decided issues no successor.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRadish } from '../src/app.js';
import { createCertificateStore } from '../src/radius/certificates.js';
import { generateKeyPair, createCertificate, keyToPem } from '../src/lib/x509.js';
import { testConfig, quietLog, client, tempDir } from './helpers.js';
import { startOidc, pkce, signIn, token, REDIRECT } from './oidc-helpers.js';

async function signedIn(t) {
  const radish = createRadish(await testConfig({ radiusEnabled: false }), quietLog);
  const { http } = await radish.start();
  t.after(() => radish.stop());
  const api = client(`http://127.0.0.1:${http.port}`);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' })).status, 200);
  return { radish, api };
}

test('password simulations are audited and limited per administrator and user; lookups are not', async (t) => {
  const { radish, api } = await signedIn(t);
  assert.equal((await api.post('/api/r/users', { username: 'waf1', password: 'Waf-Password-1', groups: ['waf-admins'] })).status, 200);
  const simulate = (extra) => api.post('/api/simulate', { protocol: 'radius', method: 'pap', vendor: 'f5-bigip', username: 'waf1', ...extra });
  for (let i = 0; i < 10; i++) assert.equal((await simulate({ password: 'wrong' })).status, 200);
  const limited = await simulate({ password: 'Waf-Password-1' });
  assert.equal(limited.status, 429);
  assert.match(limited.data.error, /too many password simulations for 'waf1'/);
  assert.equal((await simulate({})).status, 200, 'a lookup without a password is not limited');
  const audited = radish.db.all("SELECT * FROM audit WHERE action = 'simulate with password'");
  assert.equal(audited.length, 11, 'ten simulations plus the refused one');
  assert.deepEqual([audited[0].admin, audited[0].object_name, audited[0].detail], ['root-admin', 'waf1', 'outcome: reject']);
  assert.ok(!JSON.stringify(audited).includes('wrong'), 'the typed password is never audited');
  assert.equal(radish.db.get("SELECT COUNT(*) AS n FROM audit WHERE detail = 'outcome: refused, rate limit'").n, 1, 'the refused attempt is audited too');
  for (const spelling of ['WAF1', ' waf1 ']) assert.equal((await simulate({ username: spelling, password: 'x' })).status, 429, `'${spelling}' shares the bucket`);
  assert.equal((await simulate({ username: 'someone-else', password: 'x' })).status, 200, 'other users have their own limit');
});

test('OIDC password simulations are audited the same way', async (t) => {
  const { radish, api, app } = await startOidc(t);
  assert.equal((await api.post('/api/simulate', { protocol: 'oidc', clientId: app.id, username: 'Alice', password: 'alice-password-1' })).status, 200);
  const row = radish.db.get("SELECT * FROM audit WHERE action = 'simulate with password'");
  assert.deepEqual([row.object_type, row.object_name, row.detail], ['oidc', 'alice', 'outcome: accept']);
});

test('import applies the GUI rules to LDAP sources and shell profiles, and a clean export still imports', async (t) => {
  const { api } = await signedIn(t);
  const exported = (await api.get('/api/export')).data;
  assert.equal((await api.post('/api/import', exported)).status, 200, 'an unedited export imports as before');
  const refuse = async (changes, pattern) => {
    const result = await api.post('/api/import', { ...exported, ...changes });
    assert.equal(result.status, 400, JSON.stringify(result.data));
    assert.match(result.data.error, pattern);
  };
  await refuse({ ldap_sources: [{ name: 'Corp', url: 'http://dc.example', base_dn: 'dc=example' }] }, /LDAP source Corp: URL: not in the expected format/);
  await refuse({ ldap_sources: [{ name: 'Corp', url: 'ldaps://dc.example', base_dn: 'dc=example', user_filter: '(uid=admin)' }] }, /User filter: not in the expected format/);
  await refuse({ ldap_sources: [{ name: 'Corp', url: 'ldaps://dc.example', base_dn: 'dc=example', timeout_ms: 0 }] }, /Timeout \(ms\): whole number/);
  await refuse({ shell_profiles: [{ name: 'Root', decision: 'accept', default_priv: 999, max_priv: 15, attributes: [] }] }, /shell profile Root: .*whole number 0-15/);
  await refuse({ shell_profiles: [{ name: 'Root', decision: 'accept', default_priv: 15, max_priv: 1, attributes: [] }] }, /default privilege is above the maximum/);
  await refuse({ shell_profiles: [{ name: 'Root', decision: 'accept', default_priv: 15, attributes: [] }] }, /give default_priv and max_priv together/);
  const good = await api.post('/api/import', { ...exported, ldap_sources: [{ name: 'Corp', url: 'ldaps://dc.example:636', base_dn: 'dc=example', user_filter: '(sAMAccountName={username})', tls_verify: 1, enabled: 0 }] });
  assert.equal(good.status, 200, JSON.stringify(good.data));
});

test('an uploaded server certificate must be signed by a certificate in the CA bundle', () => {
  const ca = (name) => {
    const keys = generateKeyPair();
    const pem = createCertificate({ subject: { commonName: name }, publicKey: keys.publicKey, signingKey: keys.privateKey, isCA: true, days: 30 });
    return { pem, keys };
  };
  const real = ca('Example Issuing CA');
  const lookalike = ca('Example Issuing CA'); // same name, different key
  const other = ca('Some Root CA');
  const serverKeys = generateKeyPair();
  const certPem = createCertificate({
    subject: { commonName: 'radish' }, issuer: { commonName: 'Example Issuing CA' }, publicKey: serverKeys.publicKey,
    signingKey: real.keys.privateKey, issuerPublicKey: new crypto.X509Certificate(real.pem).publicKey, days: 30, dnsNames: ['radish'], usages: ['serverAuth'],
  });
  const store = createCertificateStore({ dataDir: tempDir() });
  store.ensure();
  const keyPem = keyToPem(serverKeys.privateKey);
  assert.throws(() => store.upload({ certPem, keyPem, caPem: lookalike.pem }), /no certificate in the CA bundle signed the server certificate/);
  assert.throws(() => store.upload({ certPem, keyPem, caPem: 'not a certificate' }), /holds no PEM certificate/);
  store.upload({ certPem, keyPem, caPem: `${other.pem}${real.pem}` }); // signer second in the bundle: accepted
  assert.equal(store.describe().builtInCa, false);
});

test('a refresh token revoked during its policy check issues no successor', async (t) => {
  const { radish, oidcBase, secret } = await startOidc(t);
  const { verifier, challenge } = pkce();
  const signedInApp = await signIn(oidcBase, { params: { code_challenge: challenge, code_challenge_method: 'S256' } });
  const tokens = await token(oidcBase, { grant_type: 'authorization_code', code: signedInApp.code, redirect_uri: REDIRECT, code_verifier: verifier }, { secret });
  assert.equal(tokens.status, 200);

  // Hold the next policy decision open, as a slow directory lookup would.
  const decide = radish.engine.decide;
  let release;
  const gate = new Promise((resolve) => { release = resolve; });
  radish.engine.decide = async (...args) => { radish.engine.decide = decide; await gate; return decide(...args); };
  t.after(() => { radish.engine.decide = decide; });

  const refresh = { grant_type: 'refresh_token', refresh_token: tokens.data.refresh_token };
  const inFlight = token(oidcBase, refresh, { secret });
  await new Promise((resolve) => setTimeout(resolve, 100)); // the first refresh is now waiting in decide
  const replay = await token(oidcBase, refresh, { secret });
  assert.equal(replay.data.error, 'invalid_grant', 'the replay is detected and revokes the family');
  release();
  const first = await inFlight;
  assert.equal(first.data.error, 'invalid_grant', 'the in-flight refresh must not hand out a live token');
  assert.equal(radish.db.get('SELECT COUNT(*) AS n FROM oidc_refresh_tokens WHERE revoked = 0').n, 0);
});
