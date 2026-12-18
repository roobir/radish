// Radish as an OpenID Provider: every refusal path. No open redirects, PKCE enforced and
// S256 only, single-use codes that revoke on replay, client authentication, policy denial on
// the sign-in page, generic wrong-password messages with the lockout counting, cross-origin
// sign-in refused, and a disabled user losing access at the next refresh.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startOidc, pkce, signIn, token, browser, authorizePath, REDIRECT } from './oidc-helpers.js';

const errorOf = (response) => new URL(response.headers.get('location')).searchParams.get('error');

test('authorize: no redirect for a bad client or redirect_uri; other errors go to the app', async (t) => {
  const { oidcBase } = await startOidc(t);
  const agent = browser(oidcBase);
  const { challenge } = pkce();
  const unknown = await agent.go(authorizePath({ client_id: 'nope', code_challenge: challenge, code_challenge_method: 'S256' }));
  assert.equal(unknown.status, 400);
  assert.equal(unknown.headers.get('location'), null);
  const wrongUri = await agent.go(authorizePath({ redirect_uri: 'https://evil.example/cb', code_challenge: challenge, code_challenge_method: 'S256' }));
  assert.equal(wrongUri.status, 400, 'an unregistered redirect_uri is never followed');
  const prefix = await agent.go(authorizePath({ redirect_uri: `${REDIRECT}/extra`, code_challenge: challenge, code_challenge_method: 'S256' }));
  assert.equal(prefix.status, 400, 'no prefix matching');
  assert.equal(errorOf(await agent.go(authorizePath({}))), 'invalid_request', 'PKCE is required');
  assert.equal(errorOf(await agent.go(authorizePath({ code_challenge: challenge, code_challenge_method: 'plain' }))), 'invalid_request');
  assert.equal(errorOf(await agent.go(authorizePath({ code_challenge: challenge }))), 'invalid_request', 'a missing method means plain');
  assert.equal(errorOf(await agent.go(authorizePath({ response_type: 'token', code_challenge: challenge, code_challenge_method: 'S256' }))), 'unsupported_response_type');
  assert.equal(errorOf(await agent.go(authorizePath({ scope: 'profile', code_challenge: challenge, code_challenge_method: 'S256' }))), 'invalid_scope');
  assert.equal(errorOf(await agent.go(`${authorizePath({ code_challenge: challenge, code_challenge_method: 'S256' })}&state=again`)), 'invalid_request', 'repeated parameter');
  assert.equal(errorOf(await agent.go(authorizePath({ request: 'eyJ', code_challenge: challenge, code_challenge_method: 'S256' }))), 'request_not_supported');
});

test('token: codes are single use and replay revokes, PKCE and redirect_uri must match, client auth', async (t) => {
  const { oidcBase, secret } = await startOidc(t);
  const { verifier, challenge } = pkce();
  const params = { code_challenge: challenge, code_challenge_method: 'S256' };
  const one = await signIn(oidcBase, { params });
  const form = { grant_type: 'authorization_code', code: one.code, redirect_uri: REDIRECT, code_verifier: verifier };
  const wrongSecret = await token(oidcBase, form, { secret: 'not-the-secret' });
  assert.equal(wrongSecret.status, 401);
  assert.equal(wrongSecret.data.error, 'invalid_client');
  const first = await token(oidcBase, form, { secret });
  assert.equal(first.status, 200);
  assert.equal((await token(oidcBase, form, { secret })).data.error, 'invalid_grant', 'second use refused');
  const refresh = await token(oidcBase, { grant_type: 'refresh_token', refresh_token: first.data.refresh_token }, { secret });
  assert.equal(refresh.data.error, 'invalid_grant', 'the replayed code revoked the refresh token it produced');

  const two = await signIn(oidcBase, { params, agent: one.browser });
  assert.equal((await token(oidcBase, { ...form, code: two.code, code_verifier: pkce().verifier }, { secret })).data.error, 'invalid_grant', 'wrong verifier');
  const three = await signIn(oidcBase, { params, agent: one.browser });
  assert.equal((await token(oidcBase, { ...form, code: three.code, redirect_uri: 'https://jenkins.example.test/other' }, { secret })).data.error, 'invalid_grant', 'redirect_uri must match');
  const four = await signIn(oidcBase, { params, agent: one.browser });
  assert.equal((await token(oidcBase, { ...form, code: four.code }, {})).data.error, 'invalid_client', 'a confidential client needs its secret');
  assert.equal((await token(oidcBase, { grant_type: 'password', username: 'alice', password: 'x' }, { secret })).data.error, 'unsupported_grant_type');
});

test('sign-in page: generic failures, lockout, policy denial, cross-origin refused', async (t) => {
  const { oidcBase, api, radish } = await startOidc(t);
  const params = { code_challenge: pkce().challenge, code_challenge_method: 'S256' };
  const wrong = await signIn(oidcBase, { password: 'wrong-password-1', params });
  assert.equal(wrong.result.status, 401);
  assert.match(wrong.result.data.error, /Wrong user name or password/);
  const unknown = await signIn(oidcBase, { username: 'nobody', password: 'whatever-123', params });
  assert.equal(unknown.result.data.error, wrong.result.data.error, 'unknown user looks the same');
  assert.equal(radish.db.get("SELECT failed_count FROM users WHERE username = 'alice'").failed_count, 1, 'the per-user lockout counts');

  await api.post('/api/r/users', { username: 'bob', password: 'bob-password-12', groups: ['corp-users'] });
  const denied = await signIn(oidcBase, { username: 'bob', password: 'bob-password-12', params });
  assert.equal(denied.result.data.denied, true);
  assert.equal(new URL(denied.result.data.back).searchParams.get('error'), 'access_denied');

  const first = await fetch(`${oidcBase}${authorizePath(params)}`, { redirect: 'manual' });
  const request = new URL(first.headers.get('location'), oidcBase).searchParams.get('request');
  const forged = await fetch(`${oidcBase}/oidc/login`, { method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://evil.example' }, body: JSON.stringify({ request, username: 'alice', password: 'alice-password-1' }) });
  assert.equal(forged.status, 403);
  assert.equal((await browser(oidcBase).login('expired-or-made-up', 'alice', 'alice-password-1')).status, 400);
});

test('a disabled user loses single sign-on and refresh; the refresh family is revoked', async (t) => {
  const { oidcBase, secret, api, user } = await startOidc(t);
  const { verifier, challenge } = pkce();
  const signed = await signIn(oidcBase, { params: { code_challenge: challenge, code_challenge_method: 'S256' } });
  const tokens = await token(oidcBase, { grant_type: 'authorization_code', code: signed.code, redirect_uri: REDIRECT, code_verifier: verifier }, { secret });
  assert.equal((await api.put(`/api/r/users/${user.id}`, { enabled: false })).status, 200);
  const refused = await token(oidcBase, { grant_type: 'refresh_token', refresh_token: tokens.data.refresh_token }, { secret });
  assert.equal(refused.data.error, 'invalid_grant');
  assert.match(refused.data.error_description, /disabled/i);
  const sso = await signed.browser.go(authorizePath({ code_challenge: pkce().challenge, code_challenge_method: 'S256' }));
  assert.match(sso.headers.get('location'), /^\/oidc\/login\?request=/, 'the session no longer signs in');
  await api.put(`/api/r/users/${user.id}`, { enabled: true });
  assert.equal((await token(oidcBase, { grant_type: 'refresh_token', refresh_token: tokens.data.refresh_token }, { secret })).data.error, 'invalid_grant', 'stays revoked after re-enabling');
});

test('an application without a policy refuses that app only; the session keeps working elsewhere', async (t) => {
  const { oidcBase, api } = await startOidc(t);
  const other = await api.post('/api/r/oidc_clients', { name: 'Unruled', client_id: 'unruled', app_type: 'generic-oidc', redirect_uris: ['https://unruled.example.test/cb'] });
  assert.equal(other.status, 200);
  const params = { code_challenge: pkce().challenge, code_challenge_method: 'S256' };
  const signed = await signIn(oidcBase, { params });
  const refused = await signed.browser.go(authorizePath({ ...params, client_id: 'unruled', redirect_uri: 'https://unruled.example.test/cb' }));
  assert.equal(errorOf(refused), 'access_denied');
  const jenkins = await signed.browser.go(authorizePath(params));
  assert.ok(new URL(jenkins.headers.get('location')).searchParams.get('code'), 'still signed in for Jenkins');
});
