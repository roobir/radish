// Radish as an OpenID Provider, end to end on the OIDC-only listener: discovery, the
// authorization code flow with PKCE through the sign-in page, the token response and its ID
// token checked against the JWKS, userinfo, single sign-on, refresh rotation and logout.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startOidc, pkce, signIn, token, verifyWithJwks, browser, authorizePath, REDIRECT, LOGOUT_TARGET } from './oidc-helpers.js';

test('discovery and JWKS describe exactly what Radish supports', async (t) => {
  const { oidcBase } = await startOidc(t);
  const meta = await (await fetch(`${oidcBase}/.well-known/openid-configuration`)).json();
  assert.equal(meta.issuer, oidcBase);
  assert.equal(meta.token_endpoint, `${oidcBase}/oidc/token`);
  assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
  assert.ok(meta.grant_types_supported.includes('refresh_token'), 'Jenkins only refreshes when this is listed');
  assert.deepEqual(meta.id_token_signing_alg_values_supported, ['RS256']);
  const jwks = await (await fetch(`${oidcBase}/oidc/jwks`)).json();
  assert.equal(jwks.keys[0].kty, 'RSA');
  assert.equal(jwks.keys[0].alg, 'RS256');
  assert.equal(jwks.keys[0].d, undefined, 'no private key material in the JWKS');
  // The OIDC listener serves nothing of the admin GUI or API.
  assert.equal((await fetch(`${oidcBase}/api/session`)).status, 404);
  assert.equal((await fetch(`${oidcBase}/`)).status, 404);
});

test('code flow with PKCE: sign-in page, tokens, JWKS signature, userinfo, Live logs', async (t) => {
  const { oidcBase, secret, radish, user } = await startOidc(t);
  const { verifier, challenge } = pkce();
  const signed = await signIn(oidcBase, { params: { code_challenge: challenge, code_challenge_method: 'S256' } });
  const back = new URL(signed.location);
  assert.equal(`${back.origin}${back.pathname}`, REDIRECT);
  assert.equal(back.searchParams.get('state'), 'st-1');
  assert.equal(back.searchParams.get('iss'), oidcBase);
  const tokens = await token(oidcBase, { grant_type: 'authorization_code', code: signed.code, redirect_uri: REDIRECT, code_verifier: verifier }, { secret });
  assert.equal(tokens.status, 200, JSON.stringify(tokens.data));
  assert.equal(tokens.data.token_type, 'Bearer');
  assert.ok(tokens.data.refresh_token);
  const { header, payload } = await verifyWithJwks(oidcBase, tokens.data.id_token);
  assert.equal(header.alg, 'RS256');
  assert.equal(payload.iss, oidcBase);
  assert.equal(payload.aud, 'jenkins');
  assert.equal(payload.nonce, 'n-1');
  assert.equal(payload.sub, user.uuid, 'sub is the internal user\'s stable uuid');
  assert.equal(payload.preferred_username, 'alice');
  assert.equal(payload.email, 'alice@example.test');
  assert.deepEqual(payload.roles, ['jenkins-admin']);
  assert.ok(payload.groups.includes('jenkins-admins'));
  const info = await fetch(`${oidcBase}/oidc/userinfo`, { headers: { authorization: `Bearer ${tokens.data.access_token}` } });
  assert.equal(info.status, 200);
  const claims = await info.json();
  assert.equal(claims.sub, user.uuid);
  assert.deepEqual(claims.roles, ['jenkins-admin']);
  assert.equal((await fetch(`${oidcBase}/oidc/userinfo`, { headers: { authorization: 'Bearer nope' } })).status, 401);
  const entries = radish.logs.query({ protocol: 'oidc' });
  assert.ok(entries.some((entry) => entry.kind === 'authentication' && entry.outcome === 'pass' && entry.rule === 'Jenkins admins'));
  assert.ok(entries.some((entry) => entry.kind === 'token' && entry.outcome === 'pass'));
});

test('single sign-on, prompt=none, refresh rotation with reuse detection, logout', async (t) => {
  const { oidcBase, secret } = await startOidc(t);
  const first = await signIn(oidcBase, { params: pkceParams() });
  const agent = first.browser;
  assert.ok(agent.cookie, 'sign-in set the SSO cookie');
  // A second authorize with the session goes straight back with a code.
  const again = await agent.go(authorizePath(pkceParams()));
  assert.equal(again.status, 302);
  assert.ok(new URL(again.headers.get('location')).searchParams.get('code'));
  // prompt=none without a session reports login_required to the app.
  const none = await browser(oidcBase).go(authorizePath({ ...pkceParams(), prompt: 'none' }));
  assert.equal(new URL(none.headers.get('location')).searchParams.get('error'), 'login_required');

  const { verifier, challenge } = pkce();
  const signed = await signIn(oidcBase, { agent, params: { code_challenge: challenge, code_challenge_method: 'S256' } });
  const tokens = await token(oidcBase, { grant_type: 'authorization_code', code: signed.code, redirect_uri: REDIRECT, code_verifier: verifier }, { secret, basic: false });
  assert.equal(tokens.status, 200, 'client_secret_post works too');
  const rotated = await token(oidcBase, { grant_type: 'refresh_token', refresh_token: tokens.data.refresh_token }, { secret });
  assert.equal(rotated.status, 200, JSON.stringify(rotated.data));
  assert.notEqual(rotated.data.refresh_token, tokens.data.refresh_token);
  const refreshedId = await verifyWithJwks(oidcBase, rotated.data.id_token);
  assert.equal(refreshedId.payload.nonce, undefined, 'no nonce in a refreshed ID token');
  // Replaying the old refresh token revokes the family, including the new one.
  assert.equal((await token(oidcBase, { grant_type: 'refresh_token', refresh_token: tokens.data.refresh_token }, { secret })).data.error, 'invalid_grant');
  assert.equal((await token(oidcBase, { grant_type: 'refresh_token', refresh_token: rotated.data.refresh_token }, { secret })).data.error, 'invalid_grant');

  const out = await agent.go(`/oidc/logout?${new URLSearchParams({ id_token_hint: tokens.data.id_token, post_logout_redirect_uri: LOGOUT_TARGET, state: 'bye' })}`);
  assert.equal(out.status, 302);
  assert.equal(out.headers.get('location'), `${LOGOUT_TARGET}?state=bye`);
  const afterLogout = await agent.go(authorizePath(pkceParams()));
  assert.match(afterLogout.headers.get('location'), /^\/oidc\/login\?request=/, 'the session is gone');
  // An unregistered post-logout target is never followed.
  const evil = await browser(oidcBase).go(`/oidc/logout?${new URLSearchParams({ id_token_hint: tokens.data.id_token, post_logout_redirect_uri: 'https://evil.example/' })}`);
  assert.equal(evil.headers.get('location'), '/oidc/login?signedout=1');
});

function pkceParams() {
  const { challenge } = pkce();
  return { code_challenge: challenge, code_challenge_method: 'S256' };
}
