// Test helpers for Radish as an OpenID Provider: a running instance with an admin session,
// an internal user and a registered application, plus a minimal relying party (PKCE, the
// sign-in page's JSON call, the token endpoint, ID token checks against the JWKS).
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRadish } from '../src/app.js';
import { testConfig, quietLog, client } from './helpers.js';

export const REDIRECT = 'https://jenkins.example.test/securityRealm/finishLogin';
export const LOGOUT_TARGET = 'https://jenkins.example.test/OicLogout';

export async function startOidc(t, overrides = {}) {
  // overrides: an object, or a function of the generated config (to change one nested value).
  const generated = await testConfig({ radiusEnabled: false });
  const config = { ...generated, ...(typeof overrides === 'function' ? overrides(generated) : overrides) };
  const radish = createRadish(config, quietLog);
  const ports = await radish.start();
  t.after(() => radish.stop());
  const base = `http://127.0.0.1:${ports.http.port}`;
  const oidcBase = `http://127.0.0.1:${ports.oidc.port}`;
  const api = client(base);
  assert.equal((await api.post('/api/setup', { token: 'test-setup-token', username: 'root-admin', password: 'Super-Secret-123' })).status, 200);
  const user = await api.post('/api/r/users', { username: 'alice', password: 'alice-password-1', groups: ['jenkins-admins'], email: 'alice@example.test', display_name: 'Alice Admin' });
  assert.equal(user.status, 200, JSON.stringify(user.data));
  const app = await api.post('/api/r/oidc_clients', { name: 'Jenkins', client_id: 'jenkins', app_type: 'jenkins', redirect_uris: [REDIRECT], post_logout_redirect_uris: [LOGOUT_TARGET] });
  assert.equal(app.status, 200, JSON.stringify(app.data));
  const secret = await api.post(`/api/oidc/clients/${app.data.id}/secret`);
  assert.equal(secret.status, 200);
  return { radish, config, api, base, oidcBase, app: app.data, secret: secret.data.clientSecret, user: user.data };
}

export function pkce() {
  const verifier = crypto.randomBytes(32).toString('base64url');
  return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
}

// A browser that keeps the SSO cookie and never follows redirects (the test reads Location).
export function browser(base) {
  let cookie = '';
  const keep = (response) => { const set = response.headers.get('set-cookie'); if (set) cookie = set.split(';')[0].endsWith('=') ? '' : set.split(';')[0]; return response; };
  return {
    get cookie() { return cookie; },
    async go(path) { return keep(await fetch(base + path, { redirect: 'manual', headers: cookie ? { cookie } : {} })); },
    async login(request, username, password) {
      const response = keep(await fetch(`${base}/oidc/login`, { method: 'POST', headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) }, body: JSON.stringify({ request, username, password }) }));
      return { status: response.status, data: await response.json() };
    },
  };
}

export const authorizePath = (params) => `/oidc/authorize?${new URLSearchParams({ response_type: 'code', client_id: 'jenkins', redirect_uri: REDIRECT, scope: 'openid profile email groups', state: 'st-1', nonce: 'n-1', ...params })}`;

// Runs authorize → sign-in page → code. Returns {code, location, browser}.
export async function signIn(oidcBase, { username = 'alice', password = 'alice-password-1', params = {}, agent = browser(oidcBase) } = {}) {
  const first = await agent.go(authorizePath(params));
  assert.equal(first.status, 302);
  const location = first.headers.get('location');
  if (!location.startsWith('/oidc/login')) return { location, browser: agent, code: new URL(location).searchParams.get('code') };
  const request = new URL(location, oidcBase).searchParams.get('request');
  const result = await agent.login(request, username, password);
  if (!result.data.redirect) return { result, browser: agent };
  return { location: result.data.redirect, code: new URL(result.data.redirect).searchParams.get('code'), browser: agent, result };
}

export async function token(oidcBase, form, { clientId = 'jenkins', secret, basic = true } = {}) {
  const headers = { 'content-type': 'application/x-www-form-urlencoded' };
  const body = new URLSearchParams(form);
  if (secret && basic) headers.authorization = `Basic ${Buffer.from(`${clientId}:${secret}`).toString('base64')}`;
  else { body.set('client_id', clientId); if (secret) body.set('client_secret', secret); }
  const response = await fetch(`${oidcBase}/oidc/token`, { method: 'POST', headers, body });
  return { status: response.status, data: await response.json() };
}

// Verifies an RS256 JWT with the provider's published JWKS, as a relying party would.
export async function verifyWithJwks(oidcBase, jwt) {
  const { keys } = await (await fetch(`${oidcBase}/oidc/jwks`)).json();
  const [head, body, signature] = jwt.split('.');
  const header = JSON.parse(Buffer.from(head, 'base64url'));
  const jwk = keys.find((key) => key.kid === header.kid);
  assert.ok(jwk, 'kid is in the JWKS');
  const ok = crypto.verify('sha256', Buffer.from(`${head}.${body}`), crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(signature, 'base64url'));
  assert.ok(ok, 'signature verifies with the JWKS');
  return { header, payload: JSON.parse(Buffer.from(body, 'base64url')) };
}
