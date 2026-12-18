// The demo world's applications: Jenkins and Forgejo registered as OIDC clients, and a real
// sign-in (authorize, the sign-in page's JSON call, the token exchange with PKCE) that the live
// traffic mixes in, so Live logs and the dashboard show OIDC next to RADIUS. All invented.
import crypto from 'node:crypto';
import { now } from '../src/db/database.js';

export const APPS = [
  { name: 'Jenkins', clientId: 'jenkins', type: 'jenkins', redirect: 'https://jenkins.example.com/securityRealm/finishLogin' },
  { name: 'Forgejo', clientId: 'forgejo', type: 'forgejo', redirect: 'https://git.example.com/user/oauth2/radish/callback' },
];

// Registers the apps; returns {clientId: secret}.
export function registerApps(radish) {
  const t = now();
  const secrets = {};
  for (const app of APPS) {
    const id = Number(radish.db.run('INSERT INTO oidc_clients (name, client_id, app_type, redirect_uris, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
      app.name, app.clientId, app.type, JSON.stringify([app.redirect]), t, t).lastInsertRowid);
    secrets[app.clientId] = radish.oidc.clients.newSecret(id);
  }
  return secrets;
}

// The app a person signs in to: their Jenkins or Forgejo group decides (no app group = Jenkins,
// which the policy then refuses: the occasional deny in Live logs).
export const appFor = (groups) => APPS.find((app) => groups.some((group) => group.startsWith(app.clientId))) ?? APPS[0];

// One complete sign-in as an application would run it. Returns true when tokens came back.
export async function oidcSignIn(oidcBase, app, secret, username, password) {
  try {
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const query = new URLSearchParams({ response_type: 'code', client_id: app.clientId, redirect_uri: app.redirect, scope: 'openid profile email groups', state: 'demo', code_challenge: challenge, code_challenge_method: 'S256' });
    const start = await fetch(`${oidcBase}/oidc/authorize?${query}`, { redirect: 'manual' });
    const request = new URL(start.headers.get('location'), oidcBase).searchParams.get('request');
    const signed = await (await fetch(`${oidcBase}/oidc/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ request, username, password }) })).json();
    if (!signed.redirect) return false;
    const code = new URL(signed.redirect).searchParams.get('code');
    const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: app.redirect, code_verifier: verifier });
    const auth = `Basic ${Buffer.from(`${app.clientId}:${secret}`).toString('base64')}`;
    const tokens = await fetch(`${oidcBase}/oidc/token`, { method: 'POST', headers: { authorization: auth, 'content-type': 'application/x-www-form-urlencoded' }, body });
    return tokens.ok;
  } catch {
    return false;
  }
}
