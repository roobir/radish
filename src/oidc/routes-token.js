// POST /oidc/token (authorization_code with PKCE, refresh_token with rotation, client_credentials
// for internal agents: agents/client-credentials.js) and
// GET/POST /oidc/userinfo. Every refresh runs the policy again, so a user who was disabled,
// locked or moved out of the app's group loses access at the next refresh (minutes), not when
// the refresh token runs out.
import crypto from 'node:crypto';
import { OAuthError } from './clients.js';
import { verifyJwt } from './jwt.js';
import { oauthError } from './web.js';

const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const USERINFO_CLAIMS = ['sub', 'preferred_username', 'name', 'email', 'email_verified', 'groups', 'roles'];
const s256 = (verifier) => crypto.createHash('sha256').update(verifier).digest('base64url');

export function registerToken(app, { issuerOf, clients, store, decisions, minter, keys, clientIp, agentGrant }) {
  const refreshUntil = (client) => new Date(Date.now() + client.refreshHours * 3_600_000).toISOString();

  async function authorizationCode(body, client, issuer) {
    const grant = store.redeemCode(body.code);
    if (!grant) throw new OAuthError('invalid_grant', 'authorization code is unknown or expired');
    if (grant.reused) {
      if (grant.reused.family) store.revokeFamily(grant.reused.family);
      throw new OAuthError('invalid_grant', 'authorization code was already used; the tokens issued for it are revoked');
    }
    if (grant.clientId !== client.clientId) throw new OAuthError('invalid_grant', 'authorization code was issued to another client');
    if (body.redirect_uri !== grant.redirectUri) throw new OAuthError('invalid_grant', 'redirect_uri does not match the authorization request');
    if (grant.codeChallenge) {
      if (!VERIFIER.test(String(body.code_verifier ?? ''))) throw new OAuthError('invalid_grant', 'code_verifier is missing or malformed');
      if (s256(body.code_verifier) !== grant.codeChallenge) throw new OAuthError('invalid_grant', 'code_verifier does not match the code_challenge');
    } else if (body.code_verifier) throw new OAuthError('invalid_grant', 'code_verifier sent but the authorization request had no code_challenge');
    let refreshToken;
    if (client.refreshHours > 0) {
      const issued = store.issueRefresh({ clientId: client.clientId, sessionHash: grant.sessionHash, username: grant.username, source: grant.source, sub: grant.claims.sub, scope: grant.scope, authTime: grant.authTime, expiresAt: refreshUntil(client) });
      grant.family = issued.family;
      refreshToken = issued.token;
    }
    decisions.note({ client, kind: 'token', outcome: 'pass', username: grant.username, reason: 'Authorization code exchanged for tokens' });
    return minter.mint({ issuer, client, claims: grant.claims, scope: grant.scope, authTime: grant.authTime, nonce: grant.nonce, refreshToken });
  }

  async function refresh(body, client, issuer, browserIp) {
    if (client.refreshHours === 0) throw new OAuthError('invalid_grant', 'refresh tokens are off for this application');
    const used = store.useRefresh(body.refresh_token, client.clientId);
    if (used.error) {
      decisions.note({ client, kind: 'refresh', outcome: 'fail', username: used.row?.username ?? '', reason: used.error });
      throw new OAuthError('invalid_grant', used.error);
    }
    const { row } = used;
    const granted = row.scope.split(' ');
    const scope = body.scope ? String(body.scope).split(' ').filter(Boolean) : granted;
    if (scope.some((item) => !granted.includes(item))) throw new OAuthError('invalid_scope', 'a refresh cannot add scopes');
    const result = await decisions.decide({ client, username: row.username, mode: 'recheck', scope: scope.join(' '), kind: 'refresh', browserIp, source: row.source });
    if (result.decision.reasonCode === 'IDENTITY_ERROR') {
      store.releaseRefresh(row);
      throw new OAuthError('temporarily_unavailable', 'the directory could not be reached; try again shortly', 503);
    }
    if (result.decision.outcome !== 'accept' || result.sub !== row.sub) {
      store.revokeFamily(row.family);
      throw new OAuthError('invalid_grant', `access withdrawn: ${result.decision.reason ?? 'the user changed'}`);
    }
    // No await between this check and issueRefresh (node:sqlite is synchronous), so nothing can
    // revoke the family in between; without it a replay during the policy check above would
    // revoke the family yet still leave the thief with a live successor token.
    if (!store.stillLive(row)) throw new OAuthError('invalid_grant', 'refresh token was revoked while it was being used: sign in again');
    const next = store.issueRefresh({ family: row.family, clientId: client.clientId, sessionHash: row.session_hash, username: row.username, source: row.source, sub: row.sub, scope: scope.join(' '), authTime: row.auth_time, expiresAt: row.expires_at });
    // No nonce in a refreshed ID token (OIDC Core 12.2).
    return minter.mint({ issuer, client, claims: result.claims, scope: scope.join(' '), authTime: row.auth_time, refreshToken: next.token });
  }

  app.post('/oidc/token', async ({ request, response, body }) => {
    const issuer = issuerOf(request);
    try {
      if (body.duplicateParams?.length) throw new OAuthError('invalid_request', `parameter given more than once: ${body.duplicateParams.join(', ')}`);
      let result;
      if (body.grant_type === 'client_credentials') result = await agentGrant.issue(request, body, issuer);
      else {
        const client = clients.authenticate(request, body);
        if (body.grant_type === 'authorization_code') result = await authorizationCode(body, client, issuer);
        else if (body.grant_type === 'refresh_token') result = await refresh(body, client, issuer, clientIp(request));
        else throw new OAuthError('unsupported_grant_type', 'grant_type must be authorization_code, refresh_token or client_credentials (agents)');
      }
      response.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', pragma: 'no-cache' });
      response.end(JSON.stringify(result));
    } catch (error) {
      if (!(error instanceof OAuthError)) throw error;
      oauthError(response, error, error.code === 'invalid_client' && request.headers.authorization ? { 'www-authenticate': 'Basic realm="radish"' } : {});
    }
  });

  // Bearer access token in the header (or form body, RFC 6750 2.2); the claims come from the
  // signed token itself, as Radish issued them.
  async function userinfo({ request, response, body }) {
    const header = /^Bearer\s+(\S+)$/i.exec(String(request.headers.authorization ?? ''))?.[1];
    const token = header ?? (request.method === 'POST' ? body.access_token : undefined);
    try {
      const { payload } = verifyJwt(token, keys.verificationKeys(), { issuer: issuerOf(request), typ: 'at+jwt' });
      const claims = Object.fromEntries(USERINFO_CLAIMS.filter((name) => payload[name] !== undefined).map((name) => [name, payload[name]]));
      response.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      response.end(JSON.stringify(claims));
    } catch (error) {
      response.writeHead(401, { 'www-authenticate': `Bearer error="invalid_token", error_description="${error.message}"`, 'cache-control': 'no-store' });
      response.end();
    }
  }
  app.get('/oidc/userinfo', userinfo);
  app.post('/oidc/userinfo', userinfo);
}
