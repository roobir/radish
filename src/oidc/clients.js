// OIDC clients (Work Centers › Applications): lookup by client_id, client authentication at the
// token endpoint (client_secret_basic or client_secret_post, RFC 6749 2.3.1; public clients
// send none and must use PKCE), exact redirect URI matching (no wildcards, no prefix match:
// RFC 9700 2.1) and generated secrets, stored only as a SHA-256 (they are 256-bit random).
import { randomToken, sha256, safeEqual } from '../lib/secrets.js';

export class OAuthError extends Error {
  constructor(code, description, status = 400) { super(description); this.code = code; this.status = status; }
}

const parseList = (text) => { try { const list = JSON.parse(text); return Array.isArray(list) ? list : []; } catch { return []; } };

export function shapeClient(row) {
  return row ? {
    id: row.id, name: row.name, clientId: row.client_id, appType: row.app_type, enabled: Boolean(row.enabled),
    public: Boolean(row.public_client), requirePkce: Boolean(row.require_pkce) || Boolean(row.public_client),
    redirectUris: parseList(row.redirect_uris), postLogoutRedirectUris: parseList(row.post_logout_redirect_uris),
    groupsFilter: row.groups_filter, accessTokenSeconds: row.access_token_minutes * 60, refreshHours: row.refresh_hours,
    secretHash: row.secret_hash, acceptAgentTokens: Boolean(row.accept_agent_tokens),
  } : null;
}

// A Basic header carries form-urlencoded id and secret (RFC 6749 2.3.1), so ':' or '%' in
// them arrive escaped.
function basicCredentials(header) {
  const match = /^Basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(String(header ?? ''));
  if (!match) return null;
  const decoded = Buffer.from(match[1], 'base64').toString('utf8');
  const colon = decoded.indexOf(':');
  if (colon < 0) return null;
  const unescape = (text) => { try { return decodeURIComponent(text.replace(/\+/g, ' ')); } catch { return null; } };
  const id = unescape(decoded.slice(0, colon));
  const secret = unescape(decoded.slice(colon + 1));
  return id === null || secret === null ? null : { id, secret };
}

export function createClients({ db }) {
  const byClientId = (clientId) => shapeClient(db.get('SELECT * FROM oidc_clients WHERE client_id = ?', String(clientId ?? '')));

  // For /authorize: an enabled client and one of its registered redirect URIs, compared exactly.
  function forAuthorize(clientId, redirectUri) {
    const client = byClientId(clientId);
    if (!client || !client.enabled) return { error: 'unknown or disabled client_id' };
    if (!redirectUri || !client.redirectUris.includes(redirectUri)) return { client, error: 'redirect_uri is not registered for this application' };
    return { client };
  }

  // For /token: returns the authenticated client or throws invalid_client (401).
  function authenticate(request, body) {
    const basic = basicCredentials(request.headers.authorization);
    if (basic && body.client_secret !== undefined) throw new OAuthError('invalid_request', 'use one client authentication method, not two');
    const clientId = basic?.id ?? body.client_id;
    const secret = basic?.secret ?? body.client_secret;
    const client = byClientId(clientId);
    const refuse = () => { throw new OAuthError('invalid_client', 'client authentication failed', 401); };
    if (!client || !client.enabled) refuse();
    if (basic && body.client_id !== undefined && body.client_id !== basic.id) refuse();
    if (client.public) {
      if (secret) refuse();
      return client;
    }
    if (!client.secretHash || !secret || !safeEqual(sha256(String(secret)), client.secretHash)) refuse();
    return client;
  }

  function newSecret(id) {
    const secret = randomToken(32);
    db.run('UPDATE oidc_clients SET secret_hash = ?, updated_at = ? WHERE id = ?', sha256(secret), new Date().toISOString(), id);
    return secret;
  }

  return { byClientId, forAuthorize, authenticate, newSecret, byId: (id) => shapeClient(db.get('SELECT * FROM oidc_clients WHERE id = ?', id)) };
}
