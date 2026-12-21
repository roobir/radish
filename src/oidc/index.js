// Radish as an OpenID Provider: wiring for keys, clients, state, policy decisions and the
// routes. register(app) adds the OIDC routes to a listener; app.js calls it for the admin GUI
// listener (single-port labs) and for the OIDC-only listener (the one to publish).
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '../lib/secrets.js';
import { createKeyStore } from './keys.js';
import { createClients } from './clients.js';
import { createOidcStore } from './store.js';
import { createOidcDecisions } from './decide.js';
import { createTokenMinter } from './tokens.js';
import { registerDiscovery } from './routes-discovery.js';
import { registerAuthorize } from './routes-authorize.js';
import { registerLogin } from './routes-login.js';
import { registerToken } from './routes-token.js';
import { redirect, withParams, ssoCookie } from './web.js';
import { createAgentGrant } from '../agents/client-credentials.js';

const LOGIN_PAGE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'public', 'oidc', 'login.html');

// clientIp and trustsPeer come from web/client-ip.js (RADISH_TRUSTED_PROXIES); agentAuth from
// agents/auth.js (client credentials for internal agents).
export function createOidc({ db, box, config, engine, logs, clientIp, trustsPeer, agentAuth }) {
  const keys = createKeyStore({ db, box });
  const clients = createClients({ db });
  const store = createOidcStore({ db, sessionHours: config.oidc.sessionHours });
  const decisions = createOidcDecisions({ engine, logs });
  const minter = createTokenMinter({ keys });
  const agentGrant = createAgentGrant({ agentAuth, clients, engine, logs, keys });
  const cookie = ssoCookie(config.secureCookies);

  // With RADISH_OIDC_ISSUER unset (labs), the issuer follows the address the browser used;
  // X-Forwarded-Proto/Host count only from a trusted proxy.
  const issuerOf = (request) => {
    if (config.oidc.issuer) return config.oidc.issuer;
    const trusted = trustsPeer(request);
    const forwarded = (name) => (trusted ? String(request.headers[name] ?? '').split(',')[0].trim() : '');
    const proto = forwarded('x-forwarded-proto') || (request.socket.encrypted ? 'https' : 'http');
    return `${proto === 'https' ? 'https' : 'http'}://${forwarded('x-forwarded-host') || request.headers.host || 'localhost'}`;
  };

  // Issues the code for an accepted request and sends the browser back to the app, or returns
  // the URL when the sign-in page navigates there itself (response = null).
  function finish(response, { issuer, client, grant, result, authTime, sessionToken }) {
    const code = store.issueCode({
      clientId: client.clientId, redirectUri: grant.redirectUri, scope: grant.scope, nonce: grant.nonce, codeChallenge: grant.codeChallenge,
      claims: result.claims, username: result.person.username, source: result.source, authTime, sessionHash: sessionToken ? sha256(sessionToken) : null,
    });
    const location = withParams(grant.redirectUri, { code, state: grant.state, iss: issuer });
    if (!response) return location;
    return redirect(response, location);
  }

  function register(app) {
    const shared = { issuerOf, clients, store, decisions, cookie, clientIp, finish, keys, minter, agentGrant, sessionHours: config.oidc.sessionHours, loginPage: LOGIN_PAGE };
    registerDiscovery(app, shared);
    registerAuthorize(app, shared);
    registerLogin(app, shared);
    registerToken(app, shared);
  }

  return { register, keys, clients, store, issuerOf, issuer: () => config.oidc.issuer, prune: () => store.prune() };
}
