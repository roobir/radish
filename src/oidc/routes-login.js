// The end-user sign-in page (public/oidc/login.html) and RP-initiated logout (OIDC
// RP-Initiated Logout 1.0). The page posts JSON with fetch and then navigates itself, so the
// GUI's CSP (form-action 'self') never blocks the hop back to the app. Sign-in is separate
// from the admin GUI: its own cookie, its own rate limit, internal users and AD/LDAP via the
// matching policy set, and the per-user lockout from Settings.
import fs from 'node:fs';
import { HttpError } from '../web/http.js';
import { verifyJwt } from './jwt.js';
import { IDENTITY_FAILURES } from './routes-authorize.js';
import { redirect, withParams, createRateLimit, sameOrigin } from './web.js';

const GENERIC = 'Wrong user name or password, or the account is locked.';

export function registerLogin(app, { issuerOf, clients, store, decisions, cookie, clientIp, finish, keys, sessionHours, loginPage }) {
  const limits = createRateLimit();

  app.get('/oidc/login', ({ response }) => {
    response.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    fs.createReadStream(loginPage).on('error', () => response.destroy()).pipe(response);
  });

  app.get('/oidc/login/info', ({ query }) => {
    const pending = store.pending(query.request);
    const client = pending ? clients.byClientId(pending.clientId) : null;
    return client ? { application: client.name } : { expired: true };
  });

  app.post('/oidc/login', async ({ request, response, body }) => {
    if (!sameOrigin(request)) throw new HttpError(403, 'cross-origin sign-in refused');
    const ip = clientIp(request);
    if (limits.blocked(ip)) throw new HttpError(429, 'Too many failed sign-ins from this address. Wait 15 minutes.');
    const grant = store.pending(body.request);
    const client = grant ? clients.byClientId(grant.clientId) : null;
    if (!grant || !client?.enabled) throw new HttpError(400, 'This sign-in page has expired. Go back to the application and sign in again.');
    const username = String(body.username ?? '').trim().slice(0, 128);
    const result = await decisions.decide({ client, username, password: String(body.password ?? ''), mode: 'password', scope: grant.scope, kind: 'authentication', browserIp: ip });
    const { decision } = result;
    // NO_POLICY_SET comes before the password check, so it must look like any other failure.
    if (decision.outcome !== 'accept' && IDENTITY_FAILURES.has(decision.reasonCode)) {
      limits.fail(ip);
      throw new HttpError(decision.reasonCode === 'IDENTITY_ERROR' ? 503 : 401, decision.reasonCode === 'IDENTITY_ERROR' ? 'The directory could not be reached. Try again in a moment.' : GENERIC);
    }
    limits.clear(ip);
    store.dropPending(body.request);
    const authTime = Math.floor(Date.now() / 1000);
    const token = store.createSession({ username: result.person.username, source: result.source, sub: result.sub || 'denied', authTime, clientIp: ip });
    response.setHeader('set-cookie', cookie.set(token, sessionHours));
    const issuer = issuerOf(request);
    if (decision.outcome !== 'accept') {
      const back = withParams(grant.redirectUri, { error: 'access_denied', error_description: `${username} is not allowed to use ${client.name}`, state: grant.state, iss: issuer });
      return { denied: true, message: `You are signed in, but ${client.name} is not open to you. Ask an administrator for access.`, back };
    }
    return { redirect: finish(null, { issuer, client, grant, result, authTime, sessionToken: token }) };
  });

  // Ends the Radish session (and its refresh tokens), then returns to a registered
  // post_logout_redirect_uri when the id_token_hint names the app; else shows "signed out".
  async function logout({ request, response, query, body, cookies }) {
    const params = request.method === 'POST' ? body : query;
    let client = params.client_id ? clients.byClientId(params.client_id) : null;
    let username = '';
    if (params.id_token_hint) {
      try {
        const { payload } = verifyJwt(params.id_token_hint, keys.verificationKeys(), { issuer: issuerOf(request), allowExpired: true });
        const hinted = clients.byClientId(Array.isArray(payload.aud) ? payload.aud[0] : payload.aud);
        if (client && hinted && hinted.clientId !== client.clientId) client = null;
        else client = hinted;
        username = payload.preferred_username ?? payload.sub;
      } catch { client = null; }
    }
    store.endSession(cookies[cookie.name]);
    response.setHeader('set-cookie', cookie.clear());
    decisions.note({ client, kind: 'logout', outcome: 'info', username, reason: 'Signed out of Radish', browserIp: clientIp(request) });
    const target = params.post_logout_redirect_uri;
    if (target && client?.postLogoutRedirectUris.includes(target)) return redirect(response, withParams(target, { state: params.state }));
    return redirect(response, '/oidc/login?signedout=1');
  }
  app.get('/oidc/logout', logout);
  app.post('/oidc/logout', logout);
}
