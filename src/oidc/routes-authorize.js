// GET/POST /oidc/authorize (OIDC Core 3.1.2, authorization code flow only). The request is
// checked in the order RFC 6749 4.1.2.1 needs: client and redirect_uri first (an error there
// is shown here, never redirected), then everything else is reported to the app's redirect
// URI with state and iss (RFC 9207). A valid single sign-on session goes straight back with a
// code after the policy is re-checked; otherwise the browser goes to the sign-in page.
import { SCOPES } from './routes-discovery.js';
import { redirect, withParams, errorPage } from './web.js';

const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const PARAMS = ['response_type', 'client_id', 'redirect_uri', 'scope', 'state', 'nonce', 'code_challenge', 'code_challenge_method', 'prompt', 'max_age', 'response_mode'];
// On the sign-in page these all get the same "wrong user name or password" answer; NO_POLICY_SET
// is among them because it is decided before the password is checked.
export const IDENTITY_FAILURES = new Set(['USER_NOT_FOUND', 'BAD_PASSWORD', 'ACCOUNT_DISABLED', 'ACCOUNT_EXPIRED', 'ACCOUNT_LOCKED', 'IDENTITY_ERROR', 'SOURCE_CHANGED', 'NO_POLICY_SET', 'AGENT_BROWSER', 'AGENT_SOURCE']);
// From a session, only these mean the person is no longer who the session says: end it (and its
// refresh tokens) and ask for the password. An app without a policy is that app's problem, and
// a directory outage is temporary; neither may sign the person out of everything.
const SESSION_INVALID = new Set(['USER_NOT_FOUND', 'BAD_PASSWORD', 'ACCOUNT_DISABLED', 'ACCOUNT_EXPIRED', 'ACCOUNT_LOCKED', 'SOURCE_CHANGED']);

function duplicates({ request, url, body }) {
  if (request.method === 'POST') return body.duplicateParams ?? [];
  return PARAMS.filter((name) => url.searchParams.getAll(name).length > 1);
}

// Checks everything after client + redirect_uri. Returns {error: [code, text]} or {grant}.
function check(params, client) {
  const has = (name) => params[name] !== undefined && params[name] !== '';
  if (has('request')) return { error: ['request_not_supported', 'request objects are not supported'] };
  if (has('request_uri')) return { error: ['request_uri_not_supported', 'request_uri is not supported'] };
  if (params.response_type !== 'code') return { error: ['unsupported_response_type', 'only response_type=code is supported'] };
  if (has('response_mode') && params.response_mode !== 'query') return { error: ['invalid_request', 'only response_mode=query is supported'] };
  const requested = String(params.scope ?? '').split(' ').filter(Boolean);
  if (!requested.includes('openid')) return { error: ['invalid_scope', 'scope must include openid'] };
  const scope = [...new Set(requested.filter((s) => SCOPES.includes(s)))].join(' ');
  if (has('code_challenge')) {
    if ((params.code_challenge_method ?? 'plain') !== 'S256') return { error: ['invalid_request', 'code_challenge_method must be S256 (plain is not allowed)'] };
    if (!CHALLENGE.test(params.code_challenge)) return { error: ['invalid_request', 'code_challenge must be 43 base64url characters'] };
  } else if (client.requirePkce) return { error: ['invalid_request', 'this application must use PKCE (code_challenge with S256)'] };
  const prompt = new Set(String(params.prompt ?? '').split(' ').filter(Boolean));
  if (prompt.has('none') && prompt.size > 1) return { error: ['invalid_request', 'prompt=none cannot be combined with other values'] };
  let maxAge = null;
  if (has('max_age')) {
    maxAge = Number(params.max_age);
    if (!Number.isInteger(maxAge) || maxAge < 0) return { error: ['invalid_request', 'max_age must be a whole number of seconds'] };
  }
  return { grant: { clientId: client.clientId, redirectUri: params.redirect_uri, scope, state: params.state, nonce: params.nonce, codeChallenge: params.code_challenge, prompt: [...prompt], maxAge } };
}

export function registerAuthorize(app, { issuerOf, clients, store, decisions, cookie, clientIp, finish }) {
  async function authorize(context) {
    const { request, response } = context;
    const params = request.method === 'POST' ? context.body : context.query;
    const issuer = issuerOf(request);
    const { client, error } = clients.forAuthorize(params.client_id, params.redirect_uri);
    if (error) return errorPage(response, 400, `${error}. Radish will not send your browser on from here.`);
    const fail = (code, text) => redirect(response, withParams(params.redirect_uri, { error: code, error_description: text, state: params.state, iss: issuer }));
    const repeated = duplicates(context);
    if (repeated.length) return fail('invalid_request', `parameter given more than once: ${repeated.join(', ')}`);
    const checked = check(params, client);
    if (checked.error) return fail(...checked.error);
    const { grant } = checked;

    const token = context.cookies[cookie.name];
    const session = grant.prompt.includes('login') ? null : store.session(token);
    const fresh = session && (grant.maxAge === null || Date.now() / 1000 - session.auth_time <= grant.maxAge);
    const toLogin = () => (grant.prompt.includes('none') ? fail('login_required', 'no Radish sign-in session') : redirect(response, `/oidc/login?request=${store.createPending(grant)}`));
    if (!fresh) return toLogin();

    const result = await decisions.decide({ client, username: session.username, mode: 'recheck', scope: grant.scope, kind: 'sso', browserIp: clientIp(request), source: session.source });
    if (result.decision.outcome !== 'accept') {
      if (result.decision.reasonCode === 'IDENTITY_ERROR') return fail('temporarily_unavailable', 'the directory could not be reached; try again shortly');
      if (!SESSION_INVALID.has(result.decision.reasonCode)) return fail('access_denied', `${session.username} is not allowed to use ${client.name}`);
      store.endSession(token);
      response.setHeader('set-cookie', cookie.clear());
      return toLogin();
    }
    return finish(response, { issuer, client, grant, result, authTime: session.auth_time, sessionToken: token });
  }

  app.get('/oidc/authorize', authorize);
  app.post('/oidc/authorize', authorize);
}
