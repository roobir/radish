// Authenticates an internal agent on the agent API, the MCP endpoint and the OIDC token endpoint
// (client credentials). The agent presents its API token, as a Bearer token or as the password
// in HTTP Basic (username:token). It must be enabled, not expired, and call from one of its
// allowed sources. Failures are limited per client address, as sign-ins are; the answer never
// says which check failed, so a token cannot be probed.
import { cleanIp } from '../devices.js';
import { safeEqual } from '../lib/secrets.js';
import { HttpError } from '../web/http.js';
import { createRateLimit } from '../oidc/web.js';
import { sourceAllowed } from '../policy/agent-checks.js';
import { hashToken, TOKEN_PREFIX } from './credentials.js';

const parseList = (text) => { try { const list = JSON.parse(text); return Array.isArray(list) ? list : []; } catch { return []; } };

export function shapeAgent(row) {
  return {
    id: row.id, username: row.username, uuid: row.uuid, groups: parseList(row.groups), allowedSources: parseList(row.allowed_sources),
    expiresAt: row.expires_at, description: row.description,
  };
}

export function createAgentAuth({ db, clientIp }) {
  const limits = createRateLimit();

  function basicOf(header) {
    const match = /^Basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(String(header ?? ''));
    if (!match) return null;
    const decoded = Buffer.from(match[1], 'base64').toString('utf8');
    const colon = decoded.indexOf(':');
    return colon < 0 ? null : { username: decoded.slice(0, colon), token: decoded.slice(colon + 1) };
  }

  // Returns {agent, ip} or {error, status}. expectUsername: the Basic user name must match.
  function check(token, ip, expectUsername = null) {
    if (limits.blocked(ip)) return { status: 429, error: 'too many failed agent sign-ins from this address; wait 15 minutes' };
    const refuse = () => { limits.fail(ip); return { status: 401, error: 'agent authentication failed' }; };
    if (!String(token ?? '').startsWith(TOKEN_PREFIX)) return refuse();
    const hash = hashToken(token);
    const row = db.get("SELECT * FROM users WHERE api_token_hash = ? AND kind = 'agent'", hash);
    if (!row || !safeEqual(row.api_token_hash, hash)) return refuse();
    if (expectUsername !== null && row.username.toLowerCase() !== String(expectUsername).toLowerCase()) return refuse();
    const stamp = new Date().toISOString();
    if (!row.enabled || (row.expires_at && row.expires_at < stamp)) return refuse();
    if (!sourceAllowed(parseList(row.allowed_sources), ip)) return refuse();
    limits.clear(ip);
    return { agent: shapeAgent(row), ip };
  }

  // Bearer or Basic, for the agent API and MCP. Throws HttpError on failure.
  function fromRequest(request) {
    const ip = cleanIp(clientIp(request));
    const header = String(request.headers.authorization ?? '');
    const bearer = /^Bearer\s+(\S+)$/i.exec(header)?.[1];
    const basic = bearer ? null : basicOf(header);
    const result = check(bearer ?? basic?.token, ip, basic ? basic.username : null);
    if (result.error) throw new HttpError(result.status, result.error);
    return result;
  }

  // HTTP Basic only, for the token endpoint: returns {agent, ip} or {error, status}, or null when
  // the request carries no Basic credentials with an agent token (not an agent: the caller refuses).
  function fromBasic(request) {
    const basic = basicOf(request.headers.authorization);
    if (!basic || !basic.token.startsWith(TOKEN_PREFIX)) return null;
    return check(basic.token, cleanIp(clientIp(request)), basic.username);
  }

  return { fromRequest, fromBasic };
}
