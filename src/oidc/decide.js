// An OIDC sign-in is a policy request like a RADIUS or TACACS+ login: request.protocol = oidc,
// request.service = app-login and the application stands in for the device (device.name = its
// name, device.vendor = its type, e.g. jenkins). The matched rule's OIDC result decides access
// and the roles claim. This module runs the engine, logs the outcome to Live logs and builds
// the claims for the ID token, the access token and userinfo.
import crypto from 'node:crypto';

const MAX_PATTERN = 200;

// Stable subject per person. Internal users have a uuid that never changes (0.1.8); an AD/LDAP
// user gets a name-based UUID of source + lower-cased user name, the same on every login and
// across restarts, without storing anything.
export function subjectOf(person, source) {
  if (person?.uuid) return person.uuid;
  const hex = crypto.createHash('sha256').update(`radish-oidc\n${source}\n${String(person?.username ?? '').toLowerCase()}`).digest('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-8${hex.slice(13, 16)}-${((parseInt(hex[16], 16) & 3) | 8).toString(16)}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

// The client's optional groups filter (an admin-written regex, capped) keeps AD's long group
// lists out of tokens; a bad pattern passes no group rather than all of them.
export function filterGroups(groups, pattern) {
  if (!pattern) return groups;
  if (pattern.length > MAX_PATTERN) return [];
  // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- admin-written, capped at MAX_PATTERN, validated on save
  try { const regex = new RegExp(pattern, 'i'); return groups.filter((group) => regex.test(group)); } catch { return []; }
}

export function buildClaims({ decision, person, sub, scope, client }) {
  const scopes = new Set(String(scope).split(' '));
  const claims = { sub, roles: decision.oidcProfile?.roles ?? [] };
  if (scopes.has('profile')) Object.assign(claims, { preferred_username: person.username, name: person.name || person.username });
  if (scopes.has('email') && person.email) Object.assign(claims, { email: person.email, email_verified: true });
  if (scopes.has('groups')) claims.groups = filterGroups(decision.groups ?? [], client.groupsFilter);
  return claims;
}

export function createOidcDecisions({ engine, logs }) {
  // mode: 'password' (login page) or 'recheck' (single sign-on, refresh: the user must still
  // exist, be enabled, unlocked and allowed). Returns {decision, claims, sub, person, source}.
  async function decide({ client, username, password = null, mode, scope, kind, browserIp = '', source = null }) {
    const started = Date.now();
    const context = {
      request: { protocol: 'oidc', service: 'app-login', method: mode === 'password' ? 'password' : kind },
      device: { name: client.name, vendor: client.appType, location: '', ip: '' },
      identity: { username }, endpoint: {}, radius: {}, tacacs: {}, oidc: { client_id: client.clientId, scope },
    };
    const decision = await engine.decide(context, { mode, password });
    // A session or refresh token belongs to the source that checked the password. Another
    // source knowing the same user name must not be taken as the same person.
    if (decision.outcome === 'accept' && source && decision.identitySource !== source) {
      Object.assign(decision, { outcome: 'reject', reasonCode: 'SOURCE_CHANGED', reason: `Identity source changed from ${source} to ${decision.identitySource}: sign in again` });
      decision.steps.push(`Result: REJECT - ${decision.reason}`);
    }
    const person = { username: decision.person?.username ?? username, uuid: decision.person?.uuid, email: decision.person?.email ?? '', name: decision.person?.name ?? '' };
    const sub = decision.outcome === 'accept' ? subjectOf(person, decision.identitySource) : '';
    const claims = decision.outcome === 'accept' ? buildClaims({ decision, person, sub, scope, client }) : null;
    logs.record({
      protocol: 'oidc', kind, outcome: decision.outcome === 'accept' ? 'pass' : 'fail', username, device: client.name, device_ip: '',
      endpoint: browserIp, policy_set: decision.policySet, rule: decision.rule, profile: decision.profile ?? '', identity_source: decision.identitySource,
      reason: decision.reason ?? '', duration_ms: Date.now() - started,
      detail: { method: context.request.method, service: 'app-login', steps: decision.steps, request: { client_id: client.clientId, scope },
        response: claims ? { sub, roles: claims.roles, groups: claims.groups?.length ?? 'not requested' } : {} },
    });
    return { decision, claims, sub, person, source: decision.identitySource };
  }

  // Token endpoint events that need no policy run (code exchange, logout), for Live logs.
  const note = ({ client, kind, outcome, username = '', reason = '', browserIp = '' }) => logs.record({
    protocol: 'oidc', kind, outcome, username, device: client?.name ?? 'unknown', device_ip: '', endpoint: browserIp, reason,
    detail: { request: { client_id: client?.clientId ?? '' } },
  });

  return { decide, note };
}
