// The policy engine. Same model for RADIUS and TACACS+:
//   1. pick the first enabled policy set whose conditions match the request,
//   2. authenticate (password, MAB endpoint lookup, or lookup-only after EAP/TACACS login)
//      against the set's ordered identity sources,
//   3. walk the set's authorization rules top-down; the first match gives the result:
//      a RADIUS authorization profile, or a TACACS+ shell profile + optional command set.
// Every step is recorded so the live log can show exactly why a request passed or failed.
import { evaluate, describe } from './conditions.js';
import { timeOf } from './clock.js';
import { checkAgent } from './agent-checks.js';

export const REASONS = {
  NO_POLICY_SET: 'No policy set matched the request',
  USER_NOT_FOUND: 'User not found in any identity source of the policy set',
  BAD_PASSWORD: 'Authentication failed: wrong password',
  ACCOUNT_DISABLED: 'Account is disabled',
  ACCOUNT_EXPIRED: 'Account has expired',
  ACCOUNT_LOCKED: 'Account is locked after repeated wrong passwords',
  IDENTITY_ERROR: 'Identity source unreachable or misconfigured',
  UNKNOWN_ENDPOINT: 'Endpoint MAC address is not registered',
  ENDPOINT_DISABLED: 'Endpoint is disabled',
  NO_RULE: 'No authorization rule matched',
  NO_RESULT: 'The matched rule has no result for this protocol',
  DENY_PROFILE: 'The matched rule selected a deny profile',
  UNKNOWN_PROTOCOL: 'Radish has no result type for this protocol',
  AGENT_SOURCE: 'Agent request from an address outside its allowed sources',
  AGENT_BROWSER: 'Agents cannot use browser sign-in; use OIDC client credentials',
};

// The protocols a rule can return a result for. Anything else is refused before any identity
// source is asked, so a new protocol can never borrow another protocol's result by accident.
const PROTOCOLS = new Set(['radius', 'tacacs', 'oidc']);

const STATUS_REASON = { 'not_found': 'USER_NOT_FOUND', 'bad_password': 'BAD_PASSWORD', 'disabled': 'ACCOUNT_DISABLED', 'expired': 'ACCOUNT_EXPIRED', 'locked': 'ACCOUNT_LOCKED', 'error': 'IDENTITY_ERROR' };
const parse = (text, fallback) => { try { return JSON.parse(text); } catch { return fallback; } };

// timeZone: () => IANA zone name from Settings, or '' for the server clock.
export function createEngine({ db, identity, timeZone = () => '' }) {
  const QUERIES = {
    radius_profiles: 'SELECT * FROM radius_profiles WHERE id = ?',
    shell_profiles: 'SELECT * FROM shell_profiles WHERE id = ?',
    command_sets: 'SELECT * FROM command_sets WHERE id = ?',
    oidc_profiles: 'SELECT * FROM oidc_profiles WHERE id = ?',
  };
  const profile = (table, id) => {
    const row = id ? db.get(QUERIES[table], id) : null;
    return row ? { ...row, attributes: parse(row.attributes ?? '[]', []), rules: parse(row.rules ?? '[]', []), roles: parse(row.roles ?? '[]', []) } : null;
  };

  function reject(decision, code, extra = '') {
    decision.outcome = 'reject';
    decision.reasonCode = code;
    decision.reason = REASONS[code] + (extra ? ` (${extra})` : '');
    decision.steps.push(`Result: REJECT - ${decision.reason}`);
    return decision;
  }

  // mode: 'password' | 'lookup' | 'recheck' | 'mab'. password is only used in 'password' mode.
  // 'lookup' trusts an earlier password check and lets an unknown user reach the rules (TACACS+
  // authorization); 'recheck' (OIDC single sign-on and refresh) rejects a user who is gone.
  // dryRun (the GUI simulator): same decision, but no lockout counter, timestamp or rule hit changes.
  async function decide(context, { mode = 'password', password = null, dryRun = false } = {}) {
    const steps = [];
    const decision = { outcome: 'reject', steps, policySet: '', rule: '', identitySource: '', groups: [] };
    context.time = timeOf(new Date(), timeZone());
    context.identity = { username: context.identity?.username ?? '', groups: [], source: '', kind: 'person' };
    steps.push(`Received ${String(context.request.protocol).toUpperCase()} ${context.request.method} request (${context.request.service}) from ${context.device?.name ?? 'unknown device'}`);
    if (!PROTOCOLS.has(context.request.protocol)) return reject(decision, 'UNKNOWN_PROTOCOL', String(context.request.protocol));

    const sets = db.all('SELECT * FROM policy_sets WHERE enabled = 1 ORDER BY position, id');
    const set = sets.find((candidate) => evaluate(parse(candidate.conditions, {}), context));
    if (!set) return reject(decision, 'NO_POLICY_SET');
    decision.policySet = set.name;
    steps.push(`Policy set '${set.name}' matched (${describe(parse(set.conditions, {}))})`);

    if (mode === 'mab') {
      const found = identity.endpoint(context.endpoint?.mac, { dryRun });
      if (found.found && !found.enabled) return reject(decision, 'ENDPOINT_DISABLED');
      if (!found.found && set.unknown_endpoint !== 'continue') return reject(decision, 'UNKNOWN_ENDPOINT', context.endpoint?.mac);
      context.endpoint.group = found.group;
      decision.identitySource = 'endpoints';
      steps.push(found.found ? `Endpoint ${context.endpoint.mac} found in group '${found.group || 'none'}'` : `Unknown endpoint ${context.endpoint.mac}: policy set says continue`);
    } else {
      const sources = parse(set.identity_sources, ['internal']);
      const result = await identity.authenticate(sources, context.identity.username, password, { verify: mode === 'password', steps, dryRun });
      decision.person = result.person ?? null;
      if (result.status !== 'ok' && !(mode === 'lookup' && result.status === 'not_found')) {
        decision.identitySource = result.source ?? '';
        return reject(decision, STATUS_REASON[result.status] ?? 'USER_NOT_FOUND');
      }
      const kind = result.user?.kind === 'agent' ? 'agent' : 'person';
      Object.assign(context.identity, { groups: result.groups ?? [], source: result.source ?? '', kind });
      Object.assign(decision, { identitySource: result.source ?? '', groups: result.groups ?? [], kind });
      if (kind === 'agent') {
        const problem = checkAgent(context, { allowedSources: parse(result.user.allowed_sources, []) }, steps);
        if (problem) return reject(decision, problem.code, problem.extra);
      }
      // The groups the rules will test, so a fall-through to Default explains itself in Live logs.
      const groups = result.groups ?? [];
      steps.push(`Groups: ${groups.length ? groups.slice(0, 20).join(', ') + (groups.length > 20 ? ` (+${groups.length - 20} more)` : '') : 'none'}`);
    }

    const rules = db.all('SELECT * FROM policy_rules WHERE policy_set_id = ? AND enabled = 1 ORDER BY position, id', set.id);
    const rule = rules.find((candidate) => evaluate(parse(candidate.conditions, {}), context));
    if (!rule) return reject(decision, 'NO_RULE');
    if (!dryRun) db.run('UPDATE policy_rules SET hits = hits + 1 WHERE id = ?', rule.id);
    decision.rule = rule.name;
    steps.push(`Authorization rule '${rule.name}' matched (${describe(parse(rule.conditions, {}))})`);

    if (context.request.protocol === 'tacacs') {
      decision.shellProfile = profile('shell_profiles', rule.shell_profile_id);
      decision.commandSet = profile('command_sets', rule.command_set_id);
      if (!decision.shellProfile) return reject(decision, 'NO_RESULT', 'no shell profile');
      decision.profile = decision.shellProfile.name;
      if (decision.shellProfile.decision === 'reject') return reject(decision, 'DENY_PROFILE', decision.profile);
      steps.push(`Shell profile '${decision.profile}'${decision.commandSet ? `, command set '${decision.commandSet.name}'` : ''}`);
    } else if (context.request.protocol === 'oidc') {
      decision.oidcProfile = profile('oidc_profiles', rule.oidc_profile_id);
      if (!decision.oidcProfile) return reject(decision, 'NO_RESULT', 'no OIDC result');
      decision.profile = decision.oidcProfile.name;
      if (decision.oidcProfile.decision === 'reject') return reject(decision, 'DENY_PROFILE', decision.profile);
      steps.push(`OIDC result '${decision.profile}' (roles: ${decision.oidcProfile.roles.join(', ') || 'none'})`);
    } else if (context.request.protocol === 'radius') {
      decision.radiusProfile = profile('radius_profiles', rule.radius_profile_id);
      if (!decision.radiusProfile) return reject(decision, 'NO_RESULT', 'no RADIUS profile');
      decision.profile = decision.radiusProfile.name;
      if (decision.radiusProfile.decision === 'reject') return reject(decision, 'DENY_PROFILE', decision.profile);
      steps.push(`Authorization profile '${decision.profile}' (${decision.radiusProfile.attributes.length} attributes)`);
    } else {
      // Unreachable while PROTOCOLS matches the branches above; an AAA decision must never
      // fall through to ACCEPT, so a mismatch rejects.
      return reject(decision, 'UNKNOWN_PROTOCOL', String(context.request.protocol));
    }
    decision.outcome = 'accept';
    steps.push('Result: ACCEPT');
    return decision;
  }

  return { decide };
}
