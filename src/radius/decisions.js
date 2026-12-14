// RADIUS decisions behind the rlm_rest API: builds the policy context from request attributes,
// asks the engine, logs to the live log and turns the result into rlm_rest JSON.
import { classify, replyFromProfile, isMab, EAP_TYPES } from './attributes.js';
import { deviceContext } from '../devices.js';
import { normalizeMac } from '../policy/identity.js';

// Attributes never written to the log (passwords, crypto material, opaque state).
const HIDDEN = /^(User-Password|CHAP-Password|CHAP-Challenge|MS-CHAP.*|EAP-Message|Message-Authenticator|State|Proxy-State|TLS-.*)$/i;
const visible = (attributes) => Object.fromEntries(Object.entries(attributes).filter(([name]) => !HIDDEN.test(name)));
const deviceIdOf = (shortname) => Number(/^dev-(\d+)$/.exec(shortname ?? '')?.[1] ?? 0);

export function createRadiusDecisions({ devices, engine, identity, logs, sessions }) {
  const deviceFor = (query) => {
    const device = devices.findById(deviceIdOf(query.client));
    return device ? { ...device, ip: query.src ?? device.address } : null;
  };

  const context = (device, attributes, overrides = {}) => {
    const { service, method } = classify(attributes);
    return {
      request: { protocol: 'radius', service, method, ...overrides },
      device: deviceContext(device), radius: attributes, tacacs: {},
      identity: { username: String(overrides.username ?? attributes['User-Name'] ?? '') },
      endpoint: { mac: normalizeMac(attributes['Calling-Station-Id']), group: '' },
    };
  };

  const record = (decision, ctx, device, started, response = {}) => logs.record({
    protocol: 'radius', kind: 'authentication', outcome: decision.outcome === 'accept' ? 'pass' : 'fail',
    username: ctx.identity.username, device: device?.name ?? 'unknown', device_ip: device?.ip ?? '', endpoint: ctx.endpoint.mac,
    policy_set: decision.policySet, rule: decision.rule, profile: decision.profile ?? '', identity_source: decision.identitySource,
    reason: decision.reason ?? '', duration_ms: Date.now() - started,
    detail: { method: ctx.request.method, service: ctx.request.service, steps: decision.steps, request: visible(ctx.radius), response },
  });

  const answer = (decision, extra = {}) => {
    if (decision.outcome !== 'accept') return { status: 401 };
    return { status: 200, body: { ...extra, ...replyFromProfile(decision.radiusProfile) } };
  };

  function client(ip) {
    const device = devices.findByIp(ip);
    if (!device || !device.radiusSecret) {
      logs.record({ protocol: 'radius', kind: 'connection', outcome: 'fail', device: device?.name ?? 'unknown', device_ip: ip ?? '',
        reason: device ? `Device '${device.name}' has no RADIUS shared secret` : `Unknown network device ${ip}: request dropped` });
      return null;
    }
    const body = {
      'control:FreeRADIUS-Client-IP-Address': device.ip, 'control:FreeRADIUS-Client-Secret': device.radiusSecret,
      'control:FreeRADIUS-Client-Shortname': `dev-${device.id}`, 'control:FreeRADIUS-Client-NAS-Type': 'other',
    };
    if (device.requireMessageAuthenticator === 'yes') body['control:FreeRADIUS-Client-Require-MA'] = 'yes';
    if (device.requireMessageAuthenticator === 'no') body['control:FreeRADIUS-Client-Require-MA'] = 'no';
    return body;
  }

  async function authorize(attributes, query) {
    const started = Date.now();
    const device = deviceFor(query);
    const ctx = context(device, attributes);
    if (ctx.request.method === 'chap') {
      const decision = { outcome: 'reject', steps: ['CHAP needs clear-text passwords, which Radish never stores'], reason: 'CHAP is not supported: use PAP, EAP or TACACS+' };
      record(decision, ctx, device, started);
      return { status: 401 };
    }
    const mode = ctx.request.method === 'mab' || isMab(attributes) ? 'mab' : 'password';
    const decision = await engine.decide(ctx, { mode, password: String(attributes['User-Password'] ?? '') });
    const result = answer(decision, { 'control:Auth-Type': 'Accept' });
    record(decision, ctx, device, started, result.body ? { attributes: Object.keys(result.body).filter((k) => k.startsWith('reply:')) } : {});
    return result;
  }

  // Inside PEAP/TTLS. MSCHAPv2 needs the NT hash; TTLS-PAP is verified here directly.
  async function inner(attributes, query) {
    const username = String(attributes['User-Name'] ?? '');
    if (attributes['User-Password'] !== undefined) {
      const device = deviceFor(query);
      const decision = await engine.decide(context(device, attributes, { method: 'eap-ttls' }), { mode: 'password', password: String(attributes['User-Password']) });
      return decision.outcome === 'accept' ? { status: 200, body: { 'control:Auth-Type': 'Accept' } } : { status: 401 };
    }
    const credentials = identity.innerCredentials(username);
    if (!credentials) return { status: 404 };
    return { status: 200, body: { 'control:NT-Password': `0x${credentials.ntHash}` } };
  }

  async function postAuth(attributes, query) {
    const started = Date.now();
    const device = deviceFor(query);
    const method = EAP_TYPES[Number(query.eap)] ?? `eap-${String(query.eap ?? '').toLowerCase() || 'unknown'}`;
    const ctx = context(device, attributes, { method, username: query.inner || attributes['User-Name'] });
    const decision = await engine.decide(ctx, { mode: 'lookup' });
    const result = answer(decision);
    record(decision, ctx, device, started, result.body ? { attributes: Object.keys(result.body) } : {});
    return result;
  }

  function reject(attributes, query) {
    const device = deviceFor(query);
    const ctx = context(device, attributes, { username: query.inner || attributes['User-Name'] });
    const failure = [attributes['Module-Failure-Message']].flat().filter(Boolean).join('; ');
    record({ outcome: 'reject', steps: ['FreeRADIUS rejected the EAP conversation', failure].filter(Boolean), reason: failure || 'EAP authentication failed' }, ctx, device, Date.now());
    return { status: 204 };
  }

  function accounting(attributes, query) {
    sessions.update(attributes, deviceFor(query));
    return { status: 204 };
  }

  return { client, authorize, inner, postAuth, reject, accounting };
}
