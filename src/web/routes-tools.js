// Tooling API: the GUI schema, the policy simulator, LDAP tests and EAP certificates.
// Device types and their configuration live in routes-templates.js.
import { HttpError } from './http.js';
import { ATTRIBUTES, OPERATORS } from '../policy/conditions.js';
import { describeLibrary } from '../templates/index.js';
import { testSource } from '../ldap/directory.js';
import { plaintextWarning } from '../ldap/warnings.js';
import { normalizeMac } from '../policy/identity.js';
import { authorizeCommand } from '../policy/commands.js';
import { buildClaims, subjectOf } from '../oidc/decide.js';

// A simulation with a password checks a real password with lockout counting off (dry run), so
// each one is audited and they are limited per administrator and target user: the simulator must
// not become a silent, lockout-free way to guess device users' passwords. The window is fixed
// from the first attempt, so an entry always expires.
const SIMULATIONS_PER_WINDOW = 10;
const SIMULATION_WINDOW_MS = 15 * 60_000;

// One spelling per target for the limit and the audit: directories match user names regardless
// of case and surrounding spaces, so 'WAF1' and ' waf1' must not get buckets of their own.
const targetOf = (username) => String(username ?? '').trim().toLowerCase().slice(0, 64);

export function createSimulationGuard({ audit, limit = SIMULATIONS_PER_WINDOW, windowMs = SIMULATION_WINDOW_MS } = {}) {
  const attempts = new Map();
  const record = (adminName, protocol, username, outcome) => audit.record(adminName, 'simulate with password', protocol, targetOf(username), `outcome: ${outcome}`);
  return {
    // Runs one password simulation: refused with 429 (and audited) when this administrator has
    // tested this user's password too often; otherwise counted, run and audited however it ends.
    async run(adminName, protocol, username, simulate) {
      const t = Date.now();
      if (attempts.size > 1000) for (const [key, entry] of attempts) if (entry.until <= t) attempts.delete(key);
      const target = targetOf(username);
      const key = `${adminName}|${target}`;
      const entry = attempts.get(key);
      const live = entry && entry.until > t;
      if (live && entry.count >= limit) {
        record(adminName, protocol, target, 'refused, rate limit');
        throw new HttpError(429, `too many password simulations for '${target}'; try again in ${Math.ceil((entry.until - t) / 60_000)} minutes`);
      }
      attempts.set(key, { count: live ? entry.count + 1 : 1, until: live ? entry.until : t + windowMs });
      let outcome = 'error';
      try {
        const decision = await simulate();
        outcome = decision.outcome;
        return decision;
      } finally {
        record(adminName, protocol, target, outcome);
      }
    },
  };
}

export function registerTools(app, deps) {
  const { requireRole, db, box, definitions, dictionary, engine, devices, certificates, supervisor, audit, oidc } = deps;
  const simulations = deps.simulationGuard ?? createSimulationGuard({ audit });

  app.get('/api/schema', requireRole('readonly'), () => ({
    resources: definitions,
    conditionAttributes: ATTRIBUTES, operators: OPERATORS,
    identitySources: ['internal', ...db.all('SELECT name FROM ldap_sources ORDER BY name').map((row) => `ldap:${row.name}`)],
    radiusAttributes: dictionary.suggestions(),
    vendorLabels: Object.fromEntries(describeLibrary().map((t) => [t.key, t.label])),
  }));

  // Everything the edit forms offer in their dropdowns, in one small request: names only, sorted
  // case-insensitively, identity groups split by kind (a user's groups never list printers).
  app.get('/api/options', requireRole('readonly'), () => {
    const names = (table) => db.all(`SELECT id, name FROM ${table} ORDER BY name COLLATE NOCASE`);
    const groups = (kind) => db.all('SELECT name FROM identity_groups WHERE kind = ? ORDER BY name COLLATE NOCASE', kind).map((row) => row.name);
    return {
      refs: Object.fromEntries(['policy_sets', 'radius_profiles', 'shell_profiles', 'command_sets', 'oidc_profiles'].map((table) => [table, names(table)])),
      suggestions: { user_groups: groups('user'), endpoint_groups: groups('endpoint'), identity_sources: ['internal', ...db.all('SELECT name FROM ldap_sources ORDER BY name COLLATE NOCASE').map((row) => `ldap:${row.name}`)] },
    };
  });

  // Dry run through the policy engine: no auth log entry, no lockout counter or rule hit changes,
  // no device needs to be online. With a password it is audited and rate-limited (see above).
  app.post('/api/simulate', requireRole('operator'), async ({ body, admin }) => {
    if (body.protocol === 'oidc') return simulateOidc(body, admin);
    const device = body.deviceId ? devices.findById(Number(body.deviceId)) : null;
    const protocol = body.protocol === 'tacacs' ? 'tacacs' : 'radius';
    const method = body.method || (protocol === 'tacacs' ? 'ascii' : 'pap');
    const service = body.service || (method === 'mab' || method.startsWith('eap') ? 'network-access' : 'device-admin');
    const context = {
      request: { protocol, service, method },
      device: device ? { name: device.name, vendor: device.vendor, location: device.location, ip: device.address.split('/')[0] } : { name: 'simulator', vendor: body.vendor ?? '', location: '', ip: '' },
      identity: { username: String(body.username ?? '') }, endpoint: { mac: normalizeMac(body.mac), group: '' },
      radius: body.attributes ?? {}, tacacs: { service: body.tacacsService ?? '', cmd: body.command ?? '' },
    };
    const [word = '', ...words] = String(body.command ?? '').trim().split(/\s+/);
    context.tacacs.cmd = word;
    const mode = method === 'mab' ? 'mab' : body.password ? 'password' : 'lookup';
    const decide = () => engine.decide(context, { mode, password: body.password ?? null, dryRun: true });
    const decision = mode === 'password' ? await simulations.run(admin.username, protocol, context.identity.username, decide) : await decide();
    if (protocol === 'tacacs' && word && decision.outcome === 'accept') {
      const verdict = authorizeCommand(decision.commandSet, word, words.join(' '));
      decision.steps.push(`Command '${[word, ...words].join(' ')}': ${verdict.permit ? 'PERMIT' : 'DENY'} (${verdict.rule})`);
      if (!verdict.permit) Object.assign(decision, { outcome: 'reject', reason: `Command denied: ${verdict.rule}` });
    }
    return { ...decision, mode };
  });

  // An application sign-in: password mode when a password is given, else 'recheck' (what single
  // sign-on and token refresh run). The claims show what the app would receive.
  async function simulateOidc(body, admin) {
    const client = oidc.clients.byId(Number(body.clientId));
    if (!client) throw new HttpError(400, 'pick an application (Work Centers › Applications)');
    const context = {
      request: { protocol: 'oidc', service: 'app-login', method: body.password ? 'password' : 'sso' },
      device: { name: client.name, vendor: client.appType, location: '', ip: '' },
      identity: { username: String(body.username ?? '') }, endpoint: {}, radius: {}, tacacs: {}, oidc: { client_id: client.clientId, scope: 'openid profile email groups' },
    };
    const mode = body.password ? 'password' : 'recheck';
    const decide = () => engine.decide(context, { mode, password: body.password ?? null, dryRun: true });
    const decision = mode === 'password' ? await simulations.run(admin.username, 'oidc', context.identity.username, decide) : await decide();
    const person = { username: decision.person?.username ?? context.identity.username, uuid: decision.person?.uuid, email: decision.person?.email ?? '', name: decision.person?.name ?? '' };
    const claims = decision.outcome === 'accept' ? buildClaims({ decision, person, sub: subjectOf(person, decision.identitySource), scope: context.oidc.scope, client }) : null;
    return { ...decision, mode, claims };
  }

  app.post('/api/ldap/:id/test', requireRole('admin'), async ({ params, body }) => {
    const row = db.get('SELECT * FROM ldap_sources WHERE id = ?', Number(params.id));
    if (!row) throw new HttpError(404, `LDAP source ${params.id} not found`);
    const result = await testSource({ ...row, bind_password: box.decrypt(row.bind_password_enc) }, String(body.username ?? ''));
    return { ...result, warning: plaintextWarning(row) };
  });

  app.get('/api/certificates', requireRole('readonly'), () => certificates.describe());
  app.get('/api/certificates/ca.pem', requireRole('readonly'), ({ response }) => {
    response.writeHead(200, { 'content-type': 'application/x-pem-file', 'content-disposition': 'attachment; filename="radish-eap-ca.pem"' });
    response.end(certificates.caPem());
  });
  app.post('/api/certificates/server', requireRole('superadmin'), async ({ body, admin }) => {
    if (body.certPem) certificates.upload({ certPem: body.certPem, keyPem: body.keyPem, caPem: body.caPem });
    else certificates.issueServer(String(body.commonName || 'radish').slice(0, 64));
    audit.record(admin.username, body.certPem ? 'upload certificate' : 'issue certificate', 'certificate', 'EAP server');
    await supervisor.restart();
    return certificates.describe();
  });
}
