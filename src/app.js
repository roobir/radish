// Builds the whole Radish service from a config object: database, policy engine, TACACS+
// server, FreeRADIUS bridge + supervisor and the web GUI/API. server.js only starts it;
// tests call createRadish() with a temporary data dir and random ports.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openDatabase } from './db/database.js';
import { loadMasterKey, createSecretBox, randomToken } from './lib/secrets.js';
import { createAudit } from './audit.js';
import { createDevices } from './devices.js';
import { createIdentity } from './policy/identity.js';
import { createEngine } from './policy/engine.js';
import { createLogStore } from './logs/store.js';
import { createSyslogForwarder } from './logs/syslog.js';
import { createTacacsHandlers } from './tacacs/handlers.js';
import { createTacacsServer } from './tacacs/server.js';
import { createSessions } from './radius/sessions.js';
import { createRadiusRestApi } from './radius/rest-api.js';
import { createSupervisor } from './radius/supervisor.js';
import { createCertificateStore } from './radius/certificates.js';
import { loadDictionary } from './radius/dictionary.js';
import { seed } from './seed.js';
import { createApp } from './web/http.js';
import { createAuth } from './web/auth.js';
import { createClientIp, createTrustCheck } from './web/client-ip.js';
import { createOidc } from './oidc/index.js';
import { registerOidcAdmin } from './web/routes-oidc-admin.js';
import { resourceDefinitions } from './web/resources.js';
import { registerCrud } from './web/crud.js';
import { registerOps } from './web/routes-ops.js';
import { registerTools } from './web/routes-tools.js';
import { registerAdmin, DEFAULT_SETTINGS } from './web/routes-admin.js';
import { registerBackup } from './web/routes-backup.js';
import { registerCsv } from './web/routes-csv.js';
import { registerTemplates } from './web/routes-templates.js';
import { registerMetrics } from './web/metrics.js';
import { createAgentAuth } from './agents/auth.js';
import { createBriefing } from './agents/briefing.js';
import { registerAgentApi } from './agents/routes-api.js';
import { registerAgentAdmin } from './agents/admin.js';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');

export function createRadish(config, log = console) {
  const db = openDatabase(path.join(config.dataDir, 'radish.db'));
  const box = createSecretBox(loadMasterKey(config, log));
  seed(db, config.seed);
  const settings = () => ({ ...DEFAULT_SETTINGS, ...db.getSetting('settings', {}) });
  const syslog = createSyslogForwarder(log);
  const audit = createAudit(db, { forward: (entry) => syslog.forward(entry) });
  syslog.configure(settings().syslog);
  const logs = createLogStore({ db, forwarders: [syslog.forward] });
  const devices = createDevices({ db, box });
  const identity = createIdentity({ db, box, lockout: () => settings().lockout });
  const engine = createEngine({ db, identity, timeZone: () => settings().timeZone });
  const sessions = createSessions({ db, devices, logs });
  const certificates = createCertificateStore({ dataDir: config.dataDir });
  const dictionary = loadDictionary(config.freeradius.dictDir);
  if (!dictionary.loaded) log.warn(`radish: no FreeRADIUS dictionaries at ${config.freeradius.dictDir}; attribute names are not checked`);

  const restToken = randomToken(24);
  const restApi = createRadiusRestApi({ token: restToken, devices, engine, identity, logs, sessions, log });
  const supervisor = createSupervisor({ config, restBase: `http://127.0.0.1:${config.internalPort}/radius/${restToken}`, certs: () => certificates.ensure(), log });
  const tacacs = createTacacsServer({ devices, handlers: createTacacsHandlers({ engine, identity, logs }), logs, log });
  let tacacsAddress = null;

  const app = createApp({ publicDir: PUBLIC_DIR, hsts: config.secureCookies, log });
  const clientIp = createClientIp(config.trustedProxies);
  const auth = createAuth({ db, box, config, audit, clientIp, log });
  const agentAuth = createAgentAuth({ db, clientIp });
  const oidc = createOidc({ db, box, config, engine, logs, clientIp, trustsPeer: createTrustCheck(config.trustedProxies), agentAuth });
  const briefing = createBriefing({ db, engine });
  // The OIDC-only listener: just /oidc/* and /.well-known/*, plus the sign-in page's files.
  const oidcApp = config.oidc.port ? createApp({ publicDir: PUBLIC_DIR, hsts: config.secureCookies, log, staticPrefix: '/oidc/' }) : null;
  // Administration › About: the running version (package.json ships in the image at /app).
  const version = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
  // OIDC and the agent API (briefing, MCP) on both listeners: agents reach the published one.
  for (const target of [app, oidcApp].filter(Boolean)) {
    oidc.register(target);
    registerAgentApi(target, { agentAuth, briefing, logs, version, issuerOf: oidc.issuerOf });
  }
  const definitions = resourceDefinitions();
  const startedAt = new Date().toISOString();
  app.get('/api/session', (context) => auth.status(context));
  app.get('/api/about', auth.requireRole('readonly'), () => ({ version, startedAt }));
  app.post('/api/setup', (context) => auth.setup(context));
  app.post('/api/login', (context) => auth.login(context));
  app.post('/api/logout', auth.requireRole('readonly'), (context) => auth.logout(context));
  const shared = { db, box, requireRole: auth.requireRole, audit, logs, sessions, supervisor, engine, devices, certificates, dictionary, definitions };
  registerCrud(app, shared);
  registerOps(app, { ...shared, sessionActive: auth.sessionActive, startedAt, tacacsStatus: () => ({ listening: Boolean(tacacsAddress), port: config.tacacsPort }) });
  registerTools(app, { ...shared, oidc });
  registerTemplates(app, { ...shared, settings: () => ({ ...settings(), radiusAuthPort: 1812, radiusAcctPort: 1813, tacacsPort: 49 }) });
  registerAdmin(app, { ...shared, onSettingsChanged: (next) => syslog.configure(next.syslog) });
  registerBackup(app, shared);
  registerCsv(app, shared);
  registerMetrics(app, { token: config.metricsToken, logs, supervisor, syslog, db });
  registerOidcAdmin(app, { oidc, requireRole: auth.requireRole, audit, config });
  registerAgentAdmin(app, { db, requireRole: auth.requireRole, audit, briefing, issuerOf: oidc.issuerOf });
  oidcApp?.get('/healthz', () => ({ ok: true }));

  const timers = [];
  async function start() {
    certificates.ensure();
    let httpAddress;
    let oidcAddress = null;
    try {
      await restApi.listen(config.internalPort);
      tacacsAddress = await tacacs.listen(config.tacacsPort, config.tacacsHost);
      httpAddress = await app.listen(config.httpPort, config.httpHost);
      if (oidcApp) oidcAddress = await oidcApp.listen(config.oidc.port, config.oidc.host);
    } catch (error) {
      // Close whatever did open, so a failed start never leaves the process hanging.
      await Promise.allSettled([app.close(), oidcApp?.close(), tacacs.close(), restApi.close()]);
      throw new Error(`radish could not listen: ${error.message}`);
    }
    supervisor.start();
    const housekeeping = () => { logs.prune(settings().logRetentionDays); audit.prune(365); sessions.prune(24); oidc.prune(); };
    housekeeping();
    timers.push(setInterval(housekeeping, 3_600_000).unref());
    log.log(`radish: GUI on :${httpAddress.port}, TACACS+ on :${tacacsAddress.port}, RADIUS ${config.radiusEnabled ? `on :${config.radiusAuthPort}/${config.radiusAcctPort}` : 'off'}, OIDC ${oidcAddress ? `on :${oidcAddress.port}` : 'on the GUI port only'}`);
    if (!config.oidc.issuer) log.warn('radish: RADISH_OIDC_ISSUER is not set; the OIDC issuer follows each request\'s host (fine for a lab, set it for production)');
    return { http: httpAddress, tacacs: tacacsAddress, oidc: oidcAddress };
  }

  async function stop() {
    timers.forEach(clearInterval);
    await supervisor.stop();
    await Promise.allSettled([app.close(), oidcApp?.close(), tacacs.close(), restApi.close()]);
    db.close();
  }

  return { start, stop, db, box, logs, engine, identity, devices, sessions, supervisor, certificates, oidc };
}
