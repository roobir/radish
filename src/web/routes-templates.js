// Device types API (the onboarding work center): the platform library with guides, which
// profiles and devices use each platform, "add the platform's roles", the editable device
// configuration (stored with {{placeholders}}) and the per-device configuration snippet.
import { HttpError } from './http.js';
import { describeLibrary, findTemplate, snippetFor, snippetTemplate } from '../templates/index.js';
import { now } from '../db/database.js';
import { addPlan } from '../seed.js';
import { SEED_PLANS } from '../seed-plans.js';

const PLACEHOLDER_TEXT = { radius: '<radius-shared-secret>', tacacs: '<tacacs-key>' };
const MAX_CONFIG = 20_000;

export function registerTemplates(app, { db, requireRole, devices, audit, settings }) {
  const overrides = () => db.getSetting('snippetOverrides', {});
  const usage = (key) => ({
    devices: db.get('SELECT COUNT(*) AS n FROM devices WHERE vendor = ?', key).n,
    radiusProfiles: db.all('SELECT id, name, decision, attributes FROM radius_profiles WHERE vendor = ? ORDER BY name', key).map((p) => ({ ...p, attributes: JSON.parse(p.attributes) })),
    shellProfiles: db.all('SELECT id, name, decision, default_priv, max_priv FROM shell_profiles WHERE vendor = ? ORDER BY name', key),
  });
  const known = (key) => {
    const template = findTemplate(key);
    if (!template) throw new HttpError(404, `no device type '${key}'`);
    return template;
  };

  app.get('/api/templates', requireRole('readonly'), () => {
    const custom = overrides();
    return { items: describeLibrary().map((t) => ({ ...t, customized: Boolean(custom[t.key]?.radius || custom[t.key]?.tacacs), deviceCount: db.get('SELECT COUNT(*) AS n FROM devices WHERE vendor = ?', t.key).n })) };
  });

  app.get('/api/templates/:key', requireRole('readonly'), ({ params }) => {
    known(params.key);
    const description = describeLibrary().find((t) => t.key === params.key);
    const custom = overrides()[params.key] ?? {};
    return { ...description, ...usage(params.key), config: { builtin: snippetTemplate(params.key), custom: { radius: custom.radius ?? '', tacacs: custom.tacacs ?? '' } } };
  });

  // Save (or clear with empty text) the configuration text for a platform.
  app.put('/api/templates/:key/config', requireRole('admin'), ({ params, body, admin }) => {
    known(params.key);
    const next = { ...overrides() };
    const entry = {};
    for (const part of ['radius', 'tacacs']) {
      const text = String(body[part] ?? '');
      if (text.length > MAX_CONFIG) throw new HttpError(400, `${part} configuration is longer than ${MAX_CONFIG} characters`);
      if (text.trim()) entry[part] = text;
    }
    if (Object.keys(entry).length) next[params.key] = entry; else delete next[params.key];
    db.setSetting('snippetOverrides', next);
    audit.record(admin.username, Object.keys(entry).length ? 'edit configuration' : 'reset configuration', 'device type', params.key);
    return { ok: true, customized: Boolean(Object.keys(entry).length) };
  });

  // Copy a platform's profiles and command sets into Radish (names that exist are skipped).
  app.post('/api/templates/:key/apply', requireRole('admin'), ({ params, admin }) => {
    const template = known(params.key);
    const t = now();
    const vendor = template.key === 'network-access' ? 'generic' : template.key;
    const created = [];
    const exists = (sql, name) => Boolean(db.get(sql, name));
    for (const p of template.radiusProfiles) if (!exists('SELECT 1 AS x FROM radius_profiles WHERE name = ?', p.name)) {
      db.run('INSERT INTO radius_profiles (name, vendor, decision, attributes, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)', p.name, vendor, p.decision ?? 'accept', JSON.stringify(p.attributes), p.description ?? '', t, t);
      created.push(p.name);
    }
    for (const p of template.shellProfiles) if (!exists('SELECT 1 AS x FROM shell_profiles WHERE name = ?', p.name)) {
      db.run('INSERT INTO shell_profiles (name, vendor, decision, default_priv, max_priv, attributes, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', p.name, vendor, p.decision ?? 'accept', p.default_priv, p.max_priv, JSON.stringify(p.attributes), p.description ?? '', t, t);
      created.push(p.name);
    }
    for (const c of template.commandSets) if (!exists('SELECT 1 AS x FROM command_sets WHERE name = ?', c.name)) {
      db.run('INSERT INTO command_sets (name, default_action, rules, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)', c.name, c.default_action, JSON.stringify(c.rules), c.description ?? '', t, t);
      created.push(c.name);
    }
    audit.record(admin.username, 'add device type roles', 'device type', template.label, `${created.length} objects`);
    return { created };
  });

  // Add a sample policy (lab / enterprise / f5-waf): only missing groups, profiles and sets, by name.
  app.post('/api/samples/:plan', requireRole('superadmin'), ({ params, admin }) => {
    if (!Object.hasOwn(SEED_PLANS, params.plan)) throw new HttpError(404, `sample plans: ${Object.keys(SEED_PLANS).join(', ')}`);
    const added = db.transaction(() => addPlan(db, params.plan));
    audit.record(admin.username, 'add sample policy', 'policy', params.plan, added);
    return added;
  });

  // Per-device configuration. Secrets appear only with reveal=1 for admins (audited).
  app.get('/api/devices/:id/snippet', requireRole('readonly'), ({ params, query, admin }) => {
    const device = devices.findById(Number(params.id));
    if (!device) throw new HttpError(404, `device ${params.id} not found`);
    const reveal = query.reveal === '1' && ['admin', 'superadmin'].includes(admin.role);
    if (reveal) audit.record(admin.username, 'reveal secrets', 'devices', device.name);
    const s = settings();
    return snippetFor(device.vendor, {
      server: s.serverAddress || '<radish-address>', authPort: s.radiusAuthPort, acctPort: s.radiusAcctPort, tacacsPort: s.tacacsPort,
      secret: reveal && device.radiusSecret ? device.radiusSecret : PLACEHOLDER_TEXT.radius,
      tacacsKey: reveal && device.tacacsKey ? device.tacacsKey : PLACEHOLDER_TEXT.tacacs,
    }, overrides());
  });
}
