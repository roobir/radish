// Device types API (the onboarding work center): the platform library with guides, which
// profiles and devices use each platform, "add the platform's roles", the editable device
// configuration (stored with {{placeholders}}) and the per-device configuration snippet.
import { HttpError } from './http.js';
import { describeLibrary, findTemplate, snippetFor, snippetTemplate, CONFIG_PARTS } from '../templates/index.js';
import { now } from '../db/database.js';
import { addPlan } from '../seed.js';
import { SEED_PLANS } from '../seed-plans.js';
import { POLICIES, policyPlan } from '../templates/policies.js';
import { addAgentRules } from '../agents/readonly-rules.js';

const PLACEHOLDER_TEXT = { radius: '<radius-shared-secret>', tacacs: '<tacacs-key>' };
const MAX_CONFIG = 20_000;

export function registerTemplates(app, { db, requireRole, devices, audit, settings }) {
  const overrides = () => db.getSetting('snippetOverrides', {});
  // Applications count their OIDC clients where devices count network devices.
  const deviceCount = (key) => db.get('SELECT (SELECT COUNT(*) FROM devices WHERE vendor = ?) + (SELECT COUNT(*) FROM oidc_clients WHERE app_type = ?) AS n', key, key).n;
  const usage = (key) => ({
    devices: deviceCount(key),
    oidcProfiles: db.all('SELECT id, name, decision, roles FROM oidc_profiles WHERE vendor = ? ORDER BY name', key).map((p) => ({ ...p, roles: JSON.parse(p.roles) })),
    radiusProfiles: db.all('SELECT id, name, decision, attributes FROM radius_profiles WHERE vendor = ? ORDER BY name', key).map((p) => ({ ...p, attributes: JSON.parse(p.attributes) })),
    shellProfiles: db.all('SELECT id, name, decision, default_priv, max_priv FROM shell_profiles WHERE vendor = ? ORDER BY name', key),
  });
  // Policy sets that already apply to this platform (device.vendor equals / in), each with its
  // rules and the names of the profiles they return; Network Access matches on the service.
  const policySets = (key) => {
    const names = (table) => Object.fromEntries(db.all(`SELECT id, name FROM ${table}`).map((r) => [r.id, r.name]));
    const [radius, shell, commands, oidc] = [names('radius_profiles'), names('shell_profiles'), names('command_sets'), names('oidc_profiles')];
    const targets = (item) => (item.attr === 'device.vendor' && (item.op === 'equals' ? item.value === key : item.op === 'in' && String(item.value).split(',').map((v) => v.trim()).includes(key)))
      || (key === 'network-access' && item.attr === 'request.service' && item.value === 'network-access');
    return db.all('SELECT id, name, position, enabled, conditions FROM policy_sets ORDER BY position, id')
      .map((set) => ({ ...set, conditions: JSON.parse(set.conditions) }))
      // A set covers the platform when its own conditions name it, or one of its rules does
      // (the lab's single "Applications (OIDC)" set picks each app in its rules).
      .filter((set) => (set.conditions.items ?? []).some(targets)
        || db.all('SELECT conditions FROM policy_rules WHERE policy_set_id = ?', set.id).some((rule) => (JSON.parse(rule.conditions).items ?? []).some(targets)))
      .map((set) => ({ id: set.id, name: set.name, enabled: Boolean(set.enabled), conditions: set.conditions,
        rules: db.all('SELECT name, enabled, hits, conditions, radius_profile_id, shell_profile_id, command_set_id, oidc_profile_id FROM policy_rules WHERE policy_set_id = ? ORDER BY position, id', set.id)
          .map((r) => ({ name: r.name, enabled: Boolean(r.enabled), hits: r.hits, conditions: JSON.parse(r.conditions), radius: radius[r.radius_profile_id] ?? null, shell: shell[r.shell_profile_id] ?? null, commands: commands[r.command_set_id] ?? null, oidc: oidc[r.oidc_profile_id] ?? null })) }));
  };
  const known = (key) => {
    const template = findTemplate(key);
    if (!template) throw new HttpError(404, `no device type '${key}'`);
    return template;
  };

  app.get('/api/templates', requireRole('readonly'), () => {
    const custom = overrides();
    return { items: describeLibrary().map((t) => ({ ...t, customized: CONFIG_PARTS.some((part) => Boolean(custom[t.key]?.[part])), deviceCount: deviceCount(t.key) })) };
  });

  app.get('/api/templates/:key', requireRole('readonly'), ({ params }) => {
    known(params.key);
    const description = describeLibrary().find((t) => t.key === params.key);
    const custom = overrides()[params.key] ?? {};
    const suggested = POLICIES[params.key] ?? null;
    return { ...description, ...usage(params.key), config: { builtin: snippetTemplate(params.key), custom: Object.fromEntries(CONFIG_PARTS.map((part) => [part, custom[part] ?? ''])) },
      policy: { sets: policySets(params.key), suggested, suggestedExists: Boolean(suggested && db.get('SELECT 1 AS x FROM policy_sets WHERE name = ?', suggested.name)) } };
  });

  // Save (or clear with empty text) the configuration text for a platform.
  app.put('/api/templates/:key/config', requireRole('admin'), ({ params, body, admin }) => {
    known(params.key);
    const next = { ...overrides() };
    const entry = {};
    for (const part of CONFIG_PARTS) {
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
    for (const p of template.oidcProfiles ?? []) if (!exists('SELECT 1 AS x FROM oidc_profiles WHERE name = ?', p.name)) {
      db.run('INSERT INTO oidc_profiles (name, vendor, decision, roles, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)', p.name, template.key, p.decision ?? 'accept', JSON.stringify(p.roles), p.description ?? '', t, t);
      created.push(p.name);
    }
    audit.record(admin.username, 'add device type roles', 'device type', template.label, `${created.length} objects`);
    return { created };
  });

  // Create the platform's suggested policy set: missing groups and profiles are added, existing
  // ones (by name) are used as they are, and a set name that is taken is refused, never replaced.
  app.post('/api/templates/:key/policy', requireRole('admin'), ({ params, body, admin }) => {
    const template = known(params.key);
    const groups = body.groups && typeof body.groups === 'object' ? body.groups : {};
    for (const [from, to] of Object.entries(groups)) {
      if (!/^[^\x00-\x1f]{1,128}$/.test(String(to))) throw new HttpError(400, `group name for ${from} must be 1-128 printable characters`);
    }
    const plan = policyPlan(template.key, { name: body.name, groups });
    if (!plan) throw new HttpError(404, `no suggested policy for '${template.label}'`);
    if (db.get('SELECT 1 AS x FROM policy_sets WHERE name = ?', plan.sets[0].name)) throw new HttpError(409, `a policy set named '${plan.sets[0].name}' already exists; pick another name or edit that set`);
    const added = db.transaction(() => {
      const result = addPlan(db, plan);
      const set = db.get('SELECT id FROM policy_sets WHERE name = ?', plan.sets[0].name);
      return { ...result, agentRules: set ? addAgentRules(db, [set.id]) : 0 };
    });
    audit.record(admin.username, 'create suggested policy', 'device type', template.label, `${plan.sets[0].name}: ${added.profiles} profiles, ${added.groups} groups`);
    return { ...added, name: plan.sets[0].name };
  });

  // Add a sample policy (lab / enterprise / f5-waf): only missing groups, profiles and sets, by name.
  app.post('/api/samples/:plan', requireRole('superadmin'), ({ params, admin }) => {
    if (!Object.hasOwn(SEED_PLANS, params.plan)) throw new HttpError(404, `sample plans: ${Object.keys(SEED_PLANS).join(', ')}`);
    const added = db.transaction(() => {
      const result = addPlan(db, params.plan);
      const sets = SEED_PLANS[params.plan].sets.map((set) => db.get('SELECT id FROM policy_sets WHERE name = ?', set.name)?.id).filter(Boolean);
      return { ...result, agentRules: addAgentRules(db, sets) };
    });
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
