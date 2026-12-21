// First-boot content, chosen by RADISH_SEED (plans in seed-plans.js):
//   lab         every device type's roles, sample groups and a policy set per platform family
//   enterprise  F5 (WAF admin), Palo Alto + Panorama, Check Point Gaia + SmartConsole, RHEL 9 and
//               Proxmox: groups waf-admins, netsec-admins, netsec-readonly, server-admins
//   f5-waf      only the F5 WAF Application Security Administrator result; everything else denied
//   none        empty (build it in the GUI or import a JSON export)
// Runs once; the "seeded" setting stops it from touching a configured system again.
import { now } from './db/database.js';
import { LIBRARY } from './templates/index.js';
import { SEED_PLANS } from './seed-plans.js';
import { addAgentRules } from './agents/readonly-rules.js';

const json = (value) => JSON.stringify(value);
const when = (items) => json({ match: 'all', items: items.map(([attr, op, value]) => ({ attr, op, value })) });
const DENY = { radius: 'DenyAccess', shell: 'DenyAccess (TACACS+)', oidc: 'DenyAccess (OIDC)' };
// Vendor-specific sets first (they never overlap), broad sets after them, Default last; this also
// keeps sets added to an existing system ahead of its broader ones.
const positionOf = (set, index) => (set.name === 'Default' ? 1000 : set.when.some(([attr]) => attr === 'device.vendor') ? index + 1 : 500 + index * 10);

export function seed(db, mode) {
  if (db.getSetting('seeded') || !SEED_PLANS[mode]) return false;
  db.transaction(() => {
    addPlan(db, mode);
    addAgentRules(db);
    db.setSetting('seeded', { mode, at: now() });
  });
  return true;
}

// Adds a plan's groups, profiles and policy sets that are missing (matched by name); existing
// objects are never changed. Used by first boot, Settings › Add sample policy and Device types ›
// Policy (which passes a plan object built by templates/policies.js instead of a plan name).
export function addPlan(db, mode) {
  const plan = typeof mode === 'object' && mode ? mode : SEED_PLANS[mode];
  if (!plan) throw new Error(`unknown sample plan '${mode}' (${Object.keys(SEED_PLANS).join(', ')})`);
  const added = { profiles: 0, groups: 0, sets: 0 };
  {
    const t = now();
    const existing = (sql) => Object.fromEntries(db.all(sql).map((r) => [r.name, r.id]));
    const ids = { radius: existing('SELECT id, name FROM radius_profiles'), shell: existing('SELECT id, name FROM shell_profiles'), commands: existing('SELECT id, name FROM command_sets'), oidc: existing('SELECT id, name FROM oidc_profiles') };
    const addRadius = (p, vendor) => { if (ids.radius[p.name]) return; added.profiles += 1; ids.radius[p.name] = Number(db.run('INSERT INTO radius_profiles (name, vendor, decision, attributes, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)', p.name, vendor, p.decision ?? 'accept', json(p.attributes), p.description ?? '', t, t).lastInsertRowid); };
    const addShell = (p, vendor) => { if (ids.shell[p.name]) return; added.profiles += 1; ids.shell[p.name] = Number(db.run('INSERT INTO shell_profiles (name, vendor, decision, default_priv, max_priv, attributes, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', p.name, vendor, p.decision ?? 'accept', p.default_priv, p.max_priv, json(p.attributes), p.description ?? '', t, t).lastInsertRowid); };
    const addCommands = (c) => { if (ids.commands[c.name]) return; added.profiles += 1; ids.commands[c.name] = Number(db.run('INSERT INTO command_sets (name, default_action, rules, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)', c.name, c.default_action, json(c.rules), c.description ?? '', t, t).lastInsertRowid); };
    const addOidc = (p, vendor) => { if (ids.oidc[p.name]) return; added.profiles += 1; ids.oidc[p.name] = Number(db.run('INSERT INTO oidc_profiles (name, vendor, decision, roles, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)', p.name, vendor, p.decision ?? 'accept', json(p.roles), p.description ?? '', t, t).lastInsertRowid); };
    const vendorOf = (entry) => (entry.key === 'network-access' ? 'generic' : entry.key);

    // Profiles: everything for the lab, otherwise only what the plan's rules reference (+ deny).
    const wanted = new Set([DENY.radius, DENY.shell, DENY.oidc, ...plan.sets.flatMap((s) => s.rules.flatMap((r) => [r.radius, r.shell, r.commands, r.oidc])).filter(Boolean)]);
    for (const entry of LIBRARY) {
      for (const p of entry.radiusProfiles) if (plan.allProfiles || wanted.has(p.name)) addRadius(p, vendorOf(entry));
      for (const p of entry.shellProfiles) if (plan.allProfiles || wanted.has(p.name)) addShell(p, vendorOf(entry));
      for (const c of entry.commandSets) if (plan.allProfiles || wanted.has(c.name)) addCommands(c);
      for (const p of entry.oidcProfiles ?? []) if (plan.allProfiles || wanted.has(p.name)) addOidc(p, entry.key);
    }
    for (const [name, kind, description] of plan.groups) added.groups += Number(db.run('INSERT OR IGNORE INTO identity_groups (name, kind, description) VALUES (?, ?, ?)', name, kind, description).changes);

    plan.sets.forEach((set, index) => {
      if (db.get('SELECT 1 AS x FROM policy_sets WHERE name = ?', set.name)) return;
      added.sets += 1;
      const setId = Number(db.run('INSERT INTO policy_sets (name, position, conditions, identity_sources, unknown_endpoint, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        set.name, positionOf(set, index), when(set.when), json(['internal']), set.unknownEndpoint ?? 'reject', set.description, t, t).lastInsertRowid);
      [...set.rules, { name: 'Default', ...DENY }].forEach((rule, position) => db.run(
        'INSERT INTO policy_rules (policy_set_id, name, position, conditions, radius_profile_id, shell_profile_id, command_set_id, oidc_profile_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        setId, rule.name, rule.name === 'Default' ? 1000 : (position + 1) * 10, when(rule.when ?? (rule.group ? [['identity.groups', 'equals', rule.group], ...(rule.also ?? [])] : [])),
        ids.radius[rule.radius] ?? null, ids.shell[rule.shell] ?? null, ids.commands[rule.commands] ?? null, ids.oidc[rule.oidc] ?? null, t, t));
    });
  }
  return added;
}
