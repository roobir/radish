// Configuration export / import as JSON, so a policy built in the lab can be reviewed in git and
// loaded in production. Secrets, password hashes and NT hashes are never exported; references
// between objects travel by name. Import merges by name: existing objects are updated (their
// secrets kept), missing ones created, and an imported policy set's rules are replaced.
import { HttpError } from './http.js';
import { now } from '../db/database.js';
import { checkImport } from './import-checks.js';
import { importUsers } from './import-users.js';

const FORMAT = 'radish-config/1';
// An agent's allowed sources; a damaged value exports as none rather than failing the export.
const parseSources = (text) => { try { const list = JSON.parse(text); return Array.isArray(list) ? list : []; } catch { return []; } };

const SIMPLE = {
  identity_groups: ['name', 'kind', 'description'],
  endpoints: ['mac', 'group_name', 'description', 'enabled'],
  devices: ['name', 'address', 'vendor', 'location', 'description', 'coa_port', 'require_message_authenticator', 'enabled'],
  ldap_sources: ['name', 'url', 'bind_dn', 'base_dn', 'user_filter', 'group_attribute', 'nested_groups', 'tls_verify', 'ca_pem', 'timeout_ms', 'enabled', 'description'],
  radius_profiles: ['name', 'vendor', 'decision', 'attributes', 'description', 'read_only'],
  shell_profiles: ['name', 'vendor', 'decision', 'default_priv', 'max_priv', 'attributes', 'description', 'read_only'],
  command_sets: ['name', 'default_action', 'rules', 'description'],
  policy_sets: ['name', 'position', 'enabled', 'conditions', 'identity_sources', 'unknown_endpoint', 'description'],
  oidc_profiles: ['name', 'vendor', 'decision', 'roles', 'description', 'read_only'],
  // Client secrets are never exported: an imported application needs "New secret" in the GUI.
  oidc_clients: ['name', 'client_id', 'app_type', 'redirect_uris', 'post_logout_redirect_uris', 'public_client', 'require_pkce', 'groups_filter', 'access_token_minutes', 'refresh_hours', 'enabled', 'description', 'accept_agent_tokens'],
};
const KEY = { endpoints: 'mac' };
const TIMESTAMPED = (table) => table !== 'identity_groups';
const JSON_COLUMNS = new Set(['attributes', 'rules', 'conditions', 'identity_sources', 'roles', 'redirect_uris', 'post_logout_redirect_uris']);
const RESULT_REFS = [['radius_profile', 'radius_profiles', 'RADIUS profile'], ['shell_profile', 'shell_profiles', 'shell profile'], ['command_set', 'command_sets', 'command set'], ['oidc_profile', 'oidc_profiles', 'OIDC result']];

export function registerBackup(app, { db, requireRole, audit, dictionary }) {
  const pick = (row, columns) => Object.fromEntries(columns.map((c) => [c, JSON_COLUMNS.has(c) ? JSON.parse(row[c]) : row[c]]));
  const nameOf = (table, id) => (id ? db.get(`SELECT name FROM ${table} WHERE id = ?`, id)?.name ?? null : null);

  app.get('/api/export', requireRole('admin'), ({ admin, response }) => {
    const out = { format: FORMAT, exportedAt: now(), exportedBy: admin.username };
    for (const [table, columns] of Object.entries(SIMPLE)) out[table] = db.all(`SELECT * FROM ${table} ORDER BY id`).map((row) => pick(row, columns));
    out.users = db.all('SELECT * FROM users ORDER BY id').map((row) => ({ ...pick(row, ['username', 'uuid', 'email', 'display_name', 'allow_peap', 'description', 'enabled', 'expires_at', 'kind']), groups: JSON.parse(row.groups), allowed_sources: parseSources(row.allowed_sources) }));
    out.policy_rules = db.all('SELECT r.*, s.name AS policy_set FROM policy_rules r JOIN policy_sets s ON s.id = r.policy_set_id ORDER BY s.position, r.position').map((row) => ({
      policy_set: row.policy_set, name: row.name, position: row.position, enabled: row.enabled, conditions: JSON.parse(row.conditions), description: row.description,
      radius_profile: nameOf('radius_profiles', row.radius_profile_id), shell_profile: nameOf('shell_profiles', row.shell_profile_id), command_set: nameOf('command_sets', row.command_set_id), oidc_profile: nameOf('oidc_profiles', row.oidc_profile_id),
    }));
    audit.record(admin.username, 'export', 'config', 'all');
    response.setHeader('content-disposition', 'attachment; filename="radish-config.json"');
    return out;
  });

  app.post('/api/import', requireRole('superadmin'), ({ body, admin }) => {
    if (body?.format !== FORMAT) throw new HttpError(400, `not a Radish export (format must be ${FORMAT})`);
    const problems = checkImport(body, dictionary);
    if (problems.length) throw new HttpError(400, `import refused, ${problems.length} problem(s): ${problems.slice(0, 5).join('; ')}`, problems);
    const counts = {};
    db.transaction(() => {
      const t = now();
      for (const [table, columns] of Object.entries(SIMPLE)) {
        const key = KEY[table] ?? 'name';
        for (const item of body[table] ?? []) {
          // Only the columns the item carries: a missing one keeps the stored value on update and
          // takes the schema default on insert (a NULL would break NOT NULL columns such as enabled).
          const present = columns.filter((c) => item[c] !== undefined && item[c] !== null);
          const values = present.map((c) => (JSON_COLUMNS.has(c) ? JSON.stringify(item[c]) : item[c]));
          const existing = db.get(`SELECT id FROM ${table} WHERE ${key} = ?`, item[key]);
          if (existing) db.run(`UPDATE ${table} SET ${present.map((c) => `${c} = ?`).join(', ')}${TIMESTAMPED(table) ? ', updated_at = ?' : ''} WHERE id = ?`, ...values, ...(TIMESTAMPED(table) ? [t] : []), existing.id);
          else db.run(`INSERT INTO ${table} (${present.join(', ')}${TIMESTAMPED(table) ? ', created_at, updated_at' : ''}) VALUES (${present.map(() => '?').join(', ')}${TIMESTAMPED(table) ? ', ?, ?' : ''})`, ...values, ...(TIMESTAMPED(table) ? [t, t] : []));
          counts[table] = (counts[table] ?? 0) + 1;
        }
      }
      const users = importUsers(db, body.users, t);
      if (users.count) counts.users = users.count;
      if (users.newUuids) counts.users_with_new_uuid = users.newUuids;
      if (users.skipped.length) counts.users_skipped_kind_differs = users.skipped;
      const idOf = (table, name) => (name ? db.get(`SELECT id FROM ${table} WHERE name = ?`, name)?.id ?? null : null);
      const touchedSets = new Set((body.policy_rules ?? []).map((rule) => rule.policy_set));
      for (const setName of touchedSets) db.run('DELETE FROM policy_rules WHERE policy_set_id = ?', idOf('policy_sets', setName));
      for (const rule of body.policy_rules ?? []) {
        const setId = idOf('policy_sets', rule.policy_set);
        if (!setId) throw new HttpError(400, `rule '${rule.name}' refers to unknown policy set '${rule.policy_set}'`);
        // A named result that does not exist would silently become "no result" (every login
        // through that rule rejected), so the whole import is refused and rolled back instead.
        const results = Object.fromEntries(RESULT_REFS.map(([field, table]) => [field, idOf(table, rule[field])]));
        const missing = RESULT_REFS.find(([field]) => rule[field] && !results[field]);
        if (missing) throw new HttpError(400, `rule '${rule.name}' in '${rule.policy_set}' refers to unknown ${missing[2]} '${rule[missing[0]]}'; nothing was imported`);
        db.run('INSERT INTO policy_rules (policy_set_id, name, position, enabled, conditions, radius_profile_id, shell_profile_id, command_set_id, oidc_profile_id, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
          setId, rule.name, rule.position ?? 100, rule.enabled === undefined || rule.enabled ? 1 : 0, JSON.stringify(rule.conditions ?? { match: 'all', items: [] }),
          results.radius_profile, results.shell_profile, results.command_set, results.oidc_profile, rule.description ?? '', t, t);
        counts.policy_rules = (counts.policy_rules ?? 0) + 1;
      }
    });
    audit.record(admin.username, 'import', 'config', 'all', counts);
    return { ok: true, counts, note: 'New devices have no secrets, new users and agents are disabled without a password (agents also without an API token) and new applications have no client secret: set them in the GUI.' };
  });
}
