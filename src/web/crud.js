// Generic create/read/update/delete API for every resource in resources.js:
//   GET /api/r/:resource[?policy_set_id=]   GET/PUT/DELETE /api/r/:resource/:id   POST /api/r/:resource
// Secrets come back only as "<name>_set: true"; password hashes never leave the server.
// Column names in SQL come from the fixed resource definitions, never from the request.
import { HttpError } from './http.js';
import { validateResource } from './validate.js';
import { now } from '../db/database.js';
import { issueAgentCredentials } from '../agents/admin.js';

const JSON_TYPES = new Set(['list', 'conditions', 'attributes', 'command-rules', 'urls', 'sources']);

// A definition's scope (users vs agents on the users table): the column name comes from the
// code, the value is bound as a parameter.
const scopeSql = (definition) => (definition.scope ? ` AND ${definition.scope.column} = ?` : '');
const scopeParams = (definition) => (definition.scope ? [definition.scope.value] : []);

// Lists come back in the order people look for things: policy sets and rules by their order,
// everything else by its name (user name, MAC), case-insensitive. Column names come from the
// fixed definitions, never from the request.
export function orderOf(definition) {
  const has = (name) => definition.fields.some((field) => field.name === name);
  if (has('position')) return 'position, id';
  const key = ['name', 'username', 'mac'].find(has);
  return key ? `${key} COLLATE NOCASE, id` : 'id';
}

export function serialize(definition, row) {
  const out = { id: row.id };
  for (const field of definition.fields) {
    if (field.type === 'password' || field.type === 'unlock') continue;
    if (field.type === 'secret' || field.type === 'secret-status') { out[`${field.name}_set`] = Boolean(row[field.column]); continue; }
    const value = row[field.name];
    out[field.name] = JSON_TYPES.has(field.type) && typeof value === 'string' ? JSON.parse(value) : field.type === 'bool' ? Boolean(value) : value;
  }
  for (const extra of ['hits', 'created_at', 'updated_at', 'last_seen_at', 'last_auth_at', 'locked_until']) if (extra in row) out[extra] = row[extra];
  return out;
}

// Insert (existing = null) or update one row from validated column values; returns the id.
export function writeResource(db, definition, values, existing) {
  try {
    if (existing) {
      const columns = Object.keys(values);
      if (definition.timestamps !== false) { values.updated_at = now(); columns.push('updated_at'); }
      if (columns.length) db.run(`UPDATE ${definition.table} SET ${columns.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`, ...columns.map((c) => values[c]), existing.id);
      return existing.id;
    }
    if (definition.timestamps !== false) { values.created_at = now(); values.updated_at = values.created_at; }
    const columns = Object.keys(values);
    return Number(db.run(`INSERT INTO ${definition.table} (${columns.join(', ')}) VALUES (${columns.map(() => '?').join(', ')})`, ...columns.map((c) => values[c])).lastInsertRowid);
  } catch (error) {
    if (/UNIQUE constraint/.test(error.message)) throw new HttpError(409, `${definition.label}: an entry with that name already exists`);
    throw error;
  }
}

// Users and endpoints hold their groups by name, so a renamed group keeps its members.
// Policy conditions are free text and are not rewritten: the GUI says so on rename.
function renameGroup(db, from, to) {
  const lower = from.toLowerCase();
  for (const user of db.all('SELECT id, groups FROM users')) {
    const groups = JSON.parse(user.groups);
    if (!groups.some((group) => group.toLowerCase() === lower)) continue;
    const renamed = [...new Set(groups.map((group) => (group.toLowerCase() === lower ? to : group)))];
    db.run('UPDATE users SET groups = ? WHERE id = ?', JSON.stringify(renamed), user.id);
  }
  db.run('UPDATE endpoints SET group_name = ? WHERE group_name = ? COLLATE NOCASE', to, from);
}

export function registerCrud(app, { db, definitions, requireRole, audit, box, dictionary }) {
  const definitionOf = (name) => {
    const definition = Object.hasOwn(definitions, name) ? definitions[name] : null;
    if (!definition) throw new HttpError(404, `unknown resource '${name}'`);
    return definition;
  };
  const rowOf = (definition, id) => {
    const row = db.get(`SELECT * FROM ${definition.table} WHERE id = ?${scopeSql(definition)}`, Number(id), ...scopeParams(definition));
    if (!row) throw new HttpError(404, `${definition.label}: id ${id} not found`);
    return row;
  };
  const refExists = (ref, id) => Boolean(db.get(`SELECT 1 AS one FROM ${definitionOf(ref).table} WHERE id = ?`, id));
  const displayName = (row) => row.name ?? row.username ?? row.mac ?? `#${row.id}`;

  app.get('/api/r/:resource', requireRole('readonly'), ({ params, query }) => {
    const definition = definitionOf(params.resource);
    const rows = params.resource === 'policy_rules' && query.policy_set_id
      ? db.all('SELECT * FROM policy_rules WHERE policy_set_id = ? ORDER BY position, id', Number(query.policy_set_id))
      : db.all(`SELECT * FROM ${definition.table} WHERE 1 = 1${scopeSql(definition)} ORDER BY ${orderOf(definition)}`, ...scopeParams(definition));
    const items = rows.map((row) => serialize(definition, row));
    if (params.resource === 'devices') {
      // Last RADIUS/TACACS+ request seen from each device, from the auth log. An agent's can-i
      // check names a device but is not traffic from it.
      const seen = new Map(db.all("SELECT device, MAX(ts) AS ts FROM auth_log WHERE kind != 'coa' AND protocol != 'agent' GROUP BY device").map((r) => [r.device, r.ts]));
      for (const item of items) item.last_seen_at = seen.get(item.name) ?? null;
    }
    return { items };
  });

  app.get('/api/r/:resource/:id', requireRole('readonly'), ({ params }) => {
    const definition = definitionOf(params.resource);
    return serialize(definition, rowOf(definition, params.id));
  });

  app.post('/api/r/:resource', requireRole('admin'), ({ params, body, admin }) => {
    const definition = definitionOf(params.resource);
    const { values, errors } = validateResource(definition, body, { box, dictionary, refExists });
    if (errors.length) throw new HttpError(400, errors.join('; '), errors);
    if (definition.scope) values[definition.scope.column] = definition.scope.value;
    // A new agent gets its device password and API token now; the response is the only time
    // they are shown.
    const created = db.transaction(() => {
      const id = writeResource(db, definition, values, null);
      return { id, credentials: params.resource === 'agents' ? issueAgentCredentials(db, id) : null };
    });
    const row = rowOf(definition, created.id);
    audit.record(admin.username, 'create', params.resource, displayName(row));
    return { ...serialize(definition, row), ...(created.credentials ? { credentials: created.credentials } : {}) };
  });

  app.put('/api/r/:resource/:id', requireRole('admin'), ({ params, body, admin }) => {
    const definition = definitionOf(params.resource);
    const existing = rowOf(definition, params.id);
    const { values, errors } = validateResource(definition, body, { existing, box, dictionary, refExists });
    if (errors.length) throw new HttpError(400, errors.join('; '), errors);
    db.transaction(() => {
      writeResource(db, definition, values, existing);
      if (params.resource === 'identity_groups' && values.name && values.name !== existing.name) renameGroup(db, existing.name, values.name);
    });
    const row = rowOf(definition, existing.id);
    audit.record(admin.username, 'update', params.resource, displayName(row), Object.keys(values).filter((k) => !/_enc$|_hash$/.test(k)).join(', '));
    return serialize(definition, row);
  });

  app.delete('/api/r/:resource/:id', requireRole('admin'), ({ params, admin }) => {
    const definition = definitionOf(params.resource);
    const row = rowOf(definition, params.id);
    db.run(`DELETE FROM ${definition.table} WHERE id = ?`, row.id);
    audit.record(admin.username, 'delete', params.resource, displayName(row));
    return { ok: true };
  });
}
