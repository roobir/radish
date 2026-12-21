// Bulk CSV import for onboarding: internal users, endpoints, network devices, identity groups.
//   POST /api/import/csv/:resource  {csv, dryRun}
// The header names the fields (e.g. username,password,groups,description); lists use ';'
// (groups=netsec-admins;readonly). Every row is validated first; one bad row stops the import,
// so it is all or nothing. Existing entries (same name / user name / MAC) are updated.
import { HttpError } from './http.js';
import { validateResource } from './validate.js';
import { writeResource } from './crud.js';
import { parseCsv } from '../lib/csv.js';
import { normalizeMac } from '../policy/identity.js';

const IMPORTABLE = { users: 'username', endpoints: 'mac', devices: 'name', identity_groups: 'name' };

function coerce(field, raw) {
  if (raw === '' && ['secret', 'password', 'int', 'bool', 'list'].includes(field.type)) return undefined;
  if (field.type === 'bool') return /^(1|true|yes|y|on)$/i.test(raw);
  if (field.type === 'int') return Number(raw);
  if (field.type === 'list') return raw.split(';').map((item) => item.trim()).filter(Boolean);
  return raw;
}

export function registerCsv(app, { db, definitions, requireRole, audit, box, dictionary }) {
  app.get('/api/import/csv/:resource/template', requireRole('readonly'), ({ params }) => {
    if (!Object.hasOwn(IMPORTABLE, params.resource)) throw new HttpError(404, `CSV import supports ${Object.keys(IMPORTABLE).join(', ')}`);
    const fields = definitions[params.resource].fields.filter((f) => !['unlock', 'readonly'].includes(f.type)).map((f) => f.name);
    return { header: fields.join(','), listSeparator: ';' };
  });

  app.post('/api/import/csv/:resource', requireRole('admin'), ({ params, body, admin }) => {
    const key = Object.hasOwn(IMPORTABLE, params.resource) ? IMPORTABLE[params.resource] : null;
    if (!key) throw new HttpError(404, `CSV import supports ${Object.keys(IMPORTABLE).join(', ')}`);
    const definition = definitions[params.resource];
    const fields = Object.fromEntries(definition.fields.map((f) => [f.name, f]));
    let parsed;
    try { parsed = parseCsv(body.csv); } catch (error) { throw new HttpError(400, error.message); }
    if (!parsed.header.includes(key)) throw new HttpError(400, `the header must include '${key}'`);
    const unknown = parsed.header.filter((name) => !fields[name] || ['unlock', 'readonly'].includes(fields[name].type));
    if (unknown.length) throw new HttpError(400, `unknown columns: ${unknown.join(', ')}`);

    const plan = [];
    const problems = [];
    for (const record of parsed.records) {
      const input = {};
      for (const [name, raw] of Object.entries(record.values)) {
        const value = coerce(fields[name], raw);
        if (value !== undefined) input[name] = value;
      }
      const lookup = key === 'mac' ? normalizeMac(input.mac) : input[key];
      const existing = lookup ? db.get(`SELECT * FROM ${definition.table} WHERE ${key} = ?`, lookup) : null;
      const { values, errors } = validateResource(definition, input, { existing, box, dictionary });
      // Internal agents share the users table; a CSV of people must never rewrite one.
      if (existing && definition.scope && existing[definition.scope.column] !== definition.scope.value) errors.push(`${lookup} is an internal agent: edit it under Identities › Internal agents`);
      if (errors.length) problems.push({ line: record.line, errors });
      else plan.push({ values, existing, name: lookup });
    }
    if (problems.length) throw new HttpError(400, `${problems.length} row(s) have errors; nothing was imported`, problems);
    if (!body.dryRun) db.transaction(() => { for (const step of plan) writeResource(db, definition, step.values, step.existing); });
    const created = plan.filter((step) => !step.existing).length;
    const summary = { created, updated: plan.length - created, dryRun: Boolean(body.dryRun) };
    if (!body.dryRun) audit.record(admin.username, 'csv import', params.resource, `${plan.length} rows`, summary);
    return summary;
  });
}
