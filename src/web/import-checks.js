// Validation for a JSON configuration import, run before anything is written: the same rules
// the GUI enforces (conditions, attribute names, command rules, addresses, MACs, vendors), so an
// edited or foreign export cannot put a policy into the database that would break live logins.
import { validateBlock } from '../policy/conditions.js';
import { validateCommandRules } from '../policy/commands.js';
import { normalizeMac } from '../policy/identity.js';
import { validAddress } from '../devices.js';
import { vendorKeys, appKeys } from '../templates/index.js';
import { urlProblems, validateResource } from './validate.js';
import { resourceDefinitions } from './resources.js';
import { UUID_PATTERN } from './import-users.js';

const ATTRIBUTE_NAME = /^[A-Za-z][A-Za-z0-9:_.-]{0,63}$/;
const DECISIONS = ['accept', 'reject'];
const REQUIRED = {
  identity_groups: ['name'], endpoints: ['mac'], devices: ['name', 'address', 'vendor'], ldap_sources: ['name', 'url', 'base_dn'],
  radius_profiles: ['name'], shell_profiles: ['name'], command_sets: ['name'], policy_sets: ['name'], oidc_profiles: ['name'], oidc_clients: ['name', 'client_id'],
};
// The same patterns the Internal users form enforces.
const USER_FIELDS = Object.fromEntries(resourceDefinitions().users.fields.filter((field) => field.pattern).map((field) => [field.name, field]));
// LDAP sources and shell profiles get the GUI form's own field rules (URL format, {username} in
// the filter, timeout and privilege ranges, known vendor): a lab export moved to production must
// not be able to point sign-ins at another directory or hand out privilege 999. Secrets never
// travel in an export, and reply attributes are checked separately below.
const SKIPPED_TYPES = new Set(['secret', 'password', 'secret-status', 'readonly', 'attributes']);
const GUI_RULES = Object.fromEntries(['ldap_sources', 'shell_profiles'].map((table) => [table, { fields: resourceDefinitions()[table].fields.filter((field) => !SKIPPED_TYPES.has(field.type)) }]));

export function checkImport(body, dictionary) {
  const problems = [];
  const vendors = new Set([...vendorKeys(), 'network-access', 'generic']);
  const say = (where, text) => problems.push(`${where}: ${text}`);
  const attributes = (where, list, strict) => {
    if (!Array.isArray(list)) return say(where, 'attributes must be a list');
    for (const attr of list) {
      if (!ATTRIBUTE_NAME.test(String(attr?.name ?? ''))) say(where, `attribute name '${attr?.name}' is not valid`);
      else if (strict && dictionary?.loaded && !dictionary.has(attr.name)) say(where, `attribute '${attr.name}' is not in the FreeRADIUS dictionaries`);
    }
  };
  // Columns without a schema default: an item without them could only fail half-way through.
  for (const [table, columns] of Object.entries(REQUIRED)) {
    for (const item of body[table] ?? []) {
      const missing = columns.filter((column) => typeof item?.[column] !== 'string' || !item[column].trim());
      if (missing.length) say(`${table} ${item?.name ?? item?.mac ?? '(unnamed)'}`, `missing ${missing.join(', ')}`);
    }
  }
  for (const device of body.devices ?? []) {
    if (!validAddress(device.address)) say(`device ${device.name}`, `address '${device.address}' is not an IP or CIDR`);
    if (!vendors.has(device.vendor)) say(`device ${device.name}`, `unknown device type '${device.vendor}'`);
  }
  for (const endpoint of body.endpoints ?? []) if (!normalizeMac(endpoint.mac)) say('endpoint', `'${endpoint.mac}' is not a MAC address`);
  for (const user of body.users ?? []) {
    const where = `user ${user.username ?? '(no name)'}`;
    for (const [name, field] of Object.entries(USER_FIELDS)) {
      const value = user[name];
      if (name === 'username' ? typeof value !== 'string' || !value : value === undefined || value === null || value === '') { if (name === 'username') say(where, 'user name is missing'); continue; }
      // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- patterns are literals in resources.js, never import data
      if (typeof value !== 'string' || (field.max && value.length > field.max) || !new RegExp(field.pattern).test(value)) say(where, `${field.label.toLowerCase()} '${value}' is not valid`);
    }
    if (user.uuid !== undefined && user.uuid !== null && !UUID_PATTERN.test(String(user.uuid))) say(where, `uuid '${user.uuid}' is not a UUID`);
  }
  for (const p of body.radius_profiles ?? []) {
    if (!DECISIONS.includes(p.decision)) say(`RADIUS profile ${p.name}`, 'decision must be accept or reject');
    attributes(`RADIUS profile ${p.name}`, p.attributes, true);
  }
  for (const [table, label] of [['ldap_sources', 'LDAP source'], ['shell_profiles', 'shell profile']]) {
    for (const item of body[table] ?? []) {
      // existing: {} = check only the fields the item carries, no form defaults
      validateResource(GUI_RULES[table], item && typeof item === 'object' ? item : {}, { existing: {} }).errors.forEach((text) => say(`${label} ${item?.name ?? '(unnamed)'}`, text));
    }
  }
  for (const p of body.shell_profiles ?? []) {
    if (!DECISIONS.includes(p.decision)) say(`shell profile ${p.name}`, 'decision must be accept or reject');
    // The pair is checked together: one alone would be compared with whatever is stored.
    const hasDefault = p.default_priv !== undefined && p.default_priv !== null;
    const hasMax = p.max_priv !== undefined && p.max_priv !== null;
    if (hasDefault !== hasMax) say(`shell profile ${p.name}`, 'give default_priv and max_priv together');
    else if (Number.isInteger(p.default_priv) && Number.isInteger(p.max_priv) && p.default_priv > p.max_priv) say(`shell profile ${p.name}`, 'default privilege is above the maximum');
    attributes(`shell profile ${p.name}`, p.attributes, false);
  }
  for (const p of body.oidc_profiles ?? []) {
    if (!DECISIONS.includes(p.decision ?? 'accept')) say(`OIDC result ${p.name}`, 'decision must be accept or reject');
    if (p.vendor !== undefined && !appKeys().includes(p.vendor)) say(`OIDC result ${p.name}`, `unknown application type '${p.vendor}'`);
    if (p.roles !== undefined && (!Array.isArray(p.roles) || p.roles.some((role) => typeof role !== 'string' || role.length > 120))) say(`OIDC result ${p.name}`, 'roles must be a list of names');
  }
  for (const c of body.oidc_clients ?? []) {
    if (!/^[A-Za-z0-9._~-]{3,64}$/.test(String(c.client_id ?? ''))) say(`application ${c.name}`, `client_id '${c.client_id}' is not valid`);
    if (c.app_type !== undefined && !appKeys().includes(c.app_type)) say(`application ${c.name}`, `unknown application type '${c.app_type}'`);
    for (const column of ['redirect_uris', 'post_logout_redirect_uris']) if (c[column] !== undefined) urlProblems(c[column]).forEach((text) => say(`application ${c.name}`, `${column}: ${text}`));
  }
  for (const c of body.command_sets ?? []) validateCommandRules(c.rules).forEach((text) => say(`command set ${c.name}`, text));
  for (const s of body.policy_sets ?? []) {
    validateBlock(s.conditions ?? { items: [] }).forEach((text) => say(`policy set ${s.name}`, text));
    const sources = s.identity_sources;
    // A string here would be walked character by character and find no user at all.
    if (sources !== undefined && (!Array.isArray(sources) || sources.some((source) => typeof source !== 'string' || !(source === 'internal' || source.startsWith('ldap:'))))) say(`policy set ${s.name}`, 'identity_sources must be a list like ["internal", "ldap:Corp AD"]');
  }
  for (const r of body.policy_rules ?? []) validateBlock(r.conditions ?? { items: [] }).forEach((text) => say(`rule ${r.policy_set} / ${r.name}`, text));
  return problems;
}
