// Validation for a JSON configuration import, run before anything is written: the same rules
// the GUI enforces (conditions, attribute names, command rules, addresses, MACs, vendors), so an
// edited or foreign export cannot put a policy into the database that would break live logins.
import { validateBlock } from '../policy/conditions.js';
import { validateCommandRules } from '../policy/commands.js';
import { normalizeMac } from '../policy/identity.js';
import { validAddress } from '../devices.js';
import { vendorKeys } from '../templates/index.js';
import { resourceDefinitions } from './resources.js';
import { UUID_PATTERN } from './import-users.js';

const ATTRIBUTE_NAME = /^[A-Za-z][A-Za-z0-9:_.-]{0,63}$/;
const DECISIONS = ['accept', 'reject'];
// The same patterns the Internal users form enforces.
const USER_FIELDS = Object.fromEntries(resourceDefinitions().users.fields.filter((field) => field.pattern).map((field) => [field.name, field]));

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
  for (const p of body.shell_profiles ?? []) {
    if (!DECISIONS.includes(p.decision)) say(`shell profile ${p.name}`, 'decision must be accept or reject');
    if (!(p.default_priv >= 0 && p.max_priv <= 15)) say(`shell profile ${p.name}`, 'privilege levels must be 0-15');
    attributes(`shell profile ${p.name}`, p.attributes, false);
  }
  for (const c of body.command_sets ?? []) validateCommandRules(c.rules).forEach((text) => say(`command set ${c.name}`, text));
  for (const s of body.policy_sets ?? []) validateBlock(s.conditions ?? { items: [] }).forEach((text) => say(`policy set ${s.name}`, text));
  for (const r of body.policy_rules ?? []) validateBlock(r.conditions ?? { items: [] }).forEach((text) => say(`rule ${r.policy_set} / ${r.name}`, text));
  return problems;
}
