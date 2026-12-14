// Validation for a JSON configuration import, run before anything is written: the same rules
// the GUI enforces (conditions, attribute names, command rules, addresses, MACs, vendors), so an
// edited or foreign export cannot put a policy into the database that would break live logins.
import { validateBlock } from '../policy/conditions.js';
import { validateCommandRules } from '../policy/commands.js';
import { normalizeMac } from '../policy/identity.js';
import { validAddress } from '../devices.js';
import { vendorKeys } from '../templates/index.js';

const ATTRIBUTE_NAME = /^[A-Za-z][A-Za-z0-9:_.-]{0,63}$/;
const DECISIONS = ['accept', 'reject'];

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
