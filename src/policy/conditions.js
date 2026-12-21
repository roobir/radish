// Condition evaluation for policy sets and authorization rules.
// A condition block is {match: 'all'|'any', items: [{attr, op, value}]}; an empty block always
// matches (like a "Default" rule). Attributes are dotted paths into the request context, e.g.
// device.vendor, identity.groups, radius.NAS-Port-Type, tacacs.service, time.hour.
import net from 'node:net';

export const ATTRIBUTES = [
  ['request.protocol', 'radius, tacacs or oidc'], ['request.service', 'device-admin, network-access or app-login (OIDC)'],
  ['request.method', 'pap, mab, eap-peap, eap-ttls, eap-tls, ascii, enable; OIDC: password, sso, refresh, client_credentials'],
  ['device.name', 'Network device name, or the OIDC application name'], ['device.vendor', 'Device type key, e.g. f5-bigip, or the application type, e.g. jenkins'],
  ['device.location', 'Device location'], ['device.ip', 'Source IP of the device'],
  ['identity.username', 'User name as sent'], ['identity.groups', 'Internal or LDAP/AD groups'],
  ['identity.source', 'Identity source that authenticated the user'], ['identity.kind', 'person, or agent for an internal agent'],
  ['endpoint.mac', 'Calling-Station-Id as aa:bb:cc:dd:ee:ff'], ['endpoint.group', 'Endpoint identity group'],
  ['radius.<Attribute-Name>', 'Any RADIUS request attribute, e.g. radius.Called-Station-Id'],
  ['tacacs.service', 'TACACS+ service argument (shell, ppp, PaloAlto)'], ['tacacs.cmd', 'Command being authorized'],
  ['tacacs.port', 'Terminal (tty/vty)'], ['tacacs.remote_address', 'User client address'],
  ['oidc.client_id', 'OIDC client ID of the application'], ['oidc.scope', 'Scopes the application asked for'], ['oidc.client_ip', 'Agent address (client credentials)'],
  ['time.hour', '0-23 in the Settings time zone (server clock when not set)'], ['time.weekday', 'mon, tue, ... (same time zone)'],
].map(([attr, help]) => ({ attr, help }));

export const OPERATORS = ['equals', 'not_equals', 'contains', 'starts_with', 'ends_with', 'matches', 'in', 'not_in', 'in_cidr', 'exists'];

const MAX_PATTERN = 200;

export function lookup(context, attr) {
  const [head, ...rest] = String(attr).split('.');
  const scope = context[head];
  if (scope === undefined || scope === null) return undefined;
  if (head === 'radius') return scope[rest.join('.')];
  return rest.reduce((value, key) => (value === undefined || value === null ? undefined : value[key]), scope);
}

function inCidr(ip, cidr) {
  const [base, bits] = String(cidr).trim().split('/');
  const family = net.isIPv6(base) ? 'ipv6' : 'ipv4';
  if (!net.isIP(ip) || !net.isIP(base)) return false;
  const list = new net.BlockList();
  list.addSubnet(base, Number(bits ?? (family === 'ipv4' ? 32 : 128)), family);
  return list.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4');
}

const lower = (value) => String(value ?? '').toLowerCase();
const listOf = (value) => String(value ?? '').split(',').map((item) => item.trim().toLowerCase()).filter(Boolean);

function testOne(actual, op, expected) {
  const a = lower(actual);
  const e = lower(expected);
  switch (op) {
    case 'equals': return a === e;
    case 'not_equals': return a !== e;
    case 'contains': return a.includes(e);
    case 'starts_with': return a.startsWith(e);
    case 'ends_with': return a.endsWith(e);
    case 'in': return listOf(expected).includes(a);
    case 'matches': {
      if (String(expected).length > MAX_PATTERN) return false;
      // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- admin-written condition, capped at MAX_PATTERN above; a bad pattern never matches
      try { return new RegExp(String(expected), 'i').test(String(actual ?? '')); } catch { return false; }
    }
    case 'in_cidr': return listOf(expected).some((cidr) => inCidr(String(actual), cidr));
    default: return false;
  }
}

// Multi-valued attributes (groups) match when ANY value matches; negative operators
// (not_equals, not_in) only pass when NO value matches.
export function testItem(context, { attr, op, value }) {
  const actual = lookup(context, attr);
  if (op === 'exists') return actual !== undefined && actual !== null && actual !== '' && !(Array.isArray(actual) && !actual.length);
  const values = Array.isArray(actual) ? actual : [actual];
  if (op === 'not_equals') return !values.some((one) => testOne(one, 'equals', value));
  if (op === 'not_in') return !values.some((one) => testOne(one, 'in', value));
  return values.some((one) => testOne(one, op, value));
}

export function evaluate(block, context) {
  const items = block?.items ?? [];
  if (!items.length) return true;
  return block.match === 'any' ? items.some((item) => testItem(context, item)) : items.every((item) => testItem(context, item));
}

export function describe(block) {
  const items = block?.items ?? [];
  if (!items.length) return 'always';
  return items.map((i) => `${i.attr} ${i.op} ${i.value ?? ''}`.trim()).join(block.match === 'any' ? ' OR ' : ' AND ');
}

export function validateBlock(block) {
  const errors = [];
  if (!block || typeof block !== 'object') return ['conditions must be an object'];
  if (!['all', 'any'].includes(block.match ?? 'all')) errors.push('match must be all or any');
  for (const [index, item] of (block.items ?? []).entries()) {
    if (!/^[a-z]+\.[A-Za-z0-9_.:-]+$/.test(String(item.attr ?? ''))) errors.push(`condition ${index + 1}: attribute '${item.attr}' is not valid`);
    if (!OPERATORS.includes(item.op)) errors.push(`condition ${index + 1}: operator '${item.op}' is not known`);
    if (item.op === 'matches') {
      if (String(item.value).length > MAX_PATTERN) errors.push(`condition ${index + 1}: pattern longer than ${MAX_PATTERN}`);
      else try { new RegExp(String(item.value)); } catch (error) { errors.push(`condition ${index + 1}: ${error.message}`); }
    }
  }
  return errors;
}
