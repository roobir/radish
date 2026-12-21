// Validates API input against a resource definition and turns it into column values.
// Returns {values, errors}. Secrets are encrypted and passwords hashed here, so nothing
// downstream ever sees them in clear text. `existing` is the stored row on update.
import { validateBlock } from '../policy/conditions.js';
import { validateCommandRules } from '../policy/commands.js';
import { normalizeMac } from '../policy/identity.js';
import { validAddress } from '../devices.js';
import { hashPassword } from '../lib/passwords.js';
import { ntHash } from '../lib/md4.js';

const ATTRIBUTE_NAME = /^[A-Za-z][A-Za-z0-9:_.-]{0,63}$/;
const truthy = (value) => value === true || value === 1 || value === 'true';
const hasNewPassword = (input) => typeof input.password === 'string' && input.password !== '';
const peapAllowed = (input, existing) => (Object.hasOwn(input, 'allow_peap') ? truthy(input.allow_peap) : Boolean(existing?.allow_peap));

function checkAttributes(rows, field, dictionary) {
  const errors = [];
  if (!Array.isArray(rows)) return { rows: [], errors: [`${field.label}: must be a list`] };
  const clean = rows.filter((row) => row && String(row.name ?? '').trim()).map((row) => ({
    name: String(row.name).trim(), value: String(row.value ?? ''), ...(field.optionalFlag ? { optional: Boolean(row.optional) } : {}),
  }));
  for (const row of clean) {
    if (!ATTRIBUTE_NAME.test(row.name)) errors.push(`${field.label}: '${row.name}' is not a valid attribute name`);
    else if (!field.optionalFlag && dictionary?.loaded && !dictionary.has(row.name)) errors.push(`${field.label}: '${row.name}' is not in the FreeRADIUS dictionaries`);
    if (row.value.length > 253) errors.push(`${field.label}: value of ${row.name} is longer than 253 characters`);
  }
  return { rows: clean, errors };
}

// Redirect URIs: absolute http(s) URLs without a fragment (OAuth 2.0, RFC 6749 3.1.2) or
// user info, at most 10. http is allowed for labs; the URI is compared exactly at sign-in.
export function urlProblems(list) {
  if (!Array.isArray(list) || list.length > 10 || list.some((item) => typeof item !== 'string' || !item.trim() || item.length > 512)) return ['a list of up to 10 URLs'];
  const problems = [];
  for (const item of list) {
    let url;
    try { url = new URL(item.trim()); } catch { problems.push(`'${item}' is not an absolute URL`); continue; }
    if (!['https:', 'http:'].includes(url.protocol)) problems.push(`'${item}' must start with https:// or http://`);
    else if (url.hash || item.includes('#')) problems.push(`'${item}' must not contain a #fragment`);
    else if (url.username || url.password) problems.push(`'${item}' must not contain a user name or password`);
  }
  return problems;
}

export function validateResource(definition, input, { existing = null, box, dictionary = null, refExists = () => true } = {}) {
  const values = {};
  const errors = [];
  const creating = !existing;
  for (const field of definition.fields) {
    const provided = Object.hasOwn(input, field.name);
    let value = provided ? input[field.name] : creating ? field.default : undefined;
    if (value === undefined) continue;
    const label = field.label;
    switch (field.type) {
      case 'text': case 'textarea': {
        value = String(value ?? '').trim();
        if (field.required && !value) { errors.push(`${label} is required`); break; }
        if (field.max && value.length > field.max) errors.push(`${label}: at most ${field.max} characters`);
        if (field.pattern && value && !new RegExp(field.pattern).test(value)) errors.push(`${label}: not in the expected format`); // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
        if (field.regex && value) { try { new RegExp(value); } catch (error) { errors.push(`${label}: ${error.message}`); } } // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp
        values[field.name] = value;
        break;
      }
      case 'int': {
        const number = Number(value);
        if (!Number.isInteger(number) || number < field.min || number > field.max) errors.push(`${label}: whole number ${field.min}-${field.max}`);
        else values[field.name] = number;
        break;
      }
      case 'bool':
        values[field.name] = truthy(value) ? 1 : 0;
        if (field.name === 'allow_peap' && !values.allow_peap) values.nt_hash_enc = null;
        if (field.name === 'allow_peap' && values.allow_peap && !hasNewPassword(input) && !existing?.nt_hash_enc) errors.push(`${label}: set the password again so Radish can keep the NT hash PEAP needs`);
        break;
      case 'enum':
        if (!field.options.includes(value)) errors.push(`${label}: one of ${field.options.join(', ')}`);
        else values[field.name] = value;
        break;
      case 'address':
        if (!validAddress(value)) errors.push(`${label}: an IPv4/IPv6 address or CIDR`);
        else values[field.name] = String(value).trim();
        break;
      case 'mac': {
        const mac = normalizeMac(value);
        if (!mac) errors.push(`${label}: 12 hex digits, e.g. aa:bb:cc:dd:ee:ff`);
        else values[field.name] = mac;
        break;
      }
      case 'secret':
        if (value === '' || value === null) break; // keep the stored secret
        if (field.min && String(value).length < field.min) errors.push(`${label}: at least ${field.min} characters`);
        else values[field.column] = box.encrypt(String(value));
        break;
      case 'password':
        if (value === '' || value === null) { if (creating && field.requiredOnCreate) errors.push(`${label} is required`); break; }
        if (String(value).length < field.min) errors.push(`${label}: at least ${field.min} characters`);
        else {
          values[field.column] = hashPassword(String(value));
          // The NT hash is reversible-equivalent, so it is kept only while PEAP-MSCHAPv2 is allowed.
          if (field.name === 'password') Object.assign(values, { nt_hash_enc: peapAllowed(input, existing) ? box.encrypt(ntHash(String(value))) : null, failed_count: 0, locked_until: null });
        }
        break;
      case 'readonly': case 'secret-status':
        break; // shown in the GUI, set only by Radish itself (users.uuid, OIDC client secrets)
      case 'urls': {
        const problems = urlProblems(value);
        if (problems.length) errors.push(...problems.map((p) => `${label}: ${p}`));
        else if (field.required && !value.length) errors.push(`${label}: at least one is required`);
        else values[field.name] = JSON.stringify([...new Set(value.map((item) => item.trim()))]);
        break;
      }
      case 'unlock':
        if (value === true) Object.assign(values, { failed_count: 0, locked_until: null });
        break;
      case 'sources': // agents' allowed sources: always 1-20 IPs or CIDRs
        if (!Array.isArray(value) || !value.length || value.length > 20 || value.some((item) => typeof item !== 'string' || !validAddress(item.trim()))) errors.push(`${label}: one to 20 IP addresses or CIDRs`);
        else values[field.name] = JSON.stringify([...new Set(value.map((item) => item.trim()))]);
        break;
      case 'list':
        if (!Array.isArray(value) || value.some((item) => typeof item !== 'string' || item.length > 120)) errors.push(`${label}: a list of names`);
        else values[field.name] = JSON.stringify([...new Set(value.map((item) => item.trim()).filter(Boolean))]);
        break;
      case 'conditions': {
        const problems = validateBlock(value);
        if (problems.length) errors.push(...problems.map((p) => `${label}: ${p}`));
        else values[field.name] = JSON.stringify({ match: value.match ?? 'all', items: (value.items ?? []).map(({ attr, op, value: v }) => ({ attr, op, value: String(v ?? '') })) });
        break;
      }
      case 'attributes': {
        const result = checkAttributes(value, field, dictionary);
        errors.push(...result.errors);
        values[field.name] = JSON.stringify(result.rows);
        break;
      }
      case 'command-rules': {
        const problems = validateCommandRules(value);
        if (problems.length) errors.push(...problems);
        else values[field.name] = JSON.stringify(value.map(({ action, command, arguments: args }) => ({ action, command: String(command), arguments: String(args ?? '') })));
        break;
      }
      case 'ref':
        if (value === null || value === '' || value === undefined) { if (field.required) errors.push(`${label} is required`); else values[field.name] = null; break; }
        if (!refExists(field.ref, Number(value))) errors.push(`${label}: does not exist`);
        else values[field.name] = Number(value);
        break;
      default: errors.push(`${label}: unsupported field type ${field.type}`);
    }
  }
  return { values, errors };
}
