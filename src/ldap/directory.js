// AD / LDAP identity source: find a user with the service account, read their groups (direct
// memberOf, or AD nested groups via LDAP_MATCHING_RULE_IN_CHAIN), then verify the password by
// binding as the user. Group names are reported as their CN (e.g. "NetSec-WAF-Admins").
import { connect, LdapError } from './client.js';
import { escapeFilterValue } from './filter.js';

const IN_CHAIN = '1.2.840.113556.1.4.1941';

export const cnOf = (dn) => /^\s*cn=((?:\\.|[^,])+)/i.exec(dn)?.[1]?.replace(/\\(.)/g, '$1') ?? dn;

// source: row from ldap_sources with bind_password decrypted. Returns
// {found, dn, groups, passwordOk, error}. passwordOk is null when no password was given.
export async function lookupUser(source, username, password = null) {
  const settings = { url: source.url, timeoutMs: source.timeout_ms, tlsVerify: Boolean(source.tls_verify), caPem: source.ca_pem };
  const service = await connect(settings);
  try {
    if (source.bind_dn) await service.bind(source.bind_dn, source.bind_password);
    const filter = source.user_filter.replaceAll('{username}', escapeFilterValue(username));
    const groupAttribute = source.group_attribute || 'memberOf';
    const entries = await service.search({ base: source.base_dn, filter, attributes: [groupAttribute, 'cn', 'mail', 'displayName'], sizeLimit: 2 });
    if (entries.length === 0) return { found: false, groups: [], passwordOk: null };
    if (entries.length > 1) return { found: false, groups: [], passwordOk: null, error: `filter ${filter} matched more than one entry` };
    const [entry] = entries;
    let groupDns = entry.attributes[groupAttribute.toLowerCase()] ?? [];
    if (source.nested_groups) {
      const nested = await service.search({ base: source.base_dn, filter: `(member:${IN_CHAIN}:=${escapeFilterValue(entry.dn)})`, attributes: ['cn'], sizeLimit: 500 });
      groupDns = [...new Set([...groupDns, ...nested.map((group) => group.dn)])];
    }
    // mail and displayName feed the OIDC email and name claims; absent attributes stay empty.
    const first = (attribute) => String(entry.attributes[attribute.toLowerCase()]?.[0] ?? '');
    const result = { found: true, dn: entry.dn, groups: groupDns.map(cnOf), groupDns, email: first('mail'), displayName: first('displayName'), passwordOk: null };
    if (password !== null) result.passwordOk = await verifyBind(settings, entry.dn, password);
    return result;
  } finally {
    service.close();
  }
}

async function verifyBind(settings, dn, password) {
  if (!password) return false;
  const userConnection = await connect(settings);
  try {
    await userConnection.bind(dn, password);
    return true;
  } catch (error) {
    if (error instanceof LdapError && error.code === 49) return false;
    throw error;
  } finally {
    userConnection.close();
  }
}

// GUI "Test connection": service bind + optional user lookup, with a plain-language result.
export async function testSource(source, username = '') {
  const started = Date.now();
  try {
    if (!username) {
      const connection = await connect({ url: source.url, timeoutMs: source.timeout_ms, tlsVerify: Boolean(source.tls_verify), caPem: source.ca_pem });
      try { if (source.bind_dn) await connection.bind(source.bind_dn, source.bind_password); } finally { connection.close(); }
      return { ok: true, message: `Connected and bound as ${source.bind_dn || 'anonymous'}`, ms: Date.now() - started };
    }
    const user = await lookupUser(source, username);
    if (!user.found) return { ok: false, message: user.error ?? `User '${username}' not found under ${source.base_dn}`, ms: Date.now() - started };
    return { ok: true, message: `Found ${user.dn}`, groups: user.groups, ms: Date.now() - started };
  } catch (error) {
    return { ok: false, message: error.message, ms: Date.now() - started };
  }
}
