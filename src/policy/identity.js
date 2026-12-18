// Identity stores: internal users, internal endpoints (MAB) and AD/LDAP sources.
// authenticate() walks the policy set's ordered source list: "user not found" continues to the
// next source, a wrong password stops (a known user must not fall through to a weaker store).
import { lookupUser } from '../ldap/directory.js';
import { verifyPassword, DUMMY_HASH } from '../lib/passwords.js';

const GROUP_CACHE_MS = 60_000;

export function normalizeMac(value) {
  const hex = String(value ?? '').toLowerCase().replace(/[^0-9a-f]/g, '');
  return hex.length === 12 ? hex.match(/../g).join(':') : '';
}

export function createIdentity({ db, box, ldapLookup = lookupUser, lockout = () => ({ attempts: 5, minutes: 15 }) }) {
  const groupCache = new Map();

  const ldapSource = (name) => {
    const row = db.get('SELECT * FROM ldap_sources WHERE name = ? AND enabled = 1', name);
    return row ? { ...row, bind_password: box.decrypt(row.bind_password_enc) } : null;
  };

  // Wrong passwords count per user; after `attempts` the account locks for `minutes` (device
  // logins only; attempts 0 = off). A correct password resets the counter. dryRun (the GUI
  // simulator) checks the password the same way but changes no counter or timestamp.
  function internal(username, password, verify, steps, dryRun) {
    const user = db.get('SELECT * FROM users WHERE username = ?', username);
    if (!user) { if (verify) verifyPassword(password ?? 'x', DUMMY_HASH); steps.push('Internal Users: user not found'); return { status: 'not_found' }; }
    const stamp = new Date().toISOString();
    if (!user.enabled) { steps.push('Internal Users: account disabled'); return { status: 'disabled', source: 'internal' }; }
    if (user.expires_at && user.expires_at < stamp) { steps.push('Internal Users: account expired'); return { status: 'expired', source: 'internal' }; }
    if (user.locked_until && user.locked_until > stamp) { steps.push(`Internal Users: locked until ${user.locked_until} after repeated wrong passwords`); return { status: 'locked', source: 'internal' }; }
    const groups = JSON.parse(user.groups);
    if (verify && !verifyPassword(password ?? '', user.password_hash)) {
      if (dryRun) { steps.push('Internal Users: wrong password (simulation: lockout counter not changed)'); return { status: 'bad_password', source: 'internal', groups }; }
      const { attempts = 5, minutes = 15 } = lockout();
      const failures = user.failed_count + 1;
      const locks = attempts > 0 && failures >= attempts;
      db.run('UPDATE users SET failed_count = ?, locked_until = ? WHERE id = ?', locks ? 0 : failures, locks ? new Date(Date.now() + minutes * 60_000).toISOString() : null, user.id);
      steps.push(locks ? `Internal Users: wrong password, account locked for ${minutes} minutes` : `Internal Users: wrong password (${failures}${attempts > 0 ? ` of ${attempts}` : ''})`);
      return { status: 'bad_password', source: 'internal', groups };
    }
    if (verify && !dryRun) db.run('UPDATE users SET failed_count = 0, locked_until = NULL, last_auth_at = ? WHERE id = ?', stamp, user.id);
    steps.push(verify ? 'Internal Users: password verified' : 'Internal Users: user found');
    return { status: 'ok', source: 'internal', groups, user, person: { username: user.username, uuid: user.uuid, email: user.email, name: user.display_name } };
  }

  async function directory(name, username, password, verify, steps) {
    const source = ldapSource(name);
    if (!source) { steps.push(`LDAP '${name}': source missing or disabled, skipped`); return { status: 'not_found' }; }
    const cacheKey = `${name}\n${username.toLowerCase()}`;
    const cached = groupCache.get(cacheKey);
    if (!verify && cached && cached.expires > Date.now()) { steps.push(`LDAP '${name}': groups from cache`); return { status: 'ok', source: `ldap:${name}`, groups: cached.groups, person: cached.person }; }
    try {
      const result = await ldapLookup(source, username, verify ? password ?? '' : null);
      if (!result.found) { steps.push(`LDAP '${name}': ${result.error ?? 'user not found'}`); return { status: 'not_found' }; }
      const person = { username, email: result.email ?? '', name: result.displayName ?? '' };
      groupCache.set(cacheKey, { groups: result.groups, person, expires: Date.now() + GROUP_CACHE_MS });
      if (verify && !result.passwordOk) { steps.push(`LDAP '${name}': bind as ${result.dn} failed (wrong password)`); return { status: 'bad_password', source: `ldap:${name}`, groups: result.groups }; }
      steps.push(`LDAP '${name}': ${verify ? 'bind succeeded' : 'user found'} for ${result.dn} (${result.groups.length} groups)`);
      return { status: 'ok', source: `ldap:${name}`, groups: result.groups, dn: result.dn, person };
    } catch (error) {
      steps.push(`LDAP '${name}': ${error.message}`);
      return { status: 'error', source: `ldap:${name}`, error: error.message };
    }
  }

  // sources: ["internal", "ldap:Corp AD", ...]. verify=false only looks the user up (EAP
  // post-auth, TACACS+ authorization) because the password was already checked. dryRun leaves
  // internal users untouched; an LDAP bind is still a real bind, so AD counts a wrong password.
  async function authenticate(sources, username, password, { verify = true, steps = [], dryRun = false } = {}) {
    if (!username) { steps.push('No user name in the request'); return { status: 'not_found', groups: [], steps }; }
    let lastError = null;
    for (const source of sources) {
      const result = source === 'internal'
        ? internal(username, password, verify, steps, dryRun)
        : source.startsWith('ldap:') ? await directory(source.slice(5), username, password, verify, steps) : { status: 'not_found' };
      if (result.status === 'error') { lastError = result; continue; }
      if (result.status !== 'not_found') return { groups: [], ...result, steps };
    }
    return lastError ? { ...lastError, groups: [], steps } : { status: 'not_found', groups: [], steps };
  }

  function endpoint(mac, { dryRun = false } = {}) {
    const row = db.get('SELECT * FROM endpoints WHERE mac = ?', normalizeMac(mac));
    if (row && !dryRun) db.run('UPDATE endpoints SET last_seen_at = ? WHERE id = ?', new Date().toISOString(), row.id);
    return row ? { found: true, group: row.group_name, enabled: Boolean(row.enabled) } : { found: false, group: '' };
  }

  // Credentials FreeRADIUS needs inside PEAP/TTLS for an internal user (MSCHAPv2 needs NT hash).
  function innerCredentials(username) {
    const user = db.get('SELECT * FROM users WHERE username = ? AND enabled = 1', username);
    if (!user || !user.allow_peap || !user.nt_hash_enc) return null;
    return { ntHash: box.decrypt(user.nt_hash_enc) };
  }

  // TACACS+ enable. Wrong enable passwords count toward the same lockout as wrong login
  // passwords; without that, anyone with a device login could guess enable passwords forever.
  function checkEnable(username, password) {
    const user = db.get('SELECT * FROM users WHERE username = ? AND enabled = 1', username);
    if (!user) return { known: false, ok: false };
    const stamp = new Date().toISOString();
    if (user.locked_until && user.locked_until > stamp) return { known: true, ok: false, locked: true };
    const ok = verifyPassword(password ?? '', user.enable_hash || user.password_hash);
    if (ok) db.run('UPDATE users SET failed_count = 0, locked_until = NULL WHERE id = ?', user.id);
    else {
      const { attempts = 5, minutes = 15 } = lockout();
      const failures = user.failed_count + 1;
      const locks = attempts > 0 && failures >= attempts;
      db.run('UPDATE users SET failed_count = ?, locked_until = ? WHERE id = ?', locks ? 0 : failures, locks ? new Date(Date.now() + minutes * 60_000).toISOString() : null, user.id);
    }
    return { known: true, ok };
  }

  return { authenticate, endpoint, innerCredentials, checkEnable, clearCache: () => groupCache.clear() };
}
