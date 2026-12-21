// SQLite schema for Radish. One file, applied with CREATE ... IF NOT EXISTS at boot.
// JSON columns hold ordered lists (conditions, attributes, rules); secrets end in _enc
// and are AES-GCM ciphertext from lib/secrets.js, never plain text.
// size-exception: one cohesive DDL listing; splitting tables across files hides relations.

export const SCHEMA = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL, role TEXT NOT NULL, totp_secret_enc TEXT,
  must_change_password INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, last_login_at TEXT);

CREATE TABLE IF NOT EXISTS web_sessions (
  token_hash TEXT PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, client_ip TEXT);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, admin TEXT NOT NULL, action TEXT NOT NULL,
  object_type TEXT, object_name TEXT, detail TEXT);

CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, address TEXT NOT NULL,
  vendor TEXT NOT NULL, location TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
  radius_secret_enc TEXT, tacacs_key_enc TEXT, coa_port INTEGER NOT NULL DEFAULT 3799,
  require_message_authenticator TEXT NOT NULL DEFAULT 'auto', enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS identity_groups (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  kind TEXT NOT NULL DEFAULT 'user', description TEXT NOT NULL DEFAULT '');

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT,
  nt_hash_enc TEXT, enable_hash TEXT, groups TEXT NOT NULL DEFAULT '[]',
  allow_peap INTEGER NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, expires_at TEXT, failed_count INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT, last_auth_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  uuid TEXT, email TEXT NOT NULL DEFAULT '', display_name TEXT NOT NULL DEFAULT '');

CREATE TABLE IF NOT EXISTS endpoints (
  id INTEGER PRIMARY KEY, mac TEXT NOT NULL UNIQUE, group_name TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_seen_at TEXT);

CREATE TABLE IF NOT EXISTS ldap_sources (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, url TEXT NOT NULL,
  bind_dn TEXT NOT NULL DEFAULT '', bind_password_enc TEXT, base_dn TEXT NOT NULL,
  user_filter TEXT NOT NULL DEFAULT '(sAMAccountName={username})',
  group_attribute TEXT NOT NULL DEFAULT 'memberOf', nested_groups INTEGER NOT NULL DEFAULT 0,
  tls_verify INTEGER NOT NULL DEFAULT 1, ca_pem TEXT NOT NULL DEFAULT '',
  timeout_ms INTEGER NOT NULL DEFAULT 5000, enabled INTEGER NOT NULL DEFAULT 1,
  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS radius_profiles (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, vendor TEXT NOT NULL DEFAULT 'generic',
  decision TEXT NOT NULL DEFAULT 'accept', attributes TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS shell_profiles (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, vendor TEXT NOT NULL DEFAULT 'generic',
  decision TEXT NOT NULL DEFAULT 'accept', default_priv INTEGER NOT NULL DEFAULT 1,
  max_priv INTEGER NOT NULL DEFAULT 15, attributes TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS command_sets (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  default_action TEXT NOT NULL DEFAULT 'deny', rules TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS policy_sets (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, position INTEGER NOT NULL DEFAULT 100,
  enabled INTEGER NOT NULL DEFAULT 1, conditions TEXT NOT NULL DEFAULT '{"match":"all","items":[]}',
  identity_sources TEXT NOT NULL DEFAULT '["internal"]', unknown_endpoint TEXT NOT NULL DEFAULT 'reject',
  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS policy_rules (
  id INTEGER PRIMARY KEY, policy_set_id INTEGER NOT NULL REFERENCES policy_sets(id) ON DELETE CASCADE,
  name TEXT NOT NULL, position INTEGER NOT NULL DEFAULT 100, enabled INTEGER NOT NULL DEFAULT 1,
  conditions TEXT NOT NULL DEFAULT '{"match":"all","items":[]}',
  radius_profile_id INTEGER REFERENCES radius_profiles(id) ON DELETE SET NULL,
  shell_profile_id INTEGER REFERENCES shell_profiles(id) ON DELETE SET NULL,
  command_set_id INTEGER REFERENCES command_sets(id) ON DELETE SET NULL,
  hits INTEGER NOT NULL DEFAULT 0, description TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE (policy_set_id, name));

CREATE TABLE IF NOT EXISTS auth_log (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, protocol TEXT NOT NULL, kind TEXT NOT NULL,
  outcome TEXT NOT NULL, username TEXT NOT NULL DEFAULT '', device TEXT NOT NULL DEFAULT '',
  device_ip TEXT NOT NULL DEFAULT '', endpoint TEXT NOT NULL DEFAULT '', policy_set TEXT NOT NULL DEFAULT '',
  rule TEXT NOT NULL DEFAULT '', profile TEXT NOT NULL DEFAULT '', identity_source TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}', duration_ms INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS auth_log_ts ON auth_log(ts);
CREATE INDEX IF NOT EXISTS auth_log_user ON auth_log(username);

CREATE TABLE IF NOT EXISTS radius_sessions (
  session_id TEXT PRIMARY KEY, username TEXT NOT NULL DEFAULT '', device TEXT NOT NULL DEFAULT '',
  device_ip TEXT NOT NULL DEFAULT '', endpoint TEXT NOT NULL DEFAULT '', framed_ip TEXT NOT NULL DEFAULT '',
  nas_port TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, started_at TEXT NOT NULL,
  updated_at TEXT NOT NULL, stopped_at TEXT, input_octets INTEGER NOT NULL DEFAULT 0,
  output_octets INTEGER NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS oidc_profiles (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, vendor TEXT NOT NULL DEFAULT 'generic-oidc',
  decision TEXT NOT NULL DEFAULT 'accept', roles TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS oidc_clients (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE COLLATE NOCASE, client_id TEXT NOT NULL UNIQUE,
  app_type TEXT NOT NULL DEFAULT 'generic-oidc', secret_hash TEXT, public_client INTEGER NOT NULL DEFAULT 0,
  require_pkce INTEGER NOT NULL DEFAULT 1, redirect_uris TEXT NOT NULL DEFAULT '[]',
  post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]', groups_filter TEXT NOT NULL DEFAULT '',
  access_token_minutes INTEGER NOT NULL DEFAULT 10, refresh_hours INTEGER NOT NULL DEFAULT 12,
  enabled INTEGER NOT NULL DEFAULT 1, description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS oidc_sessions (
  token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, source TEXT NOT NULL, sub TEXT NOT NULL,
  auth_time INTEGER NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, client_ip TEXT);

CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
  token_hash TEXT PRIMARY KEY, family TEXT NOT NULL, client_id TEXT NOT NULL, session_hash TEXT,
  username TEXT NOT NULL, source TEXT NOT NULL, sub TEXT NOT NULL, scope TEXT NOT NULL, auth_time INTEGER NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT, revoked INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS oidc_refresh_family ON oidc_refresh_tokens(family);
`;

// Columns added after a release: [table, column, definition]. openDatabase() adds any that an
// existing database lacks, so upgrades need no manual SQL. Never remove or reorder entries.
export const MIGRATIONS = [
  ['users', 'failed_count', 'INTEGER NOT NULL DEFAULT 0'],
  ['users', 'locked_until', 'TEXT'],
  ['users', 'last_auth_at', 'TEXT'],
  ['users', 'uuid', 'TEXT'],
  ['users', 'email', "TEXT NOT NULL DEFAULT ''"],
  ['users', 'display_name', "TEXT NOT NULL DEFAULT ''"],
  ['policy_rules', 'oidc_profile_id', 'INTEGER REFERENCES oidc_profiles(id) ON DELETE SET NULL'],
  // 0.2.5 internal agents: an agent is a users row with kind 'agent', the sources it may come
  // from, and a hashed API token (briefing, MCP, OIDC client credentials).
  ['users', 'kind', "TEXT NOT NULL DEFAULT 'person'"],
  ['users', 'allowed_sources', "TEXT NOT NULL DEFAULT '[]'"],
  ['users', 'api_token_hash', 'TEXT'],
  ['users', 'api_token_created_at', 'TEXT'],
  // Results marked read-only are reported as such in an agent's briefing.
  ['radius_profiles', 'read_only', 'INTEGER NOT NULL DEFAULT 0'],
  ['shell_profiles', 'read_only', 'INTEGER NOT NULL DEFAULT 0'],
  ['oidc_profiles', 'read_only', 'INTEGER NOT NULL DEFAULT 0'],
  // Applications that agents may get client-credential access tokens for (off by default).
  ['oidc_clients', 'accept_agent_tokens', 'INTEGER NOT NULL DEFAULT 0'],
];

// A random version 4 UUID in SQL, so the database itself guarantees one on every insert path
// (GUI, CSV, JSON import, tests, future code). Variant nibble from random() & 3: 8, 9, a or b.
const NEW_UUID = `lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' || substr(lower(hex(randomblob(2))), 2)
  || '-' || substr('89ab', 1 + (random() & 3), 1) || substr(lower(hex(randomblob(2))), 2) || '-' || lower(hex(randomblob(6)))`;

// Idempotent data fixes run on every start after the column migrations.
// 0.1.6: NT hashes were stored for every user; keep them only where PEAP-MSCHAPv2 is allowed.
// 0.1.8: every internal user gets a stable uuid (the future OIDC "sub"): existing users once,
// new users by trigger, and no statement can change it afterwards.
export const DATA_FIXES = [
  'UPDATE users SET nt_hash_enc = NULL WHERE allow_peap = 0 AND nt_hash_enc IS NOT NULL',
  `UPDATE users SET uuid = ${NEW_UUID} WHERE uuid IS NULL`,
  'CREATE UNIQUE INDEX IF NOT EXISTS users_uuid ON users(uuid)',
  'CREATE UNIQUE INDEX IF NOT EXISTS users_api_token ON users(api_token_hash) WHERE api_token_hash IS NOT NULL',
  `CREATE TRIGGER IF NOT EXISTS users_uuid_on_insert AFTER INSERT ON users FOR EACH ROW WHEN NEW.uuid IS NULL
    BEGIN UPDATE users SET uuid = ${NEW_UUID} WHERE id = NEW.id; END`,
  `CREATE TRIGGER IF NOT EXISTS users_uuid_never_changes BEFORE UPDATE OF uuid ON users FOR EACH ROW
    WHEN OLD.uuid IS NOT NULL AND NEW.uuid IS NOT OLD.uuid
    BEGIN SELECT RAISE(ABORT, 'a user uuid never changes'); END`,
];
