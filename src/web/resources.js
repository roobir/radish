// Resource definitions shared by the API (validation, storage) and the GUI (forms, tables).
// Each field: {name, type, label, ...}. Types: text, textarea, int, bool, enum, address, mac,
// secret (encrypted, write-only), password (hashed, write-only), list, conditions,
// attributes, command-rules, ref (id of another resource).
import { vendorKeys } from '../templates/index.js';

const NAME = { name: 'name', type: 'text', label: 'Name', required: true, max: 80, pattern: '^[^<>]{1,80}$' };
const DESCRIPTION = { name: 'description', type: 'textarea', label: 'Description', max: 500 };
const ENABLED = { name: 'enabled', type: 'bool', label: 'Enabled', default: true };
const vendors = () => [...vendorKeys()];

export function resourceDefinitions() {
  return {
    devices: {
      table: 'devices', label: 'Network devices', singular: 'network device', listColumns: ['name', 'address', 'vendor', 'location', 'enabled'],
      fields: [NAME,
        { name: 'address', type: 'address', label: 'IP address or CIDR', required: true, help: 'Source address the device uses, e.g. 10.10.1.5 or 10.10.1.0/24' },
        { name: 'vendor', type: 'enum', label: 'Device type (template)', options: vendors(), required: true, default: 'generic' },
        { name: 'location', type: 'text', label: 'Location', max: 80 },
        { name: 'radius_secret', type: 'secret', column: 'radius_secret_enc', label: 'RADIUS shared secret', min: 12, help: 'At least 12 characters. Leave empty to keep the current one.' },
        { name: 'tacacs_key', type: 'secret', column: 'tacacs_key_enc', label: 'TACACS+ key', min: 12 },
        { name: 'coa_port', type: 'int', label: 'CoA port', min: 1, max: 65535, default: 3799 },
        { name: 'require_message_authenticator', type: 'enum', label: 'Require Message-Authenticator', options: ['auto', 'yes', 'no'], default: 'auto' },
        ENABLED, DESCRIPTION],
    },
    identity_groups: {
      table: 'identity_groups', label: 'Identity groups', singular: 'identity group', listColumns: ['name', 'kind', 'description'], timestamps: false,
      fields: [NAME, { name: 'kind', type: 'enum', label: 'Kind', options: ['user', 'endpoint'], default: 'user' }, DESCRIPTION],
    },
    users: {
      table: 'users', label: 'Internal users', singular: 'internal user', listColumns: ['username', 'groups', 'enabled', 'last_auth_at', 'locked_until'],
      columnLabels: { last_auth_at: 'Last device login', locked_until: 'Locked until' },
      help: 'Accounts for logins to network devices (RADIUS / TACACS+ / 802.1X). GUI administrators are separate: Administration > Administrators.',
      fields: [
        { name: 'username', type: 'text', label: 'User name', required: true, max: 64, pattern: '^[A-Za-z0-9._@\\\\-]{1,64}$' },
        { name: 'uuid', type: 'readonly', label: 'User ID', help: 'Stable identifier, set by Radish and never changed, also when the user name changes.' },
        { name: 'password', type: 'password', column: 'password_hash', label: 'Password', min: 8, requiredOnCreate: true },
        { name: 'enable_password', type: 'password', column: 'enable_hash', label: 'Enable password (TACACS+)', min: 8, help: 'Empty = the login password also works for enable' },
        { name: 'groups', type: 'list', label: 'Identity groups', optionsFrom: 'identity_groups' },
        { name: 'allow_peap', type: 'bool', label: 'Allow PEAP-MSCHAPv2 (stores an encrypted NT hash)', default: false },
        { name: 'expires_at', type: 'text', label: 'Expires (YYYY-MM-DD, empty = never)', pattern: '^(\\d{4}-\\d{2}-\\d{2})?$' },
        { name: 'display_name', type: 'text', label: 'Display name', max: 128, pattern: '^[^\\x00-\\x1f]*$' },
        { name: 'email', type: 'text', label: 'Email', max: 254, pattern: '^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$' },
        { name: 'unlock', type: 'unlock', label: 'Clear lockout (after repeated wrong passwords)' },
        ENABLED, DESCRIPTION],
    },
    endpoints: {
      table: 'endpoints', label: 'Endpoints (MAB)', singular: 'endpoint', listColumns: ['mac', 'group_name', 'enabled', 'last_seen_at'],
      fields: [{ name: 'mac', type: 'mac', label: 'MAC address', required: true },
        { name: 'group_name', type: 'text', label: 'Endpoint group', max: 80, optionsFrom: 'identity_groups' }, ENABLED, DESCRIPTION],
    },
    ldap_sources: {
      table: 'ldap_sources', label: 'AD / LDAP sources', singular: 'AD / LDAP source', listColumns: ['name', 'url', 'base_dn', 'enabled'],
      fields: [NAME,
        { name: 'url', type: 'text', label: 'URL', required: true, pattern: '^ldaps?://[^\\s]+$', help: 'ldaps://dc1.corp.example:636. ldap:// sends passwords unencrypted: lab only, and the dashboard warns about it.' },
        { name: 'bind_dn', type: 'text', label: 'Service account DN', max: 300 },
        { name: 'bind_password', type: 'secret', column: 'bind_password_enc', label: 'Service account password' },
        { name: 'base_dn', type: 'text', label: 'Search base DN', required: true, max: 300 },
        { name: 'user_filter', type: 'text', label: 'User filter', default: '(sAMAccountName={username})', pattern: '\\{username\\}', max: 300 },
        { name: 'group_attribute', type: 'text', label: 'Group attribute', default: 'memberOf', max: 64 },
        { name: 'nested_groups', type: 'bool', label: 'Resolve nested AD groups', default: false },
        { name: 'tls_verify', type: 'bool', label: 'Verify the server certificate', default: true },
        { name: 'ca_pem', type: 'textarea', label: 'CA certificate (PEM, optional)', max: 20000 },
        { name: 'timeout_ms', type: 'int', label: 'Timeout (ms)', min: 500, max: 30000, default: 5000 },
        ENABLED, DESCRIPTION],
    },
    radius_profiles: {
      table: 'radius_profiles', label: 'Authorization profiles (RADIUS)', singular: 'authorization profile', listColumns: ['name', 'vendor', 'decision', 'attributes'],
      fields: [NAME, { name: 'vendor', type: 'enum', label: 'Vendor', options: [...vendors(), 'network-access'], default: 'generic' },
        { name: 'decision', type: 'enum', label: 'Access', options: ['accept', 'reject'], default: 'accept' },
        { name: 'attributes', type: 'attributes', label: 'Reply attributes' }, DESCRIPTION],
    },
    shell_profiles: {
      table: 'shell_profiles', label: 'Shell profiles (TACACS+)', singular: 'shell profile', listColumns: ['name', 'vendor', 'decision', 'default_priv', 'max_priv'],
      fields: [NAME, { name: 'vendor', type: 'enum', label: 'Vendor', options: [...vendors(), 'network-access'], default: 'generic' },
        { name: 'decision', type: 'enum', label: 'Access', options: ['accept', 'reject'], default: 'accept' },
        { name: 'default_priv', type: 'int', label: 'Default privilege', min: 0, max: 15, default: 1 },
        { name: 'max_priv', type: 'int', label: 'Maximum privilege (enable)', min: 0, max: 15, default: 15 },
        { name: 'attributes', type: 'attributes', label: 'AV pairs', optionalFlag: true }, DESCRIPTION],
    },
    command_sets: {
      table: 'command_sets', label: 'Command sets (TACACS+)', singular: 'command set', listColumns: ['name', 'default_action', 'rules'],
      fields: [NAME, { name: 'default_action', type: 'enum', label: 'If no rule matches', options: ['deny', 'permit'], default: 'deny' },
        { name: 'rules', type: 'command-rules', label: 'Rules (top-down, first match)' }, DESCRIPTION],
    },
    policy_sets: {
      table: 'policy_sets', label: 'Policy sets', singular: 'policy set', listColumns: ['position', 'name', 'conditions', 'identity_sources', 'enabled'],
      fields: [NAME, { name: 'position', type: 'int', label: 'Order', min: 0, max: 100000, default: 100 },
        { name: 'conditions', type: 'conditions', label: 'Applies when' },
        { name: 'identity_sources', type: 'list', label: 'Identity sources (in order)', default: ['internal'], optionsFrom: 'identity_sources' },
        { name: 'unknown_endpoint', type: 'enum', label: 'MAB: unknown endpoint', options: ['reject', 'continue'], default: 'reject' },
        ENABLED, DESCRIPTION],
    },
    policy_rules: {
      table: 'policy_rules', label: 'Authorization rules', singular: 'authorization rule', listColumns: ['position', 'name', 'conditions', 'hits', 'enabled'],
      fields: [{ name: 'policy_set_id', type: 'ref', label: 'Policy set', ref: 'policy_sets', required: true }, NAME,
        { name: 'position', type: 'int', label: 'Order', min: 0, max: 100000, default: 100 },
        { name: 'conditions', type: 'conditions', label: 'If' },
        { name: 'radius_profile_id', type: 'ref', label: 'RADIUS result', ref: 'radius_profiles' },
        { name: 'shell_profile_id', type: 'ref', label: 'TACACS+ shell profile', ref: 'shell_profiles' },
        { name: 'command_set_id', type: 'ref', label: 'TACACS+ command set', ref: 'command_sets' },
        ENABLED, DESCRIPTION],
    },
  };
}
