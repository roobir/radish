// Resource definitions shared by the API (validation, storage) and the GUI (forms, tables).
// Each field: {name, type, label, ...}. Types: text, textarea, int, bool, enum, address, mac,
// secret (encrypted, write-only), password (hashed, write-only), list, conditions,
// attributes, command-rules, ref (id of another resource), sources (IPs/CIDRs).
// `scope` keeps two resources on one table apart: Internal users and Internal agents are both
// rows of users, told apart by users.kind (crud.js filters and sets it).
import { vendorKeys, appKeys } from '../templates/index.js';

const NAME = { name: 'name', type: 'text', label: 'Name', required: true, max: 80, pattern: '^[^<>]{1,80}$' };
const DESCRIPTION = { name: 'description', type: 'textarea', label: 'Description', max: 500 };
const ENABLED = { name: 'enabled', type: 'bool', label: 'Enabled', default: true };
const vendors = () => [...vendorKeys()];
const CLIENT_ID = '^[A-Za-z0-9._~-]{3,64}$';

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
      table: 'users', scope: { column: 'kind', value: 'person' }, label: 'Internal users', singular: 'internal user', listColumns: ['username', 'groups', 'enabled', 'last_auth_at', 'locked_until'],
      columnLabels: { last_auth_at: 'Last device login', locked_until: 'Locked until' },
      help: 'Accounts for logins to network devices (RADIUS / TACACS+ / 802.1X). GUI administrators are separate: Administration > Administrators.',
      fields: [
        { name: 'username', type: 'text', label: 'User name', required: true, max: 64, pattern: '^[A-Za-z0-9._@\\\\-]{1,64}$' },
        { name: 'uuid', type: 'readonly', label: 'User ID', help: 'Stable identifier, set by Radish and never changed, also when the user name changes.' },
        { name: 'password', type: 'password', column: 'password_hash', label: 'Password', min: 8, requiredOnCreate: true },
        { name: 'enable_password', type: 'password', column: 'enable_hash', label: 'Enable password (TACACS+)', min: 8, help: 'Empty = the login password also works for enable' },
        { name: 'groups', type: 'list', label: 'Identity groups', optionsFrom: 'user_groups' },
        { name: 'allow_peap', type: 'bool', label: 'Allow PEAP-MSCHAPv2 (stores an encrypted NT hash)', default: false },
        { name: 'expires_at', type: 'text', label: 'Expires (YYYY-MM-DD, empty = never)', pattern: '^(\\d{4}-\\d{2}-\\d{2})?$' },
        { name: 'display_name', type: 'text', label: 'Display name', max: 128, pattern: '^[^\\x00-\\x1f]*$' },
        { name: 'email', type: 'text', label: 'Email', max: 254, pattern: '^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$' },
        { name: 'unlock', type: 'unlock', label: 'Clear lockout (after repeated wrong passwords)' },
        ENABLED, DESCRIPTION],
    },
    agents: {
      table: 'users', scope: { column: 'kind', value: 'agent' }, label: 'Internal agents', singular: 'internal agent',
      listColumns: ['username', 'groups', 'allowed_sources', 'enabled', 'last_auth_at', 'expires_at'],
      columnLabels: { last_auth_at: 'Last device login', expires_at: 'Expires', allowed_sources: 'Allowed sources' },
      help: 'Automation agents (for example vibe-agent). Radish generates their device password and API token and shows them once. Groups decide what they reach; their briefing (API and MCP) tells them what that is and how to connect. Agents never sign in to the GUI or to applications in a browser.',
      fields: [
        { name: 'username', type: 'text', label: 'Agent name', required: true, max: 64, pattern: '^[A-Za-z0-9._@\\-]{1,64}$', help: 'The user name it logs in to devices with, e.g. vibe-agent' },
        { name: 'uuid', type: 'readonly', label: 'Agent ID', help: 'Stable identifier (the sub of its access tokens)' },
        { name: 'groups', type: 'list', label: 'Identity groups', optionsFrom: 'user_groups', default: ['agents-readonly'], help: 'agents-readonly (the default) keeps it read-only wherever the policy has an agent rule' },
        { name: 'allowed_sources', type: 'sources', label: 'Allowed sources (IP or CIDR, required)', required: true, help: 'Where the agent runs. Device logins, the API, MCP and tokens from anywhere else are refused.' },
        { name: 'expires_at', type: 'text', label: 'Expires (YYYY-MM-DD, empty = never)', pattern: '^(\\d{4}-\\d{2}-\\d{2})?$' },
        { name: 'unlock', type: 'unlock', label: 'Clear lockout (after repeated wrong passwords)' },
        ENABLED, DESCRIPTION],
    },
    endpoints: {
      table: 'endpoints', label: 'Endpoints (MAB)', singular: 'endpoint', listColumns: ['mac', 'group_name', 'enabled', 'last_seen_at'],
      fields: [{ name: 'mac', type: 'mac', label: 'MAC address', required: true },
        { name: 'group_name', type: 'text', label: 'Endpoint group', max: 80, optionsFrom: 'endpoint_groups' }, ENABLED, DESCRIPTION],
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
        { name: 'attributes', type: 'attributes', label: 'Reply attributes' }, { name: 'read_only', type: 'bool', label: 'Read-only (shown to agents in their briefing)', default: false }, DESCRIPTION],
    },
    shell_profiles: {
      table: 'shell_profiles', label: 'Shell profiles (TACACS+)', singular: 'shell profile', listColumns: ['name', 'vendor', 'decision', 'default_priv', 'max_priv'],
      fields: [NAME, { name: 'vendor', type: 'enum', label: 'Vendor', options: [...vendors(), 'network-access'], default: 'generic' },
        { name: 'decision', type: 'enum', label: 'Access', options: ['accept', 'reject'], default: 'accept' },
        { name: 'default_priv', type: 'int', label: 'Default privilege', min: 0, max: 15, default: 1 },
        { name: 'max_priv', type: 'int', label: 'Maximum privilege (enable)', min: 0, max: 15, default: 15 },
        { name: 'attributes', type: 'attributes', label: 'AV pairs', optionalFlag: true }, { name: 'read_only', type: 'bool', label: 'Read-only (shown to agents in their briefing)', default: false }, DESCRIPTION],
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
        { name: 'oidc_profile_id', type: 'ref', label: 'OIDC result (applications)', ref: 'oidc_profiles' },
        ENABLED, DESCRIPTION],
    },
    oidc_profiles: {
      table: 'oidc_profiles', label: 'App profiles (OIDC)', singular: 'OIDC result', listColumns: ['name', 'vendor', 'decision', 'roles'],
      help: 'What an authorization rule returns to an application: access or not, and the roles claim the app maps to its own roles (Jenkins groups, Forgejo admin group, ...).',
      fields: [NAME, { name: 'vendor', type: 'enum', label: 'Application type', options: appKeys(), default: 'generic-oidc' },
        { name: 'decision', type: 'enum', label: 'Access', options: ['accept', 'reject'], default: 'accept' },
        { name: 'roles', type: 'list', label: 'Roles claim values', help: 'Sent in the roles claim, e.g. jenkins-admin' }, { name: 'read_only', type: 'bool', label: 'Read-only (shown to agents in their briefing)', default: false }, DESCRIPTION],
    },
    oidc_clients: {
      table: 'oidc_clients', label: 'Applications (OIDC)', singular: 'application', listColumns: ['name', 'client_id', 'app_type', 'redirect_uris', 'enabled'],
      help: 'Web applications that sign in with Radish over OpenID Connect. Each one is a "device" for policy: device.name is its name, device.vendor its type.',
      fields: [NAME,
        { name: 'client_id', type: 'text', label: 'Client ID', required: true, max: 64, pattern: CLIENT_ID, help: '3-64 letters, digits, . _ ~ -; the app is configured with the same value' },
        { name: 'app_type', type: 'enum', label: 'Application type', options: appKeys(), default: 'generic-oidc' },
        { name: 'secret', type: 'secret-status', column: 'secret_hash', label: 'Client secret', help: 'Generated by Radish and shown once: use "New secret" on the list. Stored only as a hash.' },
        { name: 'redirect_uris', type: 'urls', label: 'Redirect URIs (exact match)', required: true, help: 'For example https://jenkins.example.com/securityRealm/finishLogin' },
        { name: 'post_logout_redirect_uris', type: 'urls', label: 'Post-logout redirect URIs', help: 'Where the app may send people after signing out of Radish' },
        { name: 'public_client', type: 'bool', label: 'Public client (no secret: browser or mobile app, PKCE enforced)', default: false },
        { name: 'require_pkce', type: 'bool', label: 'Require PKCE (S256)', default: true, help: 'Untick only for a confidential app that cannot send PKCE' },
        { name: 'groups_filter', type: 'text', label: 'Groups claim filter (regex, empty = all)', max: 200, regex: true, help: 'Only matching directory groups go into the groups claim, e.g. ^(jenkins|ci)-' },
        { name: 'access_token_minutes', type: 'int', label: 'Access and ID token lifetime (minutes)', min: 1, max: 60, default: 10 },
        { name: 'refresh_hours', type: 'int', label: 'Refresh token lifetime (hours, 0 = none)', min: 0, max: 720, default: 12, help: 'Each refresh re-checks the user and the policy' },
        { name: 'accept_agent_tokens', type: 'bool', label: 'Accept agent tokens (OIDC client credentials for internal agents)', default: false, help: 'Agents allowed by the policy can get short access tokens for this app; the app must accept them' },
        ENABLED, DESCRIPTION],
    },
  };
}
