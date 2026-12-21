// Work Centers › Device types › Policy: the suggested policy set for each platform, one rule per
// group returning that platform's profiles (by name, from the same template). Group names match
// the sample plans (seed-plans.js) so the two never disagree; admins can rename them (for
// example to AD group names) before creating the set. A Default rule (DenyAccess) is added by
// seed.js addPlan, like every other set.
// size-exception: one declarative table for every platform; splitting it would scatter it.

export const GROUP_DESCRIPTIONS = {
  'netsec-admins': ['user', 'Full administrators on network security devices'],
  'netsec-readonly': ['user', 'Read-only operators'],
  'waf-admins': ['user', 'F5 Advanced WAF / ASM policy administrators'],
  'server-admins': ['user', 'Linux and Proxmox administrators (sudo, PVEAdmin)'],
  'server-readonly': ['user', 'Linux and Proxmox read-only (SSH without sudo, PVEAuditor)'],
  'labber-admins': ['user', 'labber-pve admins: settings, templates, user roles'],
  'labber-operators': ['user', 'labber-pve operators: build and run labs'],
  'labber-readonly': ['user', 'labber-pve read-only: view labs, open consoles'],
  'jenkins-admins': ['user', 'Jenkins administrators (role jenkins-admin)'],
  'jenkins-developers': ['user', 'Jenkins developers: read, build, cancel (role jenkins-developer)'],
  'jenkins-viewers': ['user', 'Jenkins read-only (role jenkins-viewer)'],
  'forgejo-admins': ['user', 'Forgejo site administrators (role forgejo-admin)'],
  'forgejo-users': ['user', 'Forgejo users (role forgejo-user)'],
  'swimlane-users': ['user', 'Engineers who may use the Swimlane board (role swimlane-user)'],
  'corp-users': ['user', '802.1X corporate users'],
  printers: ['endpoint', 'MAB printers and IoT'],
};

const rule = (name, group, radius, shell, commands) => ({ name, group, radius, shell, commands });
// Linux: admins pass SSH and sudo; read-only users only match for SSH (pam_radius sends the PAM
// service as NAS-Identifier), so their sudo falls to Default and is refused. `also` adds
// conditions to the group match (seed.js).
const LINUX_RULES = [
  rule('Admins', 'server-admins', 'Linux admin (SSH + sudo)', 'Linux login (accept)'),
  { ...rule('Read-only', 'server-readonly', 'Linux read-only (SSH, no sudo)'), also: [['radius.NAS-Identifier', 'equals', 'sshd']] },
];

export const POLICIES = {
  'f5-bigip': { name: 'F5 Device Admin', rules: [
    rule('WAF admins', 'waf-admins', 'F5 WAF Application Security Administrator', 'F5 TACACS WAF Application Security Administrator'),
    rule('NetSec admins', 'netsec-admins', 'F5 Administrator', 'F5 TACACS Administrator'),
    rule('Read-only', 'netsec-readonly', 'F5 Auditor (read-only)', 'F5 TACACS Auditor (read-only)')] },
  'paloalto-panos': { name: 'Palo Alto Device Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'PAN-OS Superuser', 'PAN-OS TACACS Superuser'),
    rule('Read-only', 'netsec-readonly', 'PAN-OS Superreader (read-only)', 'PAN-OS TACACS Superreader')] },
  'paloalto-panorama': { name: 'Panorama Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'Panorama Superuser', 'Panorama TACACS Superuser'),
    rule('Read-only', 'netsec-readonly', 'Panorama Superreader (read-only)', 'Panorama TACACS Superreader')] },
  'checkpoint-gaia': { name: 'Check Point Gaia Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'Gaia Admin (adminRole, expert)', 'Gaia TACACS Admin (TACP-15)'),
    rule('Read-only', 'netsec-readonly', 'Gaia Monitor (monitorRole)', 'Gaia TACACS Monitor (TACP-0)')] },
  'checkpoint-sms': { name: 'Check Point SmartConsole Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'SmartConsole admin (accept)')] },
  'fortinet-fortigate': { name: 'FortiGate Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'FortiGate super_admin', 'FortiGate TACACS super_admin'),
    rule('Read-only', 'netsec-readonly', 'FortiGate read-only (radish_readonly)', 'FortiGate TACACS read-only (radish_readonly)')] },
  opnsense: { name: 'OPNsense Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'OPNsense admins (Class CN=admins)'),
    rule('Read-only', 'netsec-readonly', 'OPNsense read-only (Class CN=radish-readonly)')] },
  'cisco-ios': { name: 'Cisco IOS Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'Cisco IOS Admin (priv 15)', 'Cisco IOS Admin (priv 15)', 'Permit all commands'),
    rule('Read-only', 'netsec-readonly', 'Cisco IOS Read-only (priv 1)', 'Cisco IOS Helpdesk (priv 15, show only)', 'Show and ping only')] },
  'cisco-nxos': { name: 'Cisco NX-OS Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'NX-OS network-admin', 'NX-OS network-admin'),
    rule('Read-only', 'netsec-readonly', 'NX-OS network-operator', 'NX-OS network-operator')] },
  'cisco-asa': { name: 'Cisco ASA Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'ASA Admin (priv 15)', 'ASA Admin (priv 15)'),
    rule('Read-only', 'netsec-readonly', 'ASA Read-only (priv 5)')] },
  'juniper-junos': { name: 'Junos Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'Junos super-user (template SU)', 'Junos TACACS super-user'),
    rule('Read-only', 'netsec-readonly', 'Junos read-only (template RO)')] },
  'arista-eos': { name: 'Arista EOS Admin', rules: [
    rule('NetSec admins', 'netsec-admins', 'Arista Admin (priv 15)', 'Arista Admin (priv 15)')] },
  'proxmox-ve': { name: 'Proxmox VE logins', rules: [
    rule('Admins', 'server-admins', 'Proxmox admin (PVEAdmin)'),
    rule('Read-only', 'server-readonly', 'Proxmox read-only (PVEAuditor)')] },
  'labber-pve': { name: 'labber-pve sign-in', rules: [
    rule('Admins', 'labber-admins', 'labber-pve admin (Class labber-admin)'),
    rule('Operators', 'labber-operators', 'labber-pve operator (Class labber-operator)'),
    rule('Read-only', 'labber-readonly', 'labber-pve read-only (Class labber-readonly)')] },
  'linux-rhel': { name: 'RHEL server logins', rules: LINUX_RULES },
  linux: { name: 'Debian / Ubuntu server logins', rules: LINUX_RULES },
  jenkins: { name: 'Jenkins sign-in', app: true, rules: [
    { name: 'Admins', group: 'jenkins-admins', oidc: 'Jenkins admin' },
    { name: 'Developers', group: 'jenkins-developers', oidc: 'Jenkins developer' },
    { name: 'Viewers', group: 'jenkins-viewers', oidc: 'Jenkins viewer' }] },
  forgejo: { name: 'Forgejo sign-in', app: true, rules: [
    { name: 'Admins', group: 'forgejo-admins', oidc: 'Forgejo admin' },
    { name: 'Users', group: 'forgejo-users', oidc: 'Forgejo user' }] },
  swimlane: { name: 'Swimlane sign-in', app: true, rules: [
    { name: 'Engineers', group: 'swimlane-users', oidc: 'Swimlane user' }] },
  'network-access': { name: 'Network Access', service: 'network-access', rules: [
    { name: 'Printers (MAB)', when: [['endpoint.group', 'equals', 'printers']], radius: 'VLAN 99 (quarantine)' },
    rule('Corporate users', 'corp-users', 'VLAN 10 (corporate)')] },
};

// The suggestion as a seed.js plan, with groups renamed as the admin asked ({ from: to }) and the
// set named `name`. Device admin sets match this platform's devices; Network Access matches the
// service instead, since 802.1X / MAB comes from any switch or WLC.
export function policyPlan(key, { name, groups = {} } = {}) {
  const policy = POLICIES[key];
  if (!policy) return null;
  const rename = (group) => String(groups[group] ?? group).trim() || group;
  // Applications match the OIDC protocol and their type; devices their vendor and device admin.
  const when = policy.app ? [['request.protocol', 'equals', 'oidc'], ['device.vendor', 'equals', key]]
    : policy.service ? [['request.service', 'equals', policy.service]] : [['device.vendor', 'equals', key], ['request.service', 'equals', 'device-admin']];
  const rules = policy.rules.map((r) => (r.group ? { ...r, group: rename(r.group) } : r));
  const used = [...new Set(policy.rules.filter((r) => r.group).map((r) => r.group))];
  return {
    groups: used.map((group) => [rename(group), ...(GROUP_DESCRIPTIONS[group] ?? ['user', ''])]),
    sets: [{ name: String(name ?? '').trim() || policy.name, when, description: `Suggested policy for ${key} (Work Centers › Device types)`, rules }],
  };
}
