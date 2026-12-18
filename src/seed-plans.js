// What each RADISH_SEED mode creates: identity groups and policy sets (in order) with their
// rules. A rule names a group and the profiles it returns by name; seed.js adds a Default rule
// returning DenyAccess to every set and a final catch-all "Default" set.
// size-exception: one declarative table of three seed plans; splitting it would scatter them.

const admin = (vendors) => [['device.vendor', 'in', vendors], ['request.service', 'equals', 'device-admin']];
const DEFAULT_SET = { name: 'Default', when: [], description: 'Anything no other set matches is denied', rules: [] };

const F5 = (readonly = true) => ({
  name: 'F5 Device Admin', when: admin('f5-bigip'), description: 'BIG-IP logins (RADIUS and TACACS+)',
  rules: [
    { name: 'WAF admins', group: 'waf-admins', radius: 'F5 WAF Application Security Administrator', shell: 'F5 TACACS WAF Application Security Administrator' },
    { name: 'NetSec admins', group: 'netsec-admins', radius: 'F5 Administrator', shell: 'F5 TACACS Administrator' },
    ...(readonly ? [{ name: 'Read-only', group: 'netsec-readonly', radius: 'F5 Auditor (read-only)', shell: 'F5 TACACS Auditor (read-only)' }] : []),
  ],
});
const PALO_ALTO = {
  name: 'Palo Alto Device Admin', when: admin('paloalto-panos'), description: 'PAN-OS firewall logins',
  rules: [
    { name: 'NetSec admins', group: 'netsec-admins', radius: 'PAN-OS Superuser', shell: 'PAN-OS TACACS Superuser' },
    { name: 'Read-only', group: 'netsec-readonly', radius: 'PAN-OS Superreader (read-only)', shell: 'PAN-OS TACACS Superreader' },
  ],
};
const PANORAMA = {
  name: 'Panorama Admin', when: admin('paloalto-panorama'), description: 'Panorama logins',
  rules: [
    { name: 'NetSec admins', group: 'netsec-admins', radius: 'Panorama Superuser', shell: 'Panorama TACACS Superuser' },
    { name: 'Read-only', group: 'netsec-readonly', radius: 'Panorama Superreader (read-only)', shell: 'Panorama TACACS Superreader' },
  ],
};
const CHECK_POINT = {
  name: 'Check Point Admin', when: admin('checkpoint-gaia, checkpoint-sms'), description: 'Gaia (gateways, SMS OS) and SmartConsole logins',
  rules: [
    { name: 'NetSec admins', group: 'netsec-admins', radius: 'Gaia Admin (adminRole, expert)', shell: 'Gaia TACACS Admin (TACP-15)' },
    { name: 'Read-only', group: 'netsec-readonly', radius: 'Gaia Monitor (monitorRole)', shell: 'Gaia TACACS Monitor (TACP-0)' },
  ],
};
const SERVERS = {
  name: 'Servers & hypervisors', when: admin('linux, linux-rhel, proxmox-ve'), description: 'Linux SSH + sudo and Proxmox GUI logins: admins and read-only (Device types › Linux / Proxmox VE)',
  rules: [
    { name: 'Proxmox admins', when: [['identity.groups', 'equals', 'server-admins'], ['device.vendor', 'equals', 'proxmox-ve']], radius: 'Proxmox admin (PVEAdmin)' },
    { name: 'Proxmox read-only', when: [['identity.groups', 'equals', 'server-readonly'], ['device.vendor', 'equals', 'proxmox-ve']], radius: 'Proxmox read-only (PVEAuditor)' },
    { name: 'Linux admins', group: 'server-admins', radius: 'Linux admin (SSH + sudo)', shell: 'Linux login (accept)' },
    { name: 'Linux read-only (SSH only)', group: 'server-readonly', also: [['radius.NAS-Identifier', 'equals', 'sshd']], radius: 'Linux read-only (SSH, no sudo)' },
    { name: 'NetSec admins', group: 'netsec-admins', radius: 'Linux admin (SSH + sudo)', shell: 'Linux login (accept)' }],
};

export const SEED_PLANS = {
  lab: {
    allProfiles: true,
    groups: [['netsec-admins', 'user', 'Full administrators on every device'], ['waf-admins', 'user', 'F5 WAF / ASM administrators'],
      ['netsec-readonly', 'user', 'Read-only operators'], ['server-admins', 'user', 'Linux and Proxmox administrators'], ['server-readonly', 'user', 'Linux and Proxmox read-only'],
      ['jenkins-admins', 'user', 'Jenkins administrators'], ['jenkins-developers', 'user', 'Jenkins developers'], ['jenkins-viewers', 'user', 'Jenkins read-only'],
      ['forgejo-admins', 'user', 'Forgejo site administrators'], ['forgejo-users', 'user', 'Forgejo users'],
      ['corp-users', 'user', '802.1X corporate users'], ['printers', 'endpoint', 'MAB printers and IoT']],
    sets: [F5(), PALO_ALTO, PANORAMA, CHECK_POINT,
      { name: 'Firewalls (FortiGate, OPNsense)', when: admin('fortinet-fortigate, opnsense'), description: 'FortiGate and OPNsense administrator logins',
        rules: [{ name: 'NetSec admins', group: 'netsec-admins', when: [['identity.groups', 'equals', 'netsec-admins'], ['device.vendor', 'equals', 'fortinet-fortigate']], radius: 'FortiGate super_admin', shell: 'FortiGate TACACS super_admin' },
          { name: 'NetSec admins (OPNsense)', when: [['identity.groups', 'equals', 'netsec-admins'], ['device.vendor', 'equals', 'opnsense']], radius: 'OPNsense admins (Class CN=admins)' },
          { name: 'Read-only (FortiGate)', when: [['identity.groups', 'equals', 'netsec-readonly'], ['device.vendor', 'equals', 'fortinet-fortigate']], radius: 'FortiGate read-only (radish_readonly)', shell: 'FortiGate TACACS read-only (radish_readonly)' }] },
      SERVERS,
      { name: 'Network Devices (Cisco, Juniper, Arista)', when: [['request.service', 'equals', 'device-admin']], description: 'Routers, switches and any other device administration',
        rules: [{ name: 'NetSec admins', group: 'netsec-admins', radius: 'Cisco IOS Admin (priv 15)', shell: 'Cisco IOS Admin (priv 15)', commands: 'Permit all commands' },
          { name: 'Read-only', group: 'netsec-readonly', radius: 'Cisco IOS Read-only (priv 1)', shell: 'Cisco IOS Helpdesk (priv 15, show only)', commands: 'Show and ping only' }] },
      { name: 'Applications (OIDC)', when: [['request.protocol', 'equals', 'oidc']], description: 'Web application sign-in over OpenID Connect: Jenkins and Forgejo (Work Centers › Applications)',
        rules: [{ name: 'Jenkins admins', when: [['identity.groups', 'equals', 'jenkins-admins'], ['device.vendor', 'equals', 'jenkins']], oidc: 'Jenkins admin' },
          { name: 'Jenkins developers', when: [['identity.groups', 'equals', 'jenkins-developers'], ['device.vendor', 'equals', 'jenkins']], oidc: 'Jenkins developer' },
          { name: 'Jenkins viewers', when: [['identity.groups', 'equals', 'jenkins-viewers'], ['device.vendor', 'equals', 'jenkins']], oidc: 'Jenkins viewer' },
          { name: 'Forgejo admins', when: [['identity.groups', 'equals', 'forgejo-admins'], ['device.vendor', 'equals', 'forgejo']], oidc: 'Forgejo admin' },
          { name: 'Forgejo users', when: [['identity.groups', 'equals', 'forgejo-users'], ['device.vendor', 'equals', 'forgejo']], oidc: 'Forgejo user' }] },
      { name: 'Network Access', when: [['request.service', 'equals', 'network-access']], description: '802.1X and MAB on switches and WLCs',
        rules: [{ name: 'Printers (MAB)', when: [['endpoint.group', 'equals', 'printers']], radius: 'VLAN 99 (quarantine)' }, { name: 'Corporate users', group: 'corp-users', radius: 'VLAN 10 (corporate)' }] },
      DEFAULT_SET],
  },
  enterprise: {
    groups: [['waf-admins', 'user', 'F5 Advanced WAF / ASM policy administrators'], ['netsec-admins', 'user', 'Network security administrators'],
      ['netsec-readonly', 'user', 'Read-only network security operators'], ['server-admins', 'user', 'RHEL and Proxmox administrators'], ['server-readonly', 'user', 'RHEL and Proxmox read-only']],
    sets: [F5(), PALO_ALTO, PANORAMA, CHECK_POINT, SERVERS, DEFAULT_SET],
  },
  'f5-waf': {
    groups: [['waf-admins', 'user', 'F5 Advanced WAF / ASM policy administrators']],
    sets: [{ name: 'F5 WAF administration', when: admin('f5-bigip'), description: 'Admin logins on F5 BIG-IP',
      rules: [{ name: 'WAF admins', group: 'waf-admins', radius: 'F5 WAF Application Security Administrator', shell: 'F5 TACACS WAF Application Security Administrator' }] }, DEFAULT_SET],
  },
};
