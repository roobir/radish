// What an agent needs to know per platform to log in and stay read-only: how to connect, and the
// commands that only read. Shown in the briefing next to each device the policy opens to it.
// `radius` adds request attributes the platform sends (Linux PAM sends the service as
// NAS-Identifier), so the briefing's dry run matches the rules a real login would.
// size-exception: one declarative table for every platform; splitting it would scatter it.

const SSH_GUI = 'SSH (22) or the web GUI (HTTPS 443) on the management address';

export const HINTS = {
  'f5-bigip': { connect: SSH_GUI, read: ['tmsh show sys version', 'tmsh list ltm virtual', 'tmsh show ltm pool members', 'iControl REST: GET /mgmt/tm/ltm/virtual'] },
  'paloalto-panos': { connect: SSH_GUI, read: ['show system info', 'show session info', 'show running security-policy', 'XML API: type=op, show commands only'] },
  'paloalto-panorama': { connect: SSH_GUI, read: ['show system info', 'show devices connected', 'show config running'] },
  'checkpoint-gaia': { connect: SSH_GUI + ' (Gaia clish)', read: ['show version all', 'show configuration', 'cphaprob state (expert mode needs write access)'] },
  'checkpoint-sms': { connect: 'SmartConsole or the Management API (HTTPS 443, /web_api)', read: ['Management API: show-* calls only', 'never publish or install-policy'] },
  'fortinet-fortigate': { connect: SSH_GUI, read: ['get system status', 'show firewall policy', 'diagnose sys session stat'] },
  opnsense: { connect: 'Web GUI (HTTPS 443)', read: ['Dashboard and Firewall › Diagnostics pages', 'API: GET calls only'] },
  'cisco-ios': { connect: 'SSH (22)', read: ['show version', 'show running-config', 'show ip interface brief'] },
  'cisco-nxos': { connect: 'SSH (22)', read: ['show version', 'show running-config', 'show interface brief'] },
  'cisco-asa': { connect: 'SSH (22) or ASDM (HTTPS)', read: ['show version', 'show running-config', 'show conn count'] },
  'juniper-junos': { connect: 'SSH (22)', read: ['show version', 'show configuration | display set', 'show interfaces terse'] },
  'arista-eos': { connect: 'SSH (22) or eAPI (HTTPS)', read: ['show version', 'show running-config', 'show interfaces status'] },
  'proxmox-ve': { connect: 'Web GUI or API (HTTPS 8006), realm Radish (RADIUS)', read: ['API: GET /api2/json/cluster/resources', 'pvesh get /nodes'] },
  'labber-pve': { connect: 'Web GUI (HTTPS) with RADIUS sign-in', read: ['Labs and Runbooks pages; do not start, stop or delete labs unless asked'] },
  'linux-rhel': { connect: 'SSH (22)', radius: { 'NAS-Identifier': 'sshd' }, read: ['uptime', 'systemctl status <unit>', 'journalctl -u <unit> --since -1h', 'no sudo unless your access is read-write'] },
  linux: { connect: 'SSH (22)', radius: { 'NAS-Identifier': 'sshd' }, read: ['uptime', 'systemctl status <unit>', 'journalctl -u <unit> --since -1h', 'no sudo unless your access is read-write'] },
  generic: { connect: 'SSH (22) or the web GUI', read: ['show / get / list commands only'] },
};

export const hintsFor = (vendor) => HINTS[vendor] ?? HINTS.generic;
