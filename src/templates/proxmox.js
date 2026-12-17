// Proxmox VE. PVE has no RADIUS realm: the "Linux PAM" realm (user@pam) checks passwords through
// PAM, so pam_radius in /etc/pam.d/proxmox-ve-auth sends GUI logins to Radish without touching
// SSH or the console. PAM carries no role back, so the two roles live in PVE groups named like the
// Radish groups (server-admins = PVEAdmin, server-readonly = PVEAuditor). Radish decides who may
// log in at all; each person's PVE group decides what they see. Keep the two in step.

export default {
  key: 'proxmox-ve',
  label: 'Proxmox VE',
  category: 'Hypervisor',
  protocols: ['RADIUS (via PAM)'],
  notes: 'Radish decides who may log in to the PVE GUI (realm "Linux PAM"); PVE roles and ACLs decide what they can do.',
  radiusProfiles: [
    { name: 'Proxmox admin (PVEAdmin)', attributes: [], description: 'Accept: the PVE group server-admins holds PVEAdmin on /' },
    { name: 'Proxmox read-only (PVEAuditor)', attributes: [], description: 'Accept: the PVE group server-readonly holds PVEAuditor on /' },
  ],
  shellProfiles: [],
  commandSets: [],
  snippet: ({ server, authPort, secret }) => ({
    radius: `apt-get install -y libpam-radius-auth
printf '%s\\n' '${server}:${authPort}   ${secret}   5' > /etc/pam_radius_auth.conf
chmod 600 /etc/pam_radius_auth.conf
grep -q pam_radius_auth /etc/pam.d/proxmox-ve-auth || sed -i '1i auth sufficient pam_radius_auth.so client_id=proxmox-ve' /etc/pam.d/proxmox-ve-auth
pveum group add server-admins --comment "Radish group server-admins: PVEAdmin" 2>/dev/null; pveum acl modify / --groups server-admins --roles PVEAdmin
pveum group add server-readonly --comment "Radish group server-readonly: PVEAuditor" 2>/dev/null; pveum acl modify / --groups server-readonly --roles PVEAuditor`,
    tacacs: '',
  }),
  guide: {
    summary: 'Proxmox VE GUI logins (realm "Linux PAM standard authentication") are checked by Radish. Two roles: server-admins get PVEAdmin, server-readonly get PVEAuditor, through PVE groups of the same names.',
    prerequisites: ['Proxmox VE 8 or 9, root shell on every node.', 'Radish reachable from each node (UDP 1812).', 'root@pam keeps its local password; do not remove it.'],
    steps: [
      { title: 'Add every node in Radish', text: 'Network devices → New for each node (or one entry with the node subnet as a CIDR), device type Proxmox VE.' },
      { title: 'Create the policy', text: 'Policy tab → create the suggested set: "Admins" (server-admins) and "Read-only" (server-readonly) may log in; Default denies everyone else.' },
      { title: 'Install pam_radius and the PVE groups', text: 'Run the block below on every node. Only /etc/pam.d/proxmox-ve-auth changes, so SSH and the console keep their own PAM stacks. The groups and ACLs are cluster-wide; running them again on another node changes nothing.', code: 'radius' },
      { title: 'Add each person', text: 'On every node: useradd -M -s /usr/sbin/nologin alice. Once per cluster: pveum user add alice@pam --groups server-readonly (or server-admins). Put them in the same group as in Radish.' },
    ],
    verify: [
      'An admin logs in with realm "Linux PAM standard authentication" and sees every node, VM and the Datacenter settings; Live logs shows Pass with the Admins rule.',
      'A read-only user logs in and can browse but every start, stop and edit button is greyed out (PVEAuditor).',
      'pveum user list shows each person with their group.',
    ],
    gotchas: [
      'Radish cannot send PVE a role: if someone moves from read-only to admin, change both their Radish group and their PVE group (pveum user modify alice@pam --groups server-admins).',
      'Removing someone from both Radish groups locks them out, whatever their PVE group says.',
      'Do not edit /etc/pam.d/common-auth: that would send SSH, sudo and console logins to Radish too.',
      'A PAM user without a Linux account on that node cannot log in, even with the right password.',
    ],
  },
};
