// Proxmox VE. PVE has no RADIUS realm: the "Linux PAM" realm (user@pam) checks passwords through
// PAM, so pam_radius in /etc/pam.d/proxmox-ve-auth sends GUI logins to Radish without touching
// SSH or the console. Permissions stay in PVE (pveum acl), so Radish only accepts or rejects.

export default {
  key: 'proxmox-ve',
  label: 'Proxmox VE',
  category: 'Hypervisor',
  protocols: ['RADIUS (via PAM)'],
  notes: 'Radish decides who may log in to the PVE GUI (realm "Linux PAM"); PVE roles and ACLs decide what they can do.',
  radiusProfiles: [{ name: 'Proxmox login (accept)', attributes: [], description: 'Accept only: PVE permissions come from pveum ACLs' }],
  shellProfiles: [],
  commandSets: [],
  snippet: ({ server, authPort, secret }) => ({
    radius: `# On every Proxmox VE node (Debian based), as root
apt install -y libpam-radius-auth
cat > /etc/pam_radius_auth.conf <<'EOF'
# server[:port]        shared-secret         timeout
${server}:${authPort}   ${secret}   5
EOF
chmod 600 /etc/pam_radius_auth.conf

# GUI logins only: put Radish first in the PVE PAM service, local passwords still work after it
sed -i '1i auth sufficient pam_radius_auth.so' /etc/pam.d/proxmox-ve-auth

# Per person (once per cluster for pveum, once per node for useradd)
useradd -M -s /usr/sbin/nologin alice
pveum user add alice@pam --comment "Radish user"
pveum acl modify / --users alice@pam --roles PVEAdmin    # or PVEAuditor, PVEVMUser, ...`,
    tacacs: '',
  }),
  guide: {
    summary: 'Proxmox VE GUI logins in the "Linux PAM standard authentication" realm are checked by Radish; what each user may do is still set with PVE roles and ACLs.',
    prerequisites: ['Proxmox VE 8 or 9, root shell on every node.', 'Radish reachable from each node (UDP 1812).', 'root@pam keeps its local password; do not remove it.'],
    steps: [
      { title: 'Add every node in Radish', text: 'Network devices → New for each node (or one entry with the node subnet as a CIDR), device type Proxmox VE.' },
      { title: 'Allow the right people', text: 'Policy set for device.vendor = proxmox-ve with a rule per group returning "Proxmox login (accept)"; Default denies everyone else.' },
      { title: 'Install pam_radius on each node', text: 'Run the block below. Only /etc/pam.d/proxmox-ve-auth changes, so SSH and the console keep their own PAM stacks.', code: 'radius' },
      { title: 'Create the PVE users and permissions', text: 'Each person needs a Linux account (no password) on every node and a PVE user user@pam with an ACL. Users and ACLs are cluster-wide; the Linux account is per node.' },
    ],
    verify: ['Log in to the PVE GUI with realm "Linux PAM standard authentication"; Live logs shows Pass for the node.', 'pveum user list shows the user; the GUI shows only what the ACL allows.'],
    gotchas: [
      'Do not edit /etc/pam.d/common-auth: that would send SSH, sudo and console logins to Radish too.',
      'A PAM user without a Linux account on that node cannot log in, even with the right password.',
      'Radish cannot assign PVE roles; use pveum acl (or groups) for that.',
    ],
  },
};
