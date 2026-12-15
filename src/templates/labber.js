// labber-pve, the Proxmox lab builder. Its dashboard sign-in asks Radish first (Settings ›
// Authentication) and takes the role from the Class attribute of the accepting profile:
// labber-admin, labber-operator or labber-readonly. An accept without one of those is refused
// by labber, so the Default rule's deny and a missing role both keep people out.

const role = (label, value, description) => ({ name: `labber-pve ${label} (Class ${value})`, attributes: [{ name: 'Class', value }], description });

export default {
  key: 'labber-pve',
  label: 'labber-pve',
  category: 'Lab tooling',
  protocols: ['RADIUS'],
  notes: 'The role comes from Class: labber-admin, labber-operator or labber-readonly. Local labber accounts can stay as a fallback.',
  radiusProfiles: [
    role('admin', 'labber-admin', 'Settings, templates, authentication, user roles and removing users, plus everything an operator does'),
    role('operator', 'labber-operator', 'Build, power, deploy and delete labs, checkpoints, runbooks, the Store; add operator and read-only users'),
    role('read-only', 'labber-readonly', 'View labs, topology and runs; open consoles and appliance web UIs'),
  ],
  shellProfiles: [],
  commandSets: [],
  snippet: ({ server, authPort, secret }) => ({
    radius: `labber-pve › settings › Authentication (admin account):
  sign in through RADIUS:    on
  RADIUS servers:            ${server}:${authPort}
  Shared secret:             ${secret}
  Timeout per try:           3
  NAS-Identifier:            labber-pve
  Role attribute:            Class
  Value for admin:           labber-admin
  Value for operator:        labber-operator
  Value for read-only:       labber-readonly
  Local account fallback:    only if no Radish server answers   (or "if Radish rejects", or never)
Then "Test a sign-in" with a Radish user before you log out.`,
    tacacs: '',
  }),
  guide: {
    summary: 'labber-pve dashboard sign-ins are checked by Radish, and the accepting profile decides whether the person is an admin, operator or read-only.',
    prerequisites: ['labber-pve with roles (Settings › Authentication present).', 'Radish reachable from the labber pod or host (UDP 1812); the device address is the address labber sends from.', 'Keep at least one local labber admin as break-glass.'],
    steps: [
      { title: 'Add labber as a device', text: 'Network devices › New: the address labber sends from (the k3s node IPs or the pod CIDR when it runs in k3s), device type labber-pve, a shared secret.' },
      { title: 'Create groups', text: 'For example labber-admins (at most a few), labber-operators and labber-readonly, as internal groups or AD/LDAP groups.' },
      { title: 'Add a policy set', text: 'Condition device.vendor = labber-pve. One rule per group returning the matching labber-pve profile (admin, operator, read-only); Default denies everyone else.' },
      { title: 'Turn it on in labber', text: 'Fill in Settings › Authentication as below, save, and test a sign-in for each role.', code: 'radius' },
    ],
    verify: ['The labber header shows "name · role" after signing in.', 'Live logs shows Pass with the labber-pve profile; a user in no labber group shows Fail.'],
    gotchas: [
      'A user that is also a local labber account: Radish is asked first and its role wins; the local password is only used as the fallback setting allows.',
      'RADIUS roles last for the labber session (up to 12 hours); a role change in Radish applies at the next sign-in.',
      'labber refuses replies without Message-Authenticator (Blast-RADIUS); Radish always sends it.',
    ],
  },
};
