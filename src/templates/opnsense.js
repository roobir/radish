// OPNsense firewall web GUI / SSH logins. OPNsense's RADIUS server type can synchronize groups
// from the RADIUS Class attribute; the value must look like an LDAP DN, "CN=<group>", because it
// shares code with LDAP group sync. Local groups with the same names carry the privileges.

export default {
  key: 'opnsense',
  label: 'OPNsense',
  category: 'Firewall',
  protocols: ['RADIUS'],
  notes: 'Groups come from the Class attribute as CN=<group>; the group must exist on OPNsense with its privileges.',
  radiusProfiles: [
    { name: 'OPNsense admins (Class CN=admins)', attributes: [{ name: 'Class', value: 'CN=admins' }] },
    { name: 'OPNsense read-only (Class CN=radish-readonly)', attributes: [{ name: 'Class', value: 'CN=radish-readonly' }], description: 'Create group radish-readonly with read-only privileges on OPNsense' },
  ],
  shellProfiles: [],
  commandSets: [],
  snippet: ({ server, authPort, secret }) => ({
    radius: `OPNsense GUI steps:
1. System › Access › Servers › Add
   Descriptive name: Radish     Type: RADIUS
   Hostname or IP: ${server}    Shared secret: ${secret}
   Services offered: Authentication (and Accounting)   Authentication port: ${authPort}
   Authentication timeout: 5    Synchronize groups: checked
2. System › Access › Groups: keep "admins"; add "radish-readonly" with the read-only pages you want
3. System › Access › Tester: pick Radish, test a user, check the reported groups
4. System › Settings › Administration › Authentication: Server = Radish, Local Database
   (keep Local Database so the local root still works)`,
    tacacs: '',
  }),
  guide: {
    summary: 'OPNsense web GUI logins authenticate against Radish, and group membership (admins or a read-only group) comes from the Class attribute.',
    prerequisites: ['OPNsense 24.x or later.', 'Radish reachable from the firewall (the source address is the interface facing Radish).'],
    steps: [
      { title: 'Add OPNsense in Radish', text: 'Network devices → New, device type OPNsense, address = the interface IP facing Radish.' },
      { title: 'Map groups', text: 'Return "OPNsense admins" (Class CN=admins) or the read-only profile from your policy set.' },
      { title: 'Configure OPNsense', text: 'Follow the GUI steps below. Use the Tester before switching the GUI to Radish.', code: 'radius' },
    ],
    verify: ['System › Access › Tester shows the user authenticated and the group from Radish.', 'Live logs shows Class = CN=admins in the response.'],
    gotchas: [
      'The Class value must be "CN=<group>"; a bare group name is ignored.',
      'Keep Local Database as a second authentication server so root still works if Radish is down.',
      'If your OPNsense version does not create remote users automatically, create the user name under System › Access › Users without a password.',
    ],
  },
};
