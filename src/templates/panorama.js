// Palo Alto Panorama (checked against the Panorama admin guide and the PAN-OS 12.1 CLI tree).
// Panorama reads PaloAlto-Panorama-Admin-Role (3) and, for device-group and template
// administrators, PaloAlto-Panorama-Admin-Access-Domain (4); PaloAlto-Admin-Role (1) gives a
// Panorama user nothing. Dynamic roles: superuser, superreader, panorama-admin. Panorama keeps
// its own server and authentication profiles under "panorama" (the "shared" tree on Panorama is
// what it pushes to firewalls), and the PAN-OS CLI has no comment syntax.

const role = (value) => ({ name: 'PaloAlto-Panorama-Admin-Role', value });

export default {
  key: 'paloalto-panorama',
  label: 'Palo Alto Panorama',
  category: 'Firewall manager',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'Panorama uses its own attribute, PaloAlto-Panorama-Admin-Role, not the firewall one, and its own server profiles under Panorama › Server Profiles. Set the protocol to PAP.',
  radiusProfiles: [
    { name: 'Panorama Superuser', attributes: [role('superuser')] },
    { name: 'Panorama Superreader (read-only)', attributes: [role('superreader')] },
    { name: 'Panorama Admin', attributes: [role('panorama-admin')] },
    { name: 'Panorama Device-group admin (edit me)', attributes: [role('custom-dg-role'), { name: 'PaloAlto-Panorama-Admin-Access-Domain', value: 'access-domain-name' }], description: 'Custom Panorama admin role + access domain; both names must exist on Panorama' },
  ],
  shellProfiles: [
    { name: 'Panorama TACACS Superuser', default_priv: 1, max_priv: 15, attributes: [{ name: 'PaloAlto-Panorama-Admin-Role', value: 'superuser', optional: false }] },
    { name: 'Panorama TACACS Superreader', default_priv: 1, max_priv: 1, attributes: [{ name: 'PaloAlto-Panorama-Admin-Role', value: 'superreader', optional: false }] },
  ],
  commandSets: [],
  snippet: ({ server, authPort, secret, tacacsKey, tacacsPort }) => ({
    radius: `set panorama server-profile radius RADISH server radish ip-address ${server} port ${authPort} secret ${secret}
set panorama server-profile radius RADISH protocol PAP
set panorama server-profile radius RADISH timeout 5 retries 2
set panorama authentication-profile RADISH-ADMINS method radius server-profile RADISH
set panorama authentication-profile RADISH-ADMINS allow-list all
set deviceconfig system authentication-profile RADISH-ADMINS
commit`,
    tacacs: `set panorama server-profile tacplus RADISH-TAC server radish address ${server} port ${tacacsPort} secret ${tacacsKey}
set panorama server-profile tacplus RADISH-TAC protocol PAP
set panorama server-profile tacplus RADISH-TAC use-single-connection yes
set panorama authentication-profile RADISH-TAC-ADMINS method tacplus server-profile RADISH-TAC
set panorama authentication-profile RADISH-TAC-ADMINS allow-list all
set deviceconfig system authentication-profile RADISH-TAC-ADMINS
commit`,
  }),
  guide: {
    summary: 'Panorama administrators authenticate against Radish; their Panorama role (and access domain) comes from the Panorama-specific attributes.',
    prerequisites: ['Panorama 10.1 or later (checked against 11.2 and 12.1); a superuser account for the change.', 'Radish reachable from the Panorama management interface (UDP 1812, or TCP 49 for TACACS+).'],
    steps: [
      { title: 'Add Panorama in Radish', text: 'Network devices → New, device type Palo Alto Panorama, address = Panorama management IP. In an HA pair add each peer: each one sends from its own management IP.' },
      { title: 'Check the policy set', text: 'Work Centers › Device types › Palo Alto Panorama › Policy must show a set for paloalto-panorama ("Panorama Admin" in the lab and enterprise samples). If it does not, create the suggested one there; without it the request falls through to Default and is denied.' },
      { title: 'Configure Panorama (GUI)', text: 'Panorama › Server Profiles › RADIUS › Add: server = Radish, port 1812, secret, Authentication Protocol PAP (the default is CHAP, which Radish refuses). Panorama › Authentication Profile › Add: Type RADIUS, that server profile, Advanced › Allow List all, "Retrieve user group from RADIUS" off. Panorama › Setup › Management › Authentication Settings: Authentication Profile = the new one. Commit to Panorama.' },
      { title: 'Or the CLI', text: 'Type configure, paste the lines below (commands only, no comments) and commit.', code: 'radius' },
      { title: 'Test, then log in', text: 'In operational mode: test authentication authentication-profile RADISH-ADMINS username alice password. Then log in to the Panorama web UI as a user that exists only in Radish or AD.' },
    ],
    verify: ['test authentication … shows "Authentication succeeded" and the role from PaloAlto-Panorama-Admin-Role.', 'Live logs shows Pass for the Panorama device and PaloAlto-Panorama-Admin-Role in the response.', 'A device-group admin only sees their device groups.'],
    gotchas: [
      'Sending PaloAlto-Admin-Role instead of PaloAlto-Panorama-Admin-Role gives the user no Panorama role: authentication passes but the login fails.',
      'Use the Panorama tab (Panorama › Server Profiles), not Device › Server Profiles with the template selector: that one is pushed to firewalls and does not affect Panorama logins.',
      'Protocol PAP. With CHAP Live logs shows "CHAP is not supported"; with PEAP-MSCHAPv2 Panorama also needs a certificate profile and the user needs "Allow PEAP-MSCHAPv2".',
      'No entry in Live logs at all means Panorama never reached Radish, or reached it from an address that is not a Radish device: check the management IP, service route and UDP 1812 on the path.',
      '"Unknown command" while pasting means a comment or GUI-only line was pasted; the CLI block has commands only.',
      'Custom role and access-domain names must exist on Panorama before the first login.',
    ],
  },
};
