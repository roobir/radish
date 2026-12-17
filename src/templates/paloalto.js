// Palo Alto Networks PAN-OS firewalls (checked against the PAN-OS 11.x / 12.x admin guides).
// RADIUS vendor 25461: PaloAlto-Admin-Role (1) and PaloAlto-Admin-Access-Domain (2) on the
// firewall. TACACS+ uses the same names as AV pairs (the device asks with service=PaloAlto,
// protocol=firewall). Dynamic role names are lower case: superuser, superreader, deviceadmin,
// devicereader. Panorama is in panorama.js. PAN-OS CLI has no comment syntax, so the paste
// blocks hold commands only; notes live in the guide.

const role = (value) => ({ name: 'PaloAlto-Admin-Role', value });

export default {
  key: 'paloalto-panos',
  label: 'Palo Alto PAN-OS firewall',
  category: 'Firewall',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'The admin role comes from PaloAlto-Admin-Role, so no local administrator account is needed for RADIUS users. Set the server profile protocol to PAP: the PAN-OS default (CHAP or PEAP-MSCHAPv2) does not work with Radish.',
  radiusProfiles: [
    { name: 'PAN-OS Superuser', attributes: [role('superuser')] },
    { name: 'PAN-OS Superreader (read-only)', attributes: [role('superreader')] },
    { name: 'PAN-OS Device admin', attributes: [role('deviceadmin')] },
    { name: 'PAN-OS Custom role (edit me)', attributes: [role('custom-role-name')], description: 'Set the value to an Admin Role profile name that exists on the firewall' },
  ],
  shellProfiles: [
    { name: 'PAN-OS TACACS Superuser', default_priv: 1, max_priv: 15, attributes: [{ name: 'PaloAlto-Admin-Role', value: 'superuser', optional: false }] },
    { name: 'PAN-OS TACACS Superreader', default_priv: 1, max_priv: 1, attributes: [{ name: 'PaloAlto-Admin-Role', value: 'superreader', optional: false }] },
  ],
  commandSets: [],
  snippet: ({ server, authPort, secret, tacacsKey, tacacsPort }) => ({
    radius: `set shared server-profile radius RADISH server radish ip-address ${server} port ${authPort} secret ${secret}
set shared server-profile radius RADISH protocol PAP
set shared server-profile radius RADISH timeout 5 retries 2
set shared authentication-profile RADISH-ADMINS method radius server-profile RADISH
set shared authentication-profile RADISH-ADMINS allow-list all
set deviceconfig system authentication-profile RADISH-ADMINS
commit`,
    tacacs: `set shared server-profile tacplus RADISH-TAC server radish address ${server} port ${tacacsPort} secret ${tacacsKey}
set shared server-profile tacplus RADISH-TAC protocol PAP
set shared server-profile tacplus RADISH-TAC use-single-connection yes
set shared authentication-profile RADISH-TAC-ADMINS method tacplus server-profile RADISH-TAC
set shared authentication-profile RADISH-TAC-ADMINS allow-list all
set deviceconfig system authentication-profile RADISH-TAC-ADMINS
commit`,
  }),
  guide: {
    summary: 'Firewall administrators log in with their Radish (or AD) password and get the admin role Radish returns in PaloAlto-Admin-Role.',
    prerequisites: [
      'PAN-OS 10.1 or later (checked against 11.2 and 12.1); commit rights.',
      'Radish reachable from the management interface (or set a service route for RADIUS/TACACS+ under Device › Setup › Services).',
      'Your local admin account keeps working: the authentication profile only applies to users without a local account.',
    ],
    steps: [
      { title: 'Add the firewall in Radish', text: 'Network devices → New, device type Palo Alto PAN-OS firewall, address = the management IP (or the service-route source), and a shared secret. Each HA peer is its own device.' },
      { title: 'Map groups to roles', text: 'Policy sets → Palo Alto Device Admin. Use PAN-OS Superuser for full admins, Superreader for read-only, or edit "PAN-OS Custom role" to name an Admin Role profile from the firewall.' },
      { title: 'Configure the firewall', text: 'Type configure, paste the lines below and commit. In the GUI: Device › Server Profiles › RADIUS (Authentication Protocol PAP), Device › Authentication Profile (Type RADIUS, Allow List all, leave "Retrieve user group" off), then Device › Setup › Management › Authentication Settings.', code: 'radius' },
      { title: 'Test from the CLI', text: 'In operational mode: test authentication authentication-profile RADISH-ADMINS username alice password (PAN-OS prompts for the password). It shows the role attribute Radish returned.' },
      { title: 'Log in', text: 'Log in with a user that exists only in Radish or AD. PAN-OS creates the admin on the fly with the role from Radish.' },
    ],
    verify: [
      'test authentication authentication-profile RADISH-ADMINS username <user> password: "Authentication succeeded" and the role.',
      'Live logs shows Pass with the PaloAlto-Admin-Role value in the response.',
      'Monitor › Logs › System on the firewall shows "authenticated for user" with the RADIUS profile.',
      'A read-only user cannot commit.',
    ],
    gotchas: [
      'Protocol must be PAP. The GUI defaults to CHAP (or PEAP-MSCHAPv2 on newer versions); Radish refuses CHAP because it never stores clear-text passwords, and the live log says so.',
      'Do not paste comment lines: the PAN-OS CLI has no comment syntax and reports "Unknown command".',
      'Predefined role names are lower case: superuser, superreader, deviceadmin, devicereader.',
      'A custom role name must match an Admin Role profile on the firewall exactly, or the login fails after authentication.',
      'Multi-vsys firewalls also need PaloAlto-Admin-Access-Domain; add it to the profile.',
      'Leave "Retrieve user group from RADIUS" off with Allow List all; with it on, PAN-OS expects a PaloAlto-User-Group attribute that matches its allow list.',
      'Blast-RADIUS: PAN-OS can require Message-Authenticator on replies (off by default). Radish always sends it, so turning it on is safe.',
    ],
  },
};
