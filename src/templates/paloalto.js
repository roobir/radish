// Palo Alto Networks PAN-OS firewalls. RADIUS vendor 25461: PaloAlto-Admin-Role (1) and
// PaloAlto-Admin-Access-Domain (2) on the firewall; TACACS+ uses service=PaloAlto
// protocol=firewall with the same names as AV pairs. Predefined role names are lower case:
// superuser, superreader, deviceadmin, devicereader. Panorama is in panorama.js.

const role = (value) => ({ name: 'PaloAlto-Admin-Role', value });

export default {
  key: 'paloalto-panos',
  label: 'Palo Alto PAN-OS firewall',
  category: 'Firewall',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'The admin role comes from PaloAlto-Admin-Role, so no local administrator account is needed for RADIUS users.',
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
    radius: `# PAN-OS configure mode: administrators authenticate against Radish over RADIUS
set shared server-profile radius RADISH server radish ip-address ${server} port ${authPort} secret ${secret}
set shared server-profile radius RADISH protocol PAP
set shared server-profile radius RADISH timeout 5 retries 2
set shared authentication-profile RADISH-ADMINS method radius server-profile RADISH
set shared authentication-profile RADISH-ADMINS allow-list all
set deviceconfig system authentication-profile RADISH-ADMINS
commit`,
    tacacs: `# PAN-OS configure mode: administrators authenticate against Radish over TACACS+
set shared server-profile tacplus RADISH-TAC server radish address ${server} port ${tacacsPort} secret ${tacacsKey}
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
      'PAN-OS 10.1 or later; commit rights.',
      'Radish reachable from the management interface (or set a service route for RADIUS/TACACS+ under Device › Setup › Services).',
      'Your local admin account keeps working: the authentication profile only applies to users without a local password.',
    ],
    steps: [
      { title: 'Add the firewall in Radish', text: 'Network devices → New, device type Palo Alto PAN-OS firewall, address = the management IP (or the service-route source), and a shared secret.' },
      { title: 'Map groups to roles', text: 'Policy sets → Palo Alto Device Admin. Use PAN-OS Superuser for full admins, Superreader for read-only, or edit "PAN-OS Custom role" to name an Admin Role profile from the firewall.' },
      { title: 'Configure the firewall', text: 'Paste into configure mode and commit.', code: 'radius' },
      { title: 'Log in', text: 'Log in with a user that exists only in Radish or AD. PAN-OS creates the admin on the fly with the role from Radish.' },
    ],
    verify: [
      'Live logs shows Pass with the PaloAlto-Admin-Role value in the response.',
      'Monitor › Logs › System on the firewall shows "authenticated for user" with the RADIUS profile.',
      'A read-only user cannot commit.',
    ],
    gotchas: [
      'Predefined role names are lower case: superuser, superreader, deviceadmin, devicereader.',
      'A custom role name must match an Admin Role profile on the firewall exactly, or the login fails after authentication.',
      'Multi-vsys firewalls also need PaloAlto-Admin-Access-Domain; add it to the profile.',
    ],
  },
};
