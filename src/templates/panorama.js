// Palo Alto Panorama. Panorama reads PaloAlto-Panorama-Admin-Role (3) and, for device-group and
// template administrators, PaloAlto-Panorama-Admin-Access-Domain (4). Dynamic roles:
// superuser, superreader, panorama-admin.

const role = (value) => ({ name: 'PaloAlto-Panorama-Admin-Role', value });

export default {
  key: 'paloalto-panorama',
  label: 'Palo Alto Panorama',
  category: 'Firewall manager',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'Panorama uses its own attribute, PaloAlto-Panorama-Admin-Role, not the firewall one.',
  radiusProfiles: [
    { name: 'Panorama Superuser', attributes: [role('superuser')] },
    { name: 'Panorama Superreader (read-only)', attributes: [role('superreader')] },
    { name: 'Panorama Admin', attributes: [role('panorama-admin')] },
    { name: 'Panorama Device-group admin (edit me)', attributes: [role('custom-dg-role'), { name: 'PaloAlto-Panorama-Admin-Access-Domain', value: 'access-domain-name' }], description: 'Custom Panorama admin role + access domain; both names must exist on Panorama' },
  ],
  shellProfiles: [
    { name: 'Panorama TACACS Superuser', default_priv: 1, max_priv: 15, attributes: [{ name: 'PaloAlto-Panorama-Admin-Role', value: 'superuser', optional: false }] },
  ],
  commandSets: [],
  snippet: ({ server, authPort, secret, tacacsKey, tacacsPort }) => ({
    radius: `# Panorama configure mode (verify the paths on your Panorama version)
set panorama server-profile radius RADISH server radish ip-address ${server} port ${authPort} secret ${secret}
set panorama server-profile radius RADISH protocol PAP
set panorama authentication-profile RADISH-ADMINS method radius server-profile RADISH
set panorama authentication-profile RADISH-ADMINS allow-list all
set deviceconfig system authentication-profile RADISH-ADMINS
commit`,
    tacacs: `# Panorama configure mode (verify the paths on your Panorama version)
set panorama server-profile tacplus RADISH-TAC server radish address ${server} port ${tacacsPort} secret ${tacacsKey}
set panorama server-profile tacplus RADISH-TAC protocol PAP
set panorama authentication-profile RADISH-TAC-ADMINS method tacplus server-profile RADISH-TAC
set panorama authentication-profile RADISH-TAC-ADMINS allow-list all
set deviceconfig system authentication-profile RADISH-TAC-ADMINS
commit`,
  }),
  guide: {
    summary: 'Panorama administrators authenticate against Radish; their Panorama role (and access domain) comes from the Panorama-specific attributes.',
    prerequisites: ['Panorama 10.1 or later; commit rights.', 'Radish reachable from the Panorama management interface.'],
    steps: [
      { title: 'Add Panorama in Radish', text: 'Network devices → New, device type Palo Alto Panorama, address = Panorama management IP (each HA peer separately).' },
      { title: 'Map groups to roles', text: 'Add a policy set for device.vendor = paloalto-panorama (or extend the Palo Alto one) and return a Panorama profile. For device-group admins edit the "Device-group admin" profile with your custom role and access domain names.' },
      { title: 'Configure Panorama', text: 'In the GUI: Panorama › Server Profiles › RADIUS, Panorama › Authentication Profile, then Panorama › Setup › Management › Authentication Settings. The CLI equivalent is below.', code: 'radius' },
    ],
    verify: ['Live logs shows Pass and PaloAlto-Panorama-Admin-Role in the response.', 'A device-group admin only sees their device groups.'],
    gotchas: [
      'Sending PaloAlto-Admin-Role instead of PaloAlto-Panorama-Admin-Role gives the user no Panorama role.',
      'Custom role and access-domain names must exist on Panorama before the first login.',
    ],
  },
};
