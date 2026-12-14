// Smaller families: Juniper Junos, Arista EOS and a generic RADIUS / TACACS+ device.

const shortGuide = (summary, steps, verify, gotchas = []) => ({ summary, prerequisites: ['A local admin kept for emergencies.', 'Radish reachable from the device.'], steps, verify, gotchas });

export const juniper = {
  key: 'juniper-junos',
  label: 'Juniper Junos',
  category: 'Router / switch',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'Juniper-Local-User-Name selects a local template user (e.g. class super-user / read-only).',
  radiusProfiles: [
    { name: 'Junos super-user (template SU)', attributes: [{ name: 'Juniper-Local-User-Name', value: 'SU' }] },
    { name: 'Junos read-only (template RO)', attributes: [{ name: 'Juniper-Local-User-Name', value: 'RO' }] },
  ],
  shellProfiles: [{ name: 'Junos TACACS super-user', default_priv: 15, max_priv: 15, attributes: [{ name: 'local-user-name', value: 'SU', optional: false }] }],
  commandSets: [],
  snippet: ({ server, secret, tacacsKey }) => ({
    radius: `set system radius-server ${server} secret "${secret}"
set system authentication-order [ radius password ]
set system login user SU class super-user
set system login user RO class read-only
commit confirmed 5`,
    tacacs: `set system tacplus-server ${server} secret "${tacacsKey}" single-connection
set system authentication-order [ tacplus password ]
set system accounting events [ login interactive-commands ] destination tacplus
commit confirmed 5`,
  }),
  guide: shortGuide('Junos logins authenticate against Radish and map onto local template users (SU / RO).',
    [{ title: 'Add the device in Radish', text: 'Network devices → New, device type Juniper Junos.' }, { title: 'Configure Junos', text: 'commit confirmed rolls back automatically if you lose access.', code: 'radius' }],
    ['show system users shows the template user after login.'], ['The template users (SU, RO) must exist locally.']),
};

export const arista = {
  key: 'arista-eos',
  label: 'Arista EOS',
  category: 'Router / switch',
  protocols: ['TACACS+', 'RADIUS'],
  notes: 'Arista reads priv-lvl and roles from Arista-AVPair (RADIUS) or priv-lvl (TACACS+).',
  radiusProfiles: [{ name: 'Arista Admin (priv 15)', attributes: [{ name: 'Arista-AVPair', value: 'shell:priv-lvl=15' }, { name: 'Arista-AVPair', value: 'shell:roles=network-admin' }] }],
  shellProfiles: [{ name: 'Arista Admin (priv 15)', default_priv: 15, max_priv: 15, attributes: [] }],
  commandSets: [],
  snippet: ({ server, secret, tacacsKey }) => ({
    tacacs: `tacacs-server host ${server} single-connection key 0 ${tacacsKey}
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
aaa authorization commands all default group tacacs+ local
aaa accounting commands all default start-stop group tacacs+`,
    radius: `radius-server host ${server} key 0 ${secret}
aaa authentication login default group radius local
aaa authorization exec default group radius local`,
  }),
  guide: shortGuide('EOS logins and commands go through Radish over TACACS+ (or RADIUS for login only).',
    [{ title: 'Add the switch in Radish', text: 'Network devices → New, device type Arista EOS.' }, { title: 'Configure EOS', text: 'Paste in configuration mode.', code: 'tacacs' }],
    ['show aaa sessions lists the user.']),
};

export const generic = {
  key: 'generic',
  label: 'Other RADIUS / TACACS+ device',
  category: 'Other',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'Accept or reject only; add vendor attributes to a profile if the device documents them.',
  radiusProfiles: [], shellProfiles: [], commandSets: [],
  snippet: ({ server, authPort, acctPort, tacacsPort }) => ({
    radius: `RADIUS server: ${server}   auth port ${authPort}   accounting port ${acctPort}
Authentication: PAP   Shared secret: from the device entry in Radish`,
    tacacs: `TACACS+ server: ${server}   port ${tacacsPort}   key: from the device entry in Radish`,
  }),
  guide: shortGuide('Any device that speaks RADIUS (PAP) or TACACS+ can use Radish to accept or reject logins.',
    [{ title: 'Add the device in Radish', text: 'Network devices → New, device type Other.' }, { title: 'Point the device at Radish', text: 'Use these values in its AAA settings.', code: 'radius' }],
    ['Live logs shows the request; open it to see which attributes the device sent.'],
    ['If the device needs a role attribute, look up its RADIUS dictionary and add it to an authorization profile.']),
};
