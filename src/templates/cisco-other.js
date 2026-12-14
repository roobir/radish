// Cisco NX-OS (roles in shell:roles) and Cisco ASA (Service-Type + ASA-Privilege-Level, vendor
// 3076 attribute 220, applied with "aaa authorization exec authentication-server").

const avpair = (value) => ({ name: 'Cisco-AVPair', value });

export const ciscoNxos = {
  key: 'cisco-nxos',
  label: 'Cisco NX-OS',
  category: 'Router / switch',
  protocols: ['TACACS+', 'RADIUS'],
  notes: 'NX-OS takes the role from shell:roles. Add use-vrf management when Radish is reached over mgmt0.',
  radiusProfiles: [
    { name: 'NX-OS network-admin', attributes: [avpair('shell:roles="network-admin"')] },
    { name: 'NX-OS network-operator', attributes: [avpair('shell:roles="network-operator"')] },
  ],
  shellProfiles: [
    { name: 'NX-OS network-admin', default_priv: 15, max_priv: 15, attributes: [{ name: 'shell:roles', value: '"network-admin"', optional: true }] },
    { name: 'NX-OS network-operator', default_priv: 1, max_priv: 1, attributes: [{ name: 'shell:roles', value: '"network-operator"', optional: true }] },
  ],
  commandSets: [],
  snippet: ({ server, secret, tacacsKey }) => ({
    tacacs: `feature tacacs+
tacacs-server host ${server} key 0 ${tacacsKey}
aaa group server tacacs+ RADISH-TAC
  server ${server}
  use-vrf management
aaa authentication login default group RADISH-TAC
aaa authorization commands default group RADISH-TAC local
aaa accounting default group RADISH-TAC`,
    radius: `radius-server host ${server} key 0 ${secret} authentication accounting
aaa group server radius RADISH-RAD
  server ${server}
  use-vrf management
aaa authentication login default group RADISH-RAD`,
  }),
  guide: {
    summary: 'NX-OS administrators authenticate against Radish and receive their NX-OS role (network-admin / network-operator or a custom role) from shell:roles.',
    prerequisites: ['NX-OS 9.x or later.', 'Radish reachable through the management VRF.'],
    steps: [
      { title: 'Add the switch in Radish', text: 'Network devices → New, device type Cisco NX-OS, address = mgmt0 IP.' },
      { title: 'Configure TACACS+', text: 'Paste in configuration mode.', code: 'tacacs' },
    ],
    verify: ['show user-account <user> after login shows the role from Radish.', 'Live logs shows the commands when command authorization is on.'],
    gotchas: ['shell:roles is sent as an optional AV pair so IOS devices that share a profile ignore it.', 'Custom roles must exist on the switch (role name ...).'],
  },
};

export const ciscoAsa = {
  key: 'cisco-asa',
  label: 'Cisco ASA',
  category: 'Firewall',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'With "aaa authorization exec authentication-server" the ASA reads the privilege level from Radish.',
  radiusProfiles: [
    { name: 'ASA Admin (priv 15)', attributes: [{ name: 'Service-Type', value: 'Administrative-User' }, { name: 'ASA-Privilege-Level', value: '15' }] },
    { name: 'ASA Read-only (priv 5)', attributes: [{ name: 'Service-Type', value: 'NAS-Prompt-User' }, { name: 'ASA-Privilege-Level', value: '5' }] },
  ],
  shellProfiles: [{ name: 'ASA Admin (priv 15)', default_priv: 15, max_priv: 15, attributes: [] }],
  commandSets: [],
  snippet: ({ server, secret, tacacsKey }) => ({
    radius: `aaa-server RADISH protocol radius
aaa-server RADISH (management) host ${server}
 key ${secret}
aaa authentication ssh console RADISH LOCAL
aaa authentication http console RADISH LOCAL
aaa authorization exec authentication-server`,
    tacacs: `aaa-server RADISH-TAC protocol tacacs+
aaa-server RADISH-TAC (management) host ${server}
 key ${tacacsKey}
aaa authentication ssh console RADISH-TAC LOCAL
aaa authorization command RADISH-TAC LOCAL
aaa accounting command RADISH-TAC`,
  }),
  guide: {
    summary: 'ASA SSH and ASDM logins authenticate against Radish; the privilege level comes from ASA-Privilege-Level.',
    prerequisites: ['ASA 9.x; a local admin kept as LOCAL fallback.'],
    steps: [
      { title: 'Add the ASA in Radish', text: 'Network devices → New, device type Cisco ASA, address = the interface the ASA uses to reach Radish (management here).' },
      { title: 'Configure the ASA', text: 'Paste in configuration mode.', code: 'radius' },
    ],
    verify: ['test aaa-server authentication RADISH host <radish> username <user> password <pw>', 'show curpriv after login shows the level from Radish.'],
    gotchas: ['Without "aaa authorization exec authentication-server" every RADIUS user lands at privilege 1.'],
  },
};
