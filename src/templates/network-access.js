// Vendor-neutral 802.1X / MAB results for wired and wireless access (any switch or WLC that does
// standard RADIUS): permit, deny, VLAN assignment, Cisco dACL name, SGT and re-authentication.

export default {
  key: 'network-access',
  label: '802.1X / MAB network access',
  category: 'Network access',
  protocols: ['802.1X', 'MAB'],
  notes: 'Results for switch ports and SSIDs: VLAN, ACL, SGT, re-authentication. Users and endpoints are under Identities.',
  radiusProfiles: [
    { name: 'PermitAccess', attributes: [] },
    { name: 'DenyAccess', decision: 'reject', attributes: [] },
    { name: 'VLAN 10 (corporate)', attributes: [{ name: 'Tunnel-Type', value: 'VLAN' }, { name: 'Tunnel-Medium-Type', value: 'IEEE-802' }, { name: 'Tunnel-Private-Group-Id', value: '10' }] },
    { name: 'VLAN 99 (quarantine)', attributes: [{ name: 'Tunnel-Type', value: 'VLAN' }, { name: 'Tunnel-Medium-Type', value: 'IEEE-802' }, { name: 'Tunnel-Private-Group-Id', value: '99' }] },
    { name: 'Cisco dACL by name (Filter-Id)', attributes: [{ name: 'Filter-Id', value: 'RADISH-PERMIT-WEB.in' }] },
    { name: 'Cisco SGT 10', attributes: [{ name: 'Cisco-AVPair', value: 'cts:security-group-tag=000a-00' }] },
    { name: 'Re-authenticate every 8h', attributes: [{ name: 'Session-Timeout', value: '28800' }, { name: 'Termination-Action', value: 'RADIUS-Request' }] },
  ],
  shellProfiles: [{ name: 'DenyAccess (TACACS+)', decision: 'reject', default_priv: 0, max_priv: 0, attributes: [] }],
  commandSets: [],
  snippet: () => ({ radius: 'Use the switch or WLC device type (for example Cisco IOS / IOS-XE) for its 802.1X configuration.', tacacs: '' }),
  guide: {
    summary: 'Wired and wireless access control: users log in with 802.1X (PEAP, TTLS or certificates) and printers or IoT devices are let in by MAC address (MAB).',
    prerequisites: ['A switch or WLC added under Network devices with a RADIUS secret and accounting on.', 'Supplicants trust the Radish EAP CA (Administration › EAP certificates).'],
    steps: [
      { title: 'Register who may connect', text: 'Users: Identities › Internal users (tick "Allow PEAP-MSCHAPv2") or AD. Devices: Identities › Endpoints with their MAC and an endpoint group.' },
      { title: 'Decide the result', text: 'Policy sets › Network Access: map groups and endpoint groups to VLAN, ACL or SGT profiles; Default stays DenyAccess.' },
      { title: 'Configure the switch ports', text: 'Use the switch device type configuration (dot1x + mab per port, dynamic-author for CoA).' },
    ],
    verify: ['Live logs shows eap-peap / mab with the VLAN in the response.', 'Live sessions lists the port; Re-auth and Disconnect send a CoA.'],
    gotchas: ['Supplicants must validate the server certificate against the Radish CA, or PEAP is open to rogue servers.', 'Unknown MAC addresses are rejected unless the policy set says continue.'],
  },
};
