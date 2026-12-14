// Fortinet FortiGate administrators. One wildcard admin bound to the Radish RADIUS server with
// accprofile-override takes its access profile from Fortinet-Access-Profile (vendor 12356,
// attribute 6) and its VDOM from Fortinet-Vdom-Name (3).

export default {
  key: 'fortinet-fortigate',
  label: 'Fortinet FortiGate',
  category: 'Firewall',
  protocols: ['RADIUS'],
  notes: 'A single wildcard admin covers every Radish user; the access profile name comes from Fortinet-Access-Profile.',
  radiusProfiles: [
    { name: 'FortiGate super_admin', attributes: [{ name: 'Fortinet-Access-Profile', value: 'super_admin' }] },
    { name: 'FortiGate read-only (radish_readonly)', attributes: [{ name: 'Fortinet-Access-Profile', value: 'radish_readonly' }], description: 'Create the radish_readonly admin profile on the FortiGate first' },
  ],
  shellProfiles: [],
  commandSets: [],
  snippet: ({ server, secret }) => ({
    radius: `config user radius
    edit "RADISH"
        set server "${server}"
        set secret ${secret}
        set auth-type pap
    next
end
config user group
    edit "radish-admins"
        set member "RADISH"
    next
end
config system accprofile
    edit "radish_readonly"
        set secfabgrp read
        set ftviewgrp read
        set authgrp read
        set sysgrp read
        set netgrp read
        set loggrp read
        set fwgrp read
        set vpngrp read
        set utmgrp read
        set wifi read
    next
end
config system admin
    edit "radish-wildcard"
        set remote-auth enable
        set accprofile "radish_readonly"
        set wildcard enable
        set remote-group "radish-admins"
        set accprofile-override enable
    next
end`,
    tacacs: '',
  }),
  guide: {
    summary: 'FortiGate administrators log in with their Radish or AD password; the admin profile comes from Fortinet-Access-Profile, with radish_readonly as the safe default.',
    prerequisites: ['FortiOS 7.x; super_admin access.', 'A local admin kept for emergencies.'],
    steps: [
      { title: 'Add the FortiGate in Radish', text: 'Network devices → New, device type Fortinet FortiGate, address = the interface that reaches Radish (set source-ip under config user radius if needed).' },
      { title: 'Configure the FortiGate', text: 'Paste in the CLI. The wildcard admin defaults to radish_readonly; Radish raises it per user with Fortinet-Access-Profile.', code: 'radius' },
      { title: 'Map groups', text: 'Return "FortiGate super_admin" to admins and the read-only profile to everyone else.' },
    ],
    verify: ['diagnose test authserver radius RADISH pap <user> <password>', 'Live logs shows Fortinet-Access-Profile in the response.'],
    gotchas: ['Fortinet-Access-Profile must name an admin profile that exists on the FortiGate.', 'For multi-VDOM add Fortinet-Vdom-Name to the profile.'],
  },
};
