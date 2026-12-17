// Fortinet FortiGate administrators (checked against the FortiOS 7.6.0 CLI reference and the
// 7.6.6 admin guide). One wildcard admin bound to a Radish user group with accprofile-override
// takes its admin profile from Fortinet-Access-Profile (vendor 12356, attribute 6) and, with
// vdom-override, its VDOM from Fortinet-Vdom-Name (3). Over TACACS+ the FortiGate asks with
// service=fortigate and reads admin_prof (profile), memberof (group) and vdom.
// The admin's VDOM must be set BEFORE remote-group: FortiOS refuses a remote group that is not
// in the admin's VDOMs ("The remote-group is not in the admin's VDOM").

export default {
  key: 'fortinet-fortigate',
  label: 'Fortinet FortiGate',
  category: 'Firewall',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'A single wildcard admin covers every Radish user; the admin profile name comes from Fortinet-Access-Profile (RADIUS) or admin_prof (TACACS+).',
  radiusProfiles: [
    { name: 'FortiGate super_admin', attributes: [{ name: 'Fortinet-Access-Profile', value: 'super_admin' }] },
    { name: 'FortiGate read-only (radish_readonly)', attributes: [{ name: 'Fortinet-Access-Profile', value: 'radish_readonly' }], description: 'Create the radish_readonly admin profile on the FortiGate first' },
  ],
  shellProfiles: [
    { name: 'FortiGate TACACS super_admin', default_priv: 1, max_priv: 15, attributes: [{ name: 'admin_prof', value: 'super_admin', optional: false }] },
    { name: 'FortiGate TACACS read-only (radish_readonly)', default_priv: 1, max_priv: 1, attributes: [{ name: 'admin_prof', value: 'radish_readonly', optional: false }] },
  ],
  commandSets: [],
  snippet: ({ server, secret, tacacsKey }) => {
    const readonlyProfile = `config system accprofile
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
    next
end`;
    const admin = (name, group) => `config system admin
    edit "${name}"
        set remote-auth enable
        set accprofile "radish_readonly"
        set vdom "root"
        set wildcard enable
        set remote-group "${group}"
        set accprofile-override enable
    next
end`;
    return {
      radius: `config user radius
    edit "RADISH"
        set server "${server}"
        set secret "${secret}"
        set auth-type pap
    next
end
config user group
    edit "radish-admins"
        set member "RADISH"
    next
end
${readonlyProfile}
${admin('radish-wildcard', 'radish-admins')}`,
      tacacs: `config user tacacs+
    edit "RADISH-TAC"
        set server "${server}"
        set key "${tacacsKey}"
        set authen-type pap
        set authorization enable
    next
end
config user group
    edit "radish-tac-admins"
        set member "RADISH-TAC"
    next
end
${readonlyProfile}
${admin('radish-tac-wildcard', 'radish-tac-admins')}`,
    };
  },
  guide: {
    summary: 'FortiGate administrators log in with their Radish or AD password; the admin profile comes from Fortinet-Access-Profile (or admin_prof over TACACS+), with radish_readonly as the safe default.',
    prerequisites: ['FortiOS 7.0 or later (checked against 7.6.0 and 7.6.6); super_admin access.', 'A local admin kept for emergencies.', 'Multi-VDOM: run the user and group parts inside the VDOM that reaches Radish (config vdom / edit root) and the accprofile and admin parts in config global.'],
    steps: [
      { title: 'Add the FortiGate in Radish', text: 'Network devices → New, device type Fortinet FortiGate, address = the interface that reaches Radish (set source-ip under config user radius if needed).' },
      { title: 'Configure the FortiGate', text: 'Paste in the CLI. The wildcard admin defaults to radish_readonly; Radish raises it per user with Fortinet-Access-Profile. Keep the line order: vdom must come before remote-group.', code: 'radius' },
      { title: 'Map groups', text: 'Return "FortiGate super_admin" to admins and the read-only profile to everyone else.' },
      { title: 'Test', text: 'diagnose test authserver radius RADISH pap <user> <password> shows the authentication result and the attributes Radish returned.' },
    ],
    verify: ['diagnose test authserver radius RADISH pap <user> <password>', 'Live logs shows Fortinet-Access-Profile in the response.', 'A read-only user sees the GUI but cannot change settings.'],
    gotchas: [
      '"The remote-group is not in the admin\'s VDOM": set vdom before remote-group (the block does), and on multi-VDOM units create the user group in that VDOM.',
      'Fortinet-Access-Profile must name an admin profile that exists on the FortiGate.',
      'For multi-VDOM add Fortinet-Vdom-Name to the profile and set vdom-override enable on the admin.',
      'TACACS+: authen-type pap (Radish does not do CHAP/MS-CHAP), authorization enable so admin_prof is read; TCP 49 to Radish.',
      'Blast-RADIUS: recent FortiOS builds can require Message-Authenticator on RADIUS replies; Radish always sends it, so leave that check on.',
    ],
  },
};
