// Fortinet FortiGate administrators (checked against the FortiOS 7.6.0 CLI reference and the
// 7.6.6 admin guide, and in the field on FortiGate-VM 7.6.9). One wildcard admin bound to a Radish user group with accprofile-override
// takes its admin profile from Fortinet-Access-Profile (vendor 12356, attribute 6) and, with
// vdom-override, its VDOM from Fortinet-Vdom-Name (3). Over TACACS+ the FortiGate asks with
// service=fortigate and reads admin_prof (profile), memberof (group) and vdom.
// The admin's VDOM must be set BEFORE remote-group: FortiOS refuses a remote group that is not
// in the admin's VDOMs ("The remote-group is not in the admin's VDOM"). FortiOS asks for the
// signed-in admin's password while it saves an administrator, so the guide pastes the admin block
// on its own (steps split the block at "config system admin", see public/js/blocks.js).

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
    prerequisites: ['FortiOS 7.0 or later (checked against the 7.6.0 and 7.6.6 docs, and on FortiGate-VM 7.6.9); super_admin access and your own admin password (FortiOS asks for it).', 'A local admin kept for emergencies.', 'Multi-VDOM: run the user and group parts inside the VDOM that reaches Radish (config vdom / edit root) and the accprofile and admin parts in config global.'],
    steps: [
      { title: 'Add the FortiGate in Radish', text: 'Network devices → New, device type Fortinet FortiGate, address = the interface that reaches Radish (set source-ip under config user radius if needed).' },
      { title: 'Add Radish as a RADIUS server', text: 'Paste in the CLI: the RADIUS server, a FortiGate user group that holds it, and the radish_readonly admin profile. The user group name (radish-admins) is only a FortiGate label and does not have to match a Radish group: Radish decides who may sign in and with which admin profile.', code: 'radius', until: 'config system admin' },
      { title: 'Create the wildcard administrator', text: 'Paste this block on its own. FortiOS asks for your own (signed-in) admin password while it saves an administrator; type it when asked. Pasted together with the block above, the next line would be taken as the password. Keep the line order: vdom must come before remote-group. In the GUI instead: System > Administrators > Create New > Administrator, Type "Match all users in a remote server group" (not "Match a user on a remote server group"), Remote user group radish-admins, Administrator profile radish_readonly; then check that accprofile-override is enabled in the CLI, because only with it does the profile Radish returns apply.', code: 'radius', from: 'config system admin' },
      { title: 'Map groups', text: 'In the Radish policy set for FortiGate, return "FortiGate super_admin" to the admin group, "FortiGate read-only (radish_readonly)" to the read-only group, and end with a deny rule: the FortiGate user group does not filter, so every user Radish accepts signs in, at least read-only.' },
      { title: 'Test', text: 'diagnose test authserver radius RADISH pap <user> <password> shows the authentication result and the attributes Radish returned.' },
    ],
    verify: ['diagnose test authserver radius RADISH pap <user> <password>', 'Live logs shows Fortinet-Access-Profile in the response.', 'A read-only user sees the GUI but cannot change settings.'],
    gotchas: [
      'Admin type "Match a user on a remote server group" (wildcard disable, the GUI default) lets only the one user name typed in the form sign in: every other Radish user is refused although Radish sends Access-Accept. Use "Match all users in a remote server group" (wildcard enable).',
      'The admin part stops at a password prompt: FortiOS wants the signed-in admin\'s password before it saves an administrator. Paste the admin block separately and type your password when asked.',
      'Use one wildcard administrator. With several pointing at the same RADIUS server, FortiOS gives every user the first one in the list; keep accprofile-override enable on all of them so the profile from Radish decides.',
      'Leave the FortiGate user group without config match entries: a match makes the FortiGate expect a group name in the RADIUS reply, while Radish sends Fortinet-Access-Profile.',
      '"The remote-group is not in the admin\'s VDOM": set vdom before remote-group (the block does), and on multi-VDOM units create the user group in that VDOM.',
      'Fortinet-Access-Profile must name an admin profile that exists on the FortiGate.',
      'For multi-VDOM add Fortinet-Vdom-Name to the profile and set vdom-override enable on the admin.',
      'TACACS+: authen-type pap (Radish does not do CHAP/MS-CHAP), authorization enable so admin_prof is read; TCP 49 to Radish.',
      'Blast-RADIUS: recent FortiOS builds can require Message-Authenticator on RADIUS replies; Radish always sends it, so leave that check on.',
    ],
  },
};
