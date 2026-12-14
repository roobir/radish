// Cisco IOS / IOS-XE routers, switches and Catalyst 9800 WLCs. RADIUS: Cisco-AVPair
// shell:priv-lvl=N. TACACS+: priv-lvl=N for service=shell, plus per-command authorization
// against a command set and command accounting. 802.1X / MAB use the network-access results.

const avpair = (value) => ({ name: 'Cisco-AVPair', value });

export default {
  key: 'cisco-ios',
  label: 'Cisco IOS / IOS-XE',
  category: 'Router / switch',
  protocols: ['TACACS+', 'RADIUS', '802.1X / MAB'],
  notes: 'Use TACACS+ for device administration (per-command authorization and accounting); RADIUS for 802.1X/MAB.',
  radiusProfiles: [
    { name: 'Cisco IOS Admin (priv 15)', attributes: [{ name: 'Service-Type', value: 'NAS-Prompt-User' }, avpair('shell:priv-lvl=15')] },
    { name: 'Cisco IOS Read-only (priv 1)', attributes: [{ name: 'Service-Type', value: 'NAS-Prompt-User' }, avpair('shell:priv-lvl=1')] },
  ],
  shellProfiles: [
    { name: 'Cisco IOS Admin (priv 15)', default_priv: 15, max_priv: 15, attributes: [] },
    { name: 'Cisco IOS Helpdesk (priv 15, show only)', default_priv: 15, max_priv: 15, attributes: [] },
    { name: 'Cisco IOS Read-only (priv 1)', default_priv: 1, max_priv: 1, attributes: [] },
  ],
  commandSets: [
    { name: 'Permit all commands', default_action: 'permit', rules: [] },
    { name: 'Show and ping only', default_action: 'deny', rules: [
      { action: 'permit', command: 'show', arguments: '' }, { action: 'permit', command: 'ping|traceroute', arguments: '' },
      { action: 'permit', command: 'exit|logout|terminal', arguments: '' }] },
    { name: 'Deny destructive commands', default_action: 'permit', rules: [
      { action: 'deny', command: 'reload|erase|format|delete', arguments: '' }, { action: 'deny', command: 'write', arguments: 'erase' }] },
  ],
  snippet: ({ server, authPort, acctPort, secret, tacacsKey, tacacsPort }) => ({
    tacacs: `! Device administration with TACACS+ (keep a local fallback user)
aaa new-model
username breakglass privilege 15 algorithm-type scrypt secret <local-password>
tacacs server RADISH
 address ipv4 ${server}
 key ${tacacsKey}
 port ${tacacsPort}
 single-connection
aaa group server tacacs+ RADISH-TAC
 server name RADISH
aaa authentication login default group RADISH-TAC local
aaa authentication enable default group RADISH-TAC enable
aaa authorization exec default group RADISH-TAC local if-authenticated
aaa authorization commands 1 default group RADISH-TAC local if-authenticated
aaa authorization commands 15 default group RADISH-TAC local if-authenticated
aaa accounting exec default start-stop group RADISH-TAC
aaa accounting commands 1 default start-stop group RADISH-TAC
aaa accounting commands 15 default start-stop group RADISH-TAC`,
    radius: `! 802.1X / MAB with RADIUS (and RADIUS device admin if you do not use TACACS+)
aaa new-model
radius server RADISH
 address ipv4 ${server} auth-port ${authPort} acct-port ${acctPort}
 key ${secret}
aaa group server radius RADISH-RAD
 server name RADISH
aaa authentication dot1x default group RADISH-RAD
aaa authorization network default group RADISH-RAD
aaa accounting dot1x default start-stop group RADISH-RAD
aaa server radius dynamic-author
 client ${server} server-key ${secret}
dot1x system-auth-control
! per access port:
! interface GigabitEthernet1/0/10
!  switchport mode access
!  authentication port-control auto
!  mab
!  dot1x pae authenticator`,
  }),
  guide: {
    summary: 'Admin logins, enable and every command typed on IOS/IOS-XE go through Radish over TACACS+; access ports can authenticate users (802.1X) and devices (MAB) over RADIUS.',
    prerequisites: ['IOS 15.x / IOS-XE 16.x or later.', 'A local break-glass user before you enable AAA.', 'Radish reachable from the device (source interface: ip tacacs source-interface / ip radius source-interface).'],
    steps: [
      { title: 'Add the device in Radish', text: 'Network devices → New, device type Cisco IOS / IOS-XE, address = the source interface IP, TACACS+ key and RADIUS secret.' },
      { title: 'Choose shell profiles and command sets', text: 'Policy sets → Device Admin: admins get "Cisco IOS Admin" + "Permit all commands"; helpdesk gets priv 15 with "Show and ping only".' },
      { title: 'Configure TACACS+', text: 'Paste into configure terminal. Test login in a second session before saving.', code: 'tacacs' },
      { title: 'Optional: 802.1X / MAB', text: 'Register endpoints (Identities › Endpoints) or users, then configure the RADIUS block and the access ports.', code: 'radius' },
    ],
    verify: ['test aaa group RADISH-TAC <user> <password> legacy', 'Live logs shows authentication, authorization and every command (command / accounting).', 'A read-only user gets "Command authorization failed" for configure terminal.'],
    gotchas: [
      'Keep "local" after the group in every aaa line so the device still works when Radish is down.',
      'Set ip tacacs source-interface so the request comes from the address you registered.',
      'Catalyst 9800 WLCs use the same commands for admin access.',
    ],
  },
};
