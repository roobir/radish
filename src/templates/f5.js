// F5 BIG-IP (TMOS) administrator logins. RADIUS vendor 3375 (FreeRADIUS dictionary.f5); role
// values: Administrator 0, Auditor 80, Operator 400, Web Application Security Administrator 800,
// Web Application Security Editor 810. BIG-IP matches a remote-role "role-info" entry on
// F5-LTM-User-Info-1, so every profile sends a stable tag there. TACACS+: BIG-IP authorizes with
// service=ppp protocol=ip and reads the same names as AV pairs.

const ROLES = [
  { key: 'admin', label: 'Administrator', role: 0, info: 'f5-admin', console: 1, tmshRole: 'admin' },
  { key: 'waf-admin', label: 'WAF Application Security Administrator', role: 800, info: 'waf-admin', console: 0, tmshRole: 'web-application-security-administrator' },
  { key: 'waf-editor', label: 'WAF Application Security Editor', role: 810, info: 'waf-editor', console: 0, tmshRole: 'web-application-security-editor' },
  { key: 'operator', label: 'Operator', role: 400, info: 'f5-operator', console: 0, tmshRole: 'operator' },
  { key: 'auditor', label: 'Auditor (read-only)', role: 80, info: 'f5-auditor', console: 0, tmshRole: 'auditor' },
];

const attrs = (r) => [
  { name: 'F5-LTM-User-Info-1', value: r.info }, { name: 'F5-LTM-User-Role', value: String(r.role) },
  { name: 'F5-LTM-User-Console', value: String(r.console) }, { name: 'F5-LTM-User-Partition', value: r.role === 0 ? 'all' : 'Common' },
];

const roleInfo = () => ROLES.map((r, i) => `  ${r.info} { attribute "F5-LTM-User-Info-1=${r.info}" console ${r.console ? 'tmsh' : 'disabled'} line-order ${(i + 1) * 10} role ${r.tmshRole} user-partition ${r.role === 0 ? 'All' : 'Common'} }`).join('\n');

export default {
  key: 'f5-bigip',
  label: 'F5 BIG-IP',
  category: 'Load balancer / WAF',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'BIG-IP picks the role from a remote-role entry matched on F5-LTM-User-Info-1. Users that match nothing get no access.',
  radiusProfiles: ROLES.map((r) => ({ name: `F5 ${r.label}`, attributes: attrs(r), description: `BIG-IP role ${r.tmshRole} (${r.role})` })),
  shellProfiles: ROLES.map((r) => ({ name: `F5 TACACS ${r.label}`, default_priv: 1, max_priv: 1, attributes: attrs(r).map((a) => ({ ...a, optional: false })), description: `BIG-IP role ${r.tmshRole} via TACACS+ (service=ppp)` })),
  commandSets: [],
  snippet: ({ server, authPort, secret, tacacsKey }) => ({
    radius: `# BIG-IP tmsh: administrators authenticate against Radish over RADIUS
create auth radius-server radish_primary server ${server} port ${authPort} secret ${secret}
create auth radius system-auth servers add { radish_primary }
modify auth source type radius fallback true
modify auth remote-user default-role no-access remote-console-access disabled default-partition Common
modify auth remote-role role-info add {
${roleInfo()}
}
save sys config`,
    tacacs: `# BIG-IP tmsh: administrators authenticate against Radish over TACACS+
create auth tacacs system-auth servers add { ${server} } secret ${tacacsKey} service ppp protocol ip
modify auth source type tacacs fallback true
modify auth remote-user default-role no-access remote-console-access disabled default-partition Common
modify auth remote-role role-info add {
${roleInfo()}
}
save sys config`,
  }),
  guide: {
    summary: 'Every BIG-IP admin login is checked by Radish. Radish returns the role (for example 800, Web Application Security Administrator) and BIG-IP maps it through a remote-role entry.',
    prerequisites: [
      'BIG-IP 14.1 or later, admin access to tmsh.',
      'Radish reachable from the BIG-IP management address on UDP 1812/1813 (RADIUS) or TCP 49 (TACACS+).',
      'A second, already logged-in SSH session while you change authentication, in case you lock yourself out.',
    ],
    steps: [
      { title: 'Add the BIG-IP in Radish', text: 'Network devices → New. Address: the management IP the BIG-IP uses to reach Radish. Device type: F5 BIG-IP. Set a RADIUS shared secret (and/or a TACACS+ key), 12+ characters.' },
      { title: 'Map people to roles', text: 'Policy sets → F5 Device Admin. Each rule matches a group (internal or AD) and returns an F5 profile. To give a group the WAF role, point its rule at "F5 WAF Application Security Administrator".' },
      { title: 'Configure the BIG-IP', text: 'Paste the RADIUS (or TACACS+) block below into tmsh. Open Configuration on the device in Radish to get it with the real secret filled in.', code: 'radius' },
      { title: 'Prove it before you log out', text: 'In a new browser session log in as a mapped user. Keep the existing session open until Live logs shows the Pass.' },
    ],
    verify: [
      'Live logs shows Pass, policy set "F5 Device Admin", the expected rule and profile.',
      'BIG-IP: System › Users › Remote Users lists the user with the expected role after the first login.',
      'A user outside every group is refused: Live logs shows "The matched rule selected a deny profile".',
    ],
    gotchas: [
      'BIG-IP sends RADIUS from the management IP unless the route to Radish leaves through TMM; then add that self IP as the device address.',
      'fallback true keeps the local admin account usable only while Radish is unreachable, not when it rejects a user.',
      'Role numbers come from the FreeRADIUS F5 dictionary: 800 Web Application Security Administrator, 810 Editor, 0 Administrator, 80 Auditor, 400 Operator.',
      'Console 0 means no tmsh or bash for that user; only the Administrator profile gets console tmsh.',
    ],
  },
};
