// Check Point Gaia OS (gateways and the management server's own OS), checked against the R81.20
// Gaia admin guide and sk72940 (R81.20 / R82). RADIUS vendor 2620:
// CP-Gaia-User-Role (229, role names) and CP-Gaia-SuperUser-Access (230, 0/1 = expert UID 0).
// TACACS+: Gaia puts every TACACS+ user in role TACP-0 and lets them raise to TACP-N with
// `tacacs_enable`; Radish checks the requested level against the shell profile's maximum.
// clish paste blocks hold commands only (no comments).

export default {
  key: 'checkpoint-gaia',
  label: 'Check Point Gaia',
  category: 'Firewall',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'Gaia reads the role from CP-Gaia-User-Role (comma-separated role names that exist on Gaia) and expert access from CP-Gaia-SuperUser-Access.',
  radiusProfiles: [
    { name: 'Gaia Admin (adminRole, expert)', attributes: [{ name: 'CP-Gaia-User-Role', value: 'adminRole' }, { name: 'CP-Gaia-SuperUser-Access', value: '1' }] },
    { name: 'Gaia Monitor (monitorRole)', attributes: [{ name: 'CP-Gaia-User-Role', value: 'monitorRole' }, { name: 'CP-Gaia-SuperUser-Access', value: '0' }] },
  ],
  shellProfiles: [
    { name: 'Gaia TACACS Admin (TACP-15)', default_priv: 0, max_priv: 15, attributes: [] },
    { name: 'Gaia TACACS Monitor (TACP-0)', default_priv: 0, max_priv: 0, attributes: [] },
  ],
  commandSets: [],
  snippet: ({ server, authPort, secret, tacacsKey }) => ({
    radius: `add aaa radius-servers priority 1 host ${server} port ${authPort} secret ${secret} timeout 3
set aaa radius-servers default-shell /etc/cli.sh
set aaa radius-servers super-user-uid 0
save config`,
    tacacs: `add aaa tacacs-servers priority 1 server ${server} key ${tacacsKey} timeout 5
set aaa tacacs-servers state on
set aaa tacacs-servers user-uid 0
save config`,
  }),
  guide: {
    summary: 'Gaia (gateways and the management server OS) checks web portal and SSH/clish logins with Radish; the Gaia role comes from CP-Gaia-User-Role.',
    prerequisites: ['Gaia R81.20 or R82, an admin account with clish access.', 'Radish reachable from the Gaia management interface (UDP 1812; TACACS+ is always TCP 49 on Gaia).'],
    steps: [
      { title: 'Add the gateway in Radish', text: 'Network devices → New, device type Check Point Gaia, address = the management IP. For a cluster add each member.' },
      { title: 'Check the roles on Gaia', text: 'Gaia portal › User Management › Roles: the names Radish sends (adminRole, monitorRole, or your own) must exist exactly as written (case-sensitive).' },
      { title: 'Point Gaia at Radish', text: 'Gaia portal › User Management › Authentication Servers › RADIUS, or paste the clish lines below (they end with save config). Repeat on every cluster member.', code: 'radius' },
      { title: 'Choose roles per group', text: 'Return "Gaia Admin" (adminRole, expert allowed) or "Gaia Monitor" (monitorRole). Add your own roles by creating them on Gaia and editing CP-Gaia-User-Role.' },
    ],
    verify: ['Log in to the Gaia portal as a mapped user; Live logs shows CP-Gaia-User-Role in the response.', 'clish: show users / show rba user <name> shows the assigned role.'],
    gotchas: [
      'Role names in CP-Gaia-User-Role must exist on Gaia exactly (case-sensitive).',
      'CP-Gaia-SuperUser-Access 1 lets the user enter expert mode as UID 0: give it to admins only.',
      'TACACS+: every user lands in TACP-0; define roles TACP-0 … TACP-15 on Gaia and raise with tacacs_enable. Gaia has no TACACS+ port option, so Radish must answer on TCP 49.',
      'super-user-uid 0 means a user with CP-Gaia-SuperUser-Access 1 is root in expert mode without sudo; use 96 if you want sudo in between.',
    ],
  },
};
