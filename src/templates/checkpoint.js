// Check Point Gaia OS (gateways and the management server's own OS). RADIUS vendor 2620:
// CP-Gaia-User-Role (229, role names) and CP-Gaia-SuperUser-Access (230, 0/1 = expert UID 0).
// TACACS+: Gaia puts every TACACS+ user in role TACP-0 and lets them raise to TACP-N with
// `tacacs_enable`; Radish checks the requested level against the shell profile's maximum.

export default {
  key: 'checkpoint-gaia',
  label: 'Check Point Gaia',
  category: 'Firewall',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'Gaia needs a default role for remote users (radius-group-any) and reads the real role from CP-Gaia-User-Role.',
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
    radius: `# Gaia clish (verify the syntax on your Gaia version)
add aaa radius-servers priority 1 host ${server} port ${authPort} secret ${secret} timeout 3
set aaa radius-servers default-shell /etc/cli.sh
set aaa radius-servers super-user-uid 0
save config`,
    tacacs: `# Gaia clish: TACACS+ users start in TACP-0 and raise with: tacacs_enable TACP-15
add aaa tacacs-servers priority 1 server ${server} key ${tacacsKey} timeout 5
set aaa tacacs-servers state on
set aaa tacacs-servers user-uid 0
save config`,
  }),
  guide: {
    summary: 'Gaia (gateways and the management server OS) checks web portal and SSH/clish logins with Radish; the Gaia role comes from CP-Gaia-User-Role.',
    prerequisites: ['Gaia R81.10 or later, an admin account with clish access.', 'Radish reachable from the Gaia management interface.'],
    steps: [
      { title: 'Add the gateway in Radish', text: 'Network devices → New, device type Check Point Gaia, address = the management IP. For a cluster add each member.' },
      { title: 'Create the default remote role on Gaia', text: 'Gaia portal › User Management › Roles: create a role named radius-group-any with the least privilege you accept for any authenticated user (for example monitor features only). Users then receive their real role from Radish.' },
      { title: 'Point Gaia at Radish', text: 'Gaia portal › User Management › Authentication Servers › RADIUS, or the clish block below.', code: 'radius' },
      { title: 'Choose roles per group', text: 'Return "Gaia Admin" (adminRole, expert allowed) or "Gaia Monitor" (monitorRole). Add your own roles by creating them on Gaia and editing CP-Gaia-User-Role.' },
    ],
    verify: ['Log in to the Gaia portal as a mapped user; Live logs shows CP-Gaia-User-Role in the response.', 'clish: show users / show rba user <name> shows the assigned role.'],
    gotchas: [
      'Role names in CP-Gaia-User-Role must exist on Gaia exactly (case-sensitive).',
      'CP-Gaia-SuperUser-Access 1 lets the user enter expert mode as UID 0: give it to admins only.',
      'TACACS+: every user lands in TACP-0; define roles TACP-0 … TACP-15 on Gaia and raise with tacacs_enable.',
    ],
  },
};
