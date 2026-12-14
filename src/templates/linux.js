// Linux servers: Debian / Ubuntu (libpam-radius-auth, optional libpam-tacplus) and RHEL 9 family
// (pam_radius from EPEL, SELinux boolean authlogin_radius). PAM only checks the password, so each
// person still needs a local account (or one from SSSD/AD); sudo comes from local groups.

const sshdNotes = `# /etc/ssh/sshd_config(.d): PAM must ask for the password
#   UsePAM yes
#   KbdInteractiveAuthentication yes
#   PasswordAuthentication yes   (only if you use password logins)
# systemctl restart sshd`;

const guide = (distro, install) => ({
  summary: `SSH (and optionally sudo) logins on ${distro} are checked by Radish; Linux accounts and sudo rights stay on the server.`,
  prerequisites: [`${distro} with root access and a console session open while you change PAM.`, 'Radish reachable from the server (UDP 1812).', `Package: ${install}.`],
  steps: [
    { title: 'Add the server in Radish', text: 'Network devices → New, device type as below, address = the server IP (or the subnet as a CIDR for a whole VM range).' },
    { title: 'Allow the right people', text: 'Policy set for the device type with a rule per group returning the "Linux login (accept)" profile; Default denies everyone else.' },
    { title: 'Configure PAM and SSH', text: 'Run the block below as root. Radish is tried first; if it rejects or is down, local passwords still work (root keeps console access).', code: 'radius' },
    { title: 'Create the local accounts', text: 'useradd -m -s /bin/bash alice (no password). Add admins to sudo/wheel. With SSSD or an AD join the accounts already exist.' },
  ],
  verify: ['ssh alice@server with the Radish/AD password works; Live logs shows Pass for the server.', 'A user outside the allowed groups gets "Permission denied" and a Fail in Live logs.'],
  gotchas: [
    'pam_radius only authenticates: a user without a local or SSSD account cannot log in.',
    'Test in a second session before closing the first; a PAM typo can lock out SSH.',
    'Keep the shared secret file mode 600: it holds the RADIUS secret.',
  ],
});

const profile = { radiusProfiles: [{ name: 'Linux login (accept)', attributes: [] }], shellProfiles: [{ name: 'Linux login (accept)', default_priv: 1, max_priv: 15, attributes: [] }], commandSets: [] };

export const linuxDebian = {
  key: 'linux',
  label: 'Linux: Debian / Ubuntu',
  category: 'Server',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'libpam-radius-auth checks the password; the account and sudo rights stay local.',
  ...profile,
  snippet: ({ server, authPort, secret, tacacsKey }) => ({
    radius: `apt install -y libpam-radius-auth
cat > /etc/pam_radius_auth.conf <<'EOF'
${server}:${authPort}   ${secret}   5
EOF
chmod 600 /etc/pam_radius_auth.conf
# /etc/pam.d/sshd: add above "@include common-auth"
sed -i '/^@include common-auth/i auth [success=done new_authtok_reqd=done default=ignore] pam_radius_auth.so' /etc/pam.d/sshd
${sshdNotes}`,
    tacacs: `apt install -y libpam-tacplus
# /etc/pam.d/sshd: add above "@include common-auth"
sed -i '/^@include common-auth/i auth [success=done default=ignore] pam_tacplus.so server=${server} secret=${tacacsKey} login=login' /etc/pam.d/sshd
${sshdNotes}`,
  }),
  guide: guide('Debian 12 / Ubuntu 22.04 or later', 'libpam-radius-auth (libpam-tacplus for TACACS+)'),
};

export const linuxRhel = {
  key: 'linux-rhel',
  label: 'Linux: RHEL 9 / Rocky / Alma',
  category: 'Server',
  protocols: ['RADIUS'],
  notes: 'pam_radius comes from EPEL; SELinux needs authlogin_radius on.',
  ...profile,
  snippet: ({ server, authPort, secret }) => ({
    radius: `dnf install -y epel-release && dnf install -y pam_radius
cat > /etc/pam_radius.conf <<'EOF'
${server}:${authPort}   ${secret}   5
EOF
chmod 600 /etc/pam_radius.conf      # older builds read /etc/raddb/server instead
setsebool -P authlogin_radius on
# /etc/pam.d/sshd: add above "auth       substack     password-auth"
sed -i '0,/^auth.*substack.*password-auth/s//auth       [success=done new_authtok_reqd=done default=ignore] pam_radius_auth.so\\n&/' /etc/pam.d/sshd
${sshdNotes}`,
    tacacs: '# TACACS+ PAM is not packaged for RHEL 9; use RADIUS.',
  }),
  guide: guide('RHEL 9 / Rocky / AlmaLinux 9', 'pam_radius from EPEL'),
};
