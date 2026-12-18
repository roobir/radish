// Linux servers, checked against the distro package archives (December 2026):
//   RHEL 9 / Rocky / Alma   EPEL pam_radius 2.0.0-4.el9 (Message-Authenticator backported),
//                           config /etc/pam_radius.conf. EPEL 9 has no TACACS+ PAM package.
//   Debian 12, Ubuntu 22.04 / 24.04    libpam-radius-auth 2.0.x, config /etc/pam_radius_auth.conf
//   Debian 13, Ubuntu 26.04            libpam-radius-auth 3.0.0 (adds require_message_authenticator)
//   libpam-tacplus ships only in Ubuntu 22.04 (universe); not in Debian 12/13 or Ubuntu 24.04.
// PAM only checks the password, so each person still needs a local account (or one from SSSD/AD).
// Two roles, both decided in Radish: pam_radius sends the PAM service as NAS-Identifier (set
// explicitly with client_id=), so SSH logins arrive as "sshd" and sudo as "sudo". Admins pass
// both; read-only users only pass "sshd", so Radish refuses their sudo. Everyone Radish manages
// is in the local group radish-users, which sudoers allows to ask; their local passwords are
// locked, so when Radish refuses (or is down) sudo fails closed. root keeps its local password.

const sshdNotes = `printf 'UsePAM yes\\nKbdInteractiveAuthentication yes\\n' > /etc/ssh/sshd_config.d/50-radish.conf
sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh)`;

// sudo for members of radish-users, with the password checked by Radish (NAS-Identifier "sudo").
const sudoers = `groupadd -f radish-users
printf '%%radish-users ALL=(ALL:ALL) ALL\\n' > /etc/sudoers.d/radish && chmod 440 /etc/sudoers.d/radish && visudo -cf /etc/sudoers.d/radish`;

// Every person Radish manages needs a local account of the same name: pam_radius only checks the
// password, so without the account the login fails even though Radish logs a Pass. usermod -L
// locks the local password, so only Radish can authenticate them and sudo fails closed.
const ACCOUNTS_MARKER = '# --- Per person: the local account (repeat for every Radish user) ---';
const accounts = `${ACCOUNTS_MARKER}
useradd -m -s /bin/bash -G radish-users alice   # exactly the user name in Radish (case matters)
usermod -L alice                                # lock the local password: only Radish checks it
passwd -S alice                                 # check: shows LK / L (locked)
# An account that already exists:
usermod -aG radish-users alice && usermod -L alice
# Never lock root or your break-glass admin: they keep their local password.`;

const RADIUS_LINE = (service) => `auth [success=done new_authtok_reqd=done default=ignore] pam_radius_auth.so client_id=${service}`;

const guide = (distro, install) => ({
  summary: `SSH and sudo on ${distro} are checked by Radish: admins log in and use sudo, read-only users log in without sudo. Linux accounts stay on the server.`,
  prerequisites: [`${distro} with root access and a console session open while you change PAM.`, 'Radish reachable from the server (UDP 1812).', `Package: ${install}.`],
  steps: [
    { title: 'Add the server in Radish', text: 'Network devices → New, device type as below, address = the server IP (or the subnet as a CIDR for a whole VM range, with one shared secret).' },
    { title: 'Create the policy', text: 'Policy tab → create the suggested set: "Admins" (server-admins) may log in and use sudo; "Read-only" (server-readonly) matches only when radius.NAS-Identifier is sshd, so their sudo falls to Default and is refused.' },
    { title: 'Configure PAM, sudo and SSH', text: 'Run the block below as root. SSH and sudo ask Radish first; root\'s local password keeps working.', code: 'radius', until: ACCOUNTS_MARKER },
    { title: 'Create each person locally, add them to radish-users and lock them', text: 'Do not skip this: pam_radius only checks the password, so a person without a local account cannot log in even though Live logs shows Pass. Per person, as root: create the account with exactly the user name they have in Radish, add it to radish-users (sudo is allowed for that group) and lock it with usermod -L so its local password can never be used; Radish then decides both the login and sudo. For an account that already exists, add the group and lock it. With SSSD or an AD join the accounts already exist: add the people to radish-users and leave their passwords to the directory.', code: 'radius', from: ACCOUNTS_MARKER },
  ],
  verify: [
    'An admin: ssh alice@server works and sudo -v asks for the password and succeeds; Live logs shows two Pass entries (NAS-Identifier sshd, then sudo).',
    'A read-only user: ssh works, sudo -v says "Sorry, try again"; Live logs shows a Fail with the Default rule for NAS-Identifier sudo.',
    'Someone in neither group gets "Permission denied" at SSH.',
  ],
  gotchas: [
    'pam_radius only authenticates: a user without a local or SSSD account cannot log in, even though Radish logs a Pass. Create the account, add it to radish-users and lock it (usermod -L).',
    'A locked account (usermod -L) blocks only the local password; it still logs in through Radish. Do not expire it (usermod -e) or give it the nologin shell, or Radish logins fail too. SSH accepts a locked account only with UsePAM yes (the block sets it); without it sshd refuses locked accounts itself.',
    'Test in a second session before closing the first; a PAM typo can lock out SSH and sudo. root on the console is not affected.',
    'The read-only rule relies on NAS-Identifier; keep client_id=sshd and client_id=sudo in the PAM lines.',
    'SSH keys skip PAM authentication: a read-only user with a key still logs in, but sudo still asks Radish.',
    'Keep the server file mode 600: it holds the RADIUS secret.',
    'If the server has several addresses, Radish sees the one on the route to it; add that address (or the subnet) as the device.',
  ],
});

const profile = {
  radiusProfiles: [
    { name: 'Linux admin (SSH + sudo)', attributes: [], description: 'Accept: SSH login and sudo (the server sends NAS-Identifier sshd or sudo)' },
    { name: 'Linux read-only (SSH, no sudo)', attributes: [], description: 'Accept: SSH login only; the policy rule matches NAS-Identifier sshd' },
  ],
  shellProfiles: [{ name: 'Linux login (accept)', default_priv: 1, max_priv: 15, attributes: [] }],
  commandSets: [],
};

export const linuxDebian = {
  key: 'linux',
  label: 'Linux: Debian / Ubuntu',
  category: 'Server',
  protocols: ['RADIUS', 'TACACS+'],
  notes: 'libpam-radius-auth (Debian main, Ubuntu universe): Radish checks SSH and sudo, so admins and read-only users are told apart there. TACACS+ PAM (login only) is packaged only for Ubuntu 22.04.',
  ...profile,
  snippet: ({ server, authPort, secret, tacacsKey }) => ({
    radius: `apt-get update && apt-get install -y libpam-radius-auth
printf '%s\\n' '${server}:${authPort}   ${secret}   5' > /etc/pam_radius_auth.conf
chmod 600 /etc/pam_radius_auth.conf
# If apt or pam-auth-update offers to enable RADIUS for every service, decline: only sshd and sudo are wired here.
# Debian 13 / Ubuntu 26.04 (pam_radius 3.x): you may append require_message_authenticator to both PAM lines.
grep -q pam_radius_auth /etc/pam.d/sshd || sed -i '/^@include common-auth/i ${RADIUS_LINE('sshd')}' /etc/pam.d/sshd
grep -q pam_radius_auth /etc/pam.d/sudo || sed -i '/^@include common-auth/i ${RADIUS_LINE('sudo')}' /etc/pam.d/sudo
${sudoers}
${sshdNotes}
${accounts}`,
    tacacs: `# Ubuntu 22.04 only: libpam-tacplus is not packaged for Debian 12/13 or Ubuntu 24.04+ (use RADIUS there).
apt-get update && apt-get install -y libpam-tacplus
sed -i '/^@include common-auth/i auth [success=done default=ignore] pam_tacplus.so server=${server} secret=${tacacsKey} login=pap' /etc/pam.d/sshd
${sshdNotes}`,
  }),
  guide: guide('Debian 12 / 13, Ubuntu 22.04 / 24.04', 'libpam-radius-auth (Ubuntu: universe; libpam-tacplus on 22.04 only)'),
};

export const linuxRhel = {
  key: 'linux-rhel',
  label: 'Linux: RHEL 9 / Rocky / Alma',
  category: 'Server',
  protocols: ['RADIUS'],
  notes: 'pam_radius from EPEL 9 (2.0.0-4 or later sends Message-Authenticator), config /etc/pam_radius.conf. Radish checks SSH and sudo, so admins and read-only users are told apart there. No TACACS+ PAM package for RHEL 9.',
  ...profile,
  snippet: ({ server, authPort, secret }) => ({
    radius: `# EPEL: Rocky / Alma ship epel-release; RHEL needs the release RPM from Fedora.
dnf install -y epel-release || dnf install -y https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm
dnf install -y pam_radius
printf '%s\\n' '${server}:${authPort}   ${secret}   5' > /etc/pam_radius.conf
chmod 600 /etc/pam_radius.conf
# SELinux: allow logins to talk RADIUS when the policy has that boolean.
getsebool authlogin_radius >/dev/null 2>&1 && setsebool -P authlogin_radius on
grep -q pam_radius_auth /etc/pam.d/sshd || sed -i '0,/^auth.*substack.*password-auth/s//${RADIUS_LINE('sshd')}\\n&/' /etc/pam.d/sshd
grep -q pam_radius_auth /etc/pam.d/sudo || sed -i '0,/^auth.*include.*system-auth/s//${RADIUS_LINE('sudo')}\\n&/' /etc/pam.d/sudo
${sudoers}
${sshdNotes}
${accounts}`,
    tacacs: '# TACACS+ PAM is not packaged for RHEL 9 (EPEL has no pam_tacplus); use RADIUS.',
  }),
  guide: guide('RHEL 9 / Rocky / AlmaLinux 9', 'pam_radius from EPEL 9'),
};
