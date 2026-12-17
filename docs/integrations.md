# Device integrations: what is confirmed and where it comes from

The step-by-step guides and paste blocks live in the GUI: **Work Centers › Device types**, and
the per-device **Configuration** tab. This page records the vendor facts they rely on, checked
against vendor documentation in December 2026, so a reviewer can trace each one.

Status: **lab** = proven against a real device. **docs** = matches current vendor documentation
and Radish's own end-to-end test (a real FreeRADIUS answering a simulated device), but not yet
on that vendor's hardware.

| Platform | Protocols | Status | Role comes from |
|---|---|---|---|
| F5 BIG-IP | RADIUS, TACACS+ | lab | `F5-LTM-User-Role` / `F5-LTM-User-Info-1` |
| labber-pve | RADIUS | lab | `Class` |
| Palo Alto PAN-OS 11.2 firewall | RADIUS, TACACS+ | docs | `PaloAlto-Admin-Role` (25461/1) |
| Palo Alto Panorama 11.2 | RADIUS, TACACS+ | docs + e2e test | `PaloAlto-Panorama-Admin-Role` (25461/3) |
| Check Point Gaia R81.20 / R82 | RADIUS, TACACS+ | docs | `CP-Gaia-User-Role` (2620/229), `CP-Gaia-SuperUser-Access` (2620/230) |
| Check Point SmartConsole R81.20 / R82 | RADIUS | docs | permission profile on the administrator object |
| FortiGate FortiOS 7.6.6+ | RADIUS, TACACS+ | docs + field (RADIUS on FortiGate-VM 7.6.9) | `Fortinet-Access-Profile` (12356/6), TACACS+ `admin_prof` |
| Proxmox VE 8 / 9 | RADIUS (via PAM) | docs | PVE groups `server-admins` (PVEAdmin), `server-readonly` (PVEAuditor) |
| RHEL 9 / Rocky / Alma | RADIUS | docs + e2e test | Radish policy on `NAS-Identifier` (`sshd` / `sudo`) |
| Debian 12/13, Ubuntu 22.04/24.04 | RADIUS (+TACACS+ login on 22.04) | docs + e2e test | Radish policy on `NAS-Identifier` (`sshd` / `sudo`) |

## Rules that apply to every device

- **Use PAP, or Radish's EAP methods.** Radish stores only password hashes, so RADIUS CHAP and
  TACACS+ CHAP/MS-CHAP cannot work. Live logs gives the reason "CHAP is not supported". The PAN-OS
  and Panorama GUIs default to CHAP, so change the protocol to PAP.
- **Blast-RADIUS (CVE-2024-3596).** Radish's FreeRADIUS 3.2.11 adds Message-Authenticator to every
  reply and enforces it once a client has sent it (`require_message_authenticator = auto`). A
  device can be set to "yes" for strict mode. A device-side "require Message-Authenticator"
  option is safe to turn on.
- **One device per source address.** Radish identifies a device by the IP its packets come from,
  not by NAS-IP-Address. HA peers and cluster members are separate devices, or one CIDR entry.

## Palo Alto (PAN-OS firewall and Panorama)

- **VSAs, vendor 25461:**
  - 1 PaloAlto-Admin-Role
  - 2 PaloAlto-Admin-Access-Domain
  - 3 PaloAlto-Panorama-Admin-Role
  - 4 PaloAlto-Panorama-Admin-Access-Domain
  - 5 PaloAlto-User-Group

  The FreeRADIUS 3.2.11 `dictionary.paloalto` matches this table.
- **TACACS+:** the same names as AV pairs. The device authorizes with `service=PaloAlto`,
  `protocol=firewall`.
- **Panorama reads only the Panorama attributes.** Sending the firewall role gives
  "authenticated, but no role".
- **Panorama keeps its own profiles** under `set panorama server-profile …` and
  `set panorama authentication-profile …`. It is bound to login with
  `set deviceconfig system authentication-profile …`. `set shared …` on Panorama is what gets
  pushed to firewalls.
- **Allow List `all`; leave "Retrieve user group from RADIUS" off.** With it on, PAN-OS matches
  `PaloAlto-User-Group` against the allow list.
- **Test from the device:** `test authentication authentication-profile <profile> username <u> password`.
- **The PAN-OS CLI has no comment syntax.** The paste blocks contain commands only.
- **Sources:**
  - [Panorama: Configure RADIUS authentication for Panorama administrators](https://docs.paloaltonetworks.com/panorama/administration/configure-administrative-access-to-panorama/configure-administrative-accounts-and-authentication/configure-radius-authentication-for-panorama-administrators)
  - [PAN-OS RADIUS VSAs](https://docs.paloaltonetworks.com/ngfw/administration/authentication/authentication-types/radius)
  - [PAN-OS TACACS+ VSAs](https://docs.paloaltonetworks.com/ngfw/administration/authentication/authentication-types/tacacs)
  - [PAN-OS 12.1 set commands (panorama server-profile radius / authentication-profile)](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-changes/new-set-commands-12-1)

## Check Point (Gaia R81.20 / R82)

- **Add a RADIUS server:**
  `add aaa radius-servers priority <n> host <ip> port <port> secret <s> timeout <1-50>`.
  Global settings: `set aaa radius-servers default-shell|super-user-uid <0|96>|NAS-IP`.
- **Add a TACACS+ server:** `add aaa tacacs-servers priority <1-20> server <ipv4> key <k> timeout <1-60>`,
  then `set aaa tacacs-servers state on` and `user-uid <0|96>`. Gaia has no TACACS+ port option,
  so Radish must answer on TCP 49.
- **CP-Gaia-User-Role** is a comma-separated list of Gaia role names that must exist on Gaia.
  **CP-Gaia-SuperUser-Access** 1 allows expert access.
- **TACACS+ users** start in TACP-0 and raise their level with `tacacs_enable`. Radish checks the
  requested level against the shell profile's maximum privilege.
- **Sources:**
  - [Gaia R81.20: RADIUS servers](https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_Gaia_AdminGuide/Content/Topics-GAG/RADIUS-Servers.htm)
  - [Gaia R81.20: TACACS+ servers](https://sc1.checkpoint.com/documents/R81.20/WebAdminGuides/EN/CP_R81.20_Gaia_AdminGuide/Content/Topics-GAG/TACACS-Servers.htm)
  - [sk72940: Gaia RADIUS VSAs (R81.20, R82)](https://support.checkpoint.com/results/sk/sk72940)

## Fortinet (FortiOS 7.6)

- **Wildcard admin:**
  `set remote-auth enable` → `set accprofile <default>` → **`set vdom "root"`** →
  `set wildcard enable` → `set remote-group <group>` → `set accprofile-override enable`.
  The VDOM must be set before `remote-group`, or FortiOS answers "The remote-group is not in the
  admin's VDOM". On a multi-VDOM unit, configure the admin in `config global` and the user group
  in its VDOM.
- **Admin type:** "Match all users in a remote server group" (`wildcard enable`). The GUI default,
  "Match a user on a remote server group" (`wildcard disable`), lets only the one user name in the
  form sign in; every other Radish user is refused although Radish sends Access-Accept.
- **Paste in two parts:** FortiOS asks for the signed-in admin's own password while it saves an
  administrator (seen on 7.6.9, GUI and CLI). Paste the RADIUS server, user group and admin profile
  first, then the `config system admin` block on its own, and type the password when asked.
- **The user group is a FortiGate label:** `remote-group` names the FortiGate user group that
  holds the RADISH server, not a Radish group. Keep it without `config match` entries. Who signs
  in, and with which profile, is decided by the Radish policy set (admins → `super_admin`,
  read-only → `radish_readonly`, then a deny rule). Use one wildcard admin: with several on the
  same server FortiOS gives every user the first in the list.
- **RADIUS:** `Fortinet-Access-Profile` (12356/6) names the admin profile, and
  `Fortinet-Vdom-Name` (12356/3) names the VDOM when `vdom-override` is enabled.
- **TACACS+:** `config user tacacs+` with `authen-type pap` and `authorization enable`. The
  FortiGate asks with `service=fortigate` and reads `admin_prof`, `memberof` and `vdom`.
- **Test from the device:** `diagnose test authserver radius <server> pap <user> <password>`.
- **Sources:**
  - [FortiOS 7.6.0 CLI: config system admin](https://docs.fortinet.com/document/fortigate/7.6.0/cli-reference/390485493/config-system-admin)
  - [FortiOS 7.6.6: Remote authentication for administrators](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/766272/remote-authentication-for-administrators)
  - [FortiOS 7.6.6: TACACS+ VSA attributes](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/756731/remote-administrators-with-tacacs-vsa-attributes)
  - [FortiOS 7.6.6: RADIUS VSAs](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/952303/radius-avps-and-vsas)
  - [FortiOS 7.6.6: Configuring wildcard admin accounts](https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/747268/configuring-wildcard-admin-accounts)
  - [Fortinet Community: Remote vs Remote and wildcard admin](https://community.fortinet.com/t5/FortiGate/Technical-Tip-Remote-vs-Remote-and-wildcard-admin/ta-p/261074)

## Linux servers (dnf / apt)

| Distro | Package | Config file | Message-Authenticator |
|---|---|---|---|
| RHEL 9 / Rocky / Alma | `pam_radius` 2.0.0-4.el9 (EPEL 9) | `/etc/pam_radius.conf` | sent (backport, Bugzilla #2365229) |
| Debian 12, Ubuntu 22.04 | `libpam-radius-auth` 2.0.0 | `/etc/pam_radius_auth.conf` | not sent |
| Ubuntu 24.04 | `libpam-radius-auth` 2.0.1 (universe) | `/etc/pam_radius_auth.conf` | not sent |
| Debian 13, Ubuntu 26.04 | `libpam-radius-auth` 3.0.0 | `/etc/pam_radius_auth.conf` | sent; `require_message_authenticator` option |

- **TACACS+ PAM** (`libpam-tacplus`) is packaged only for Ubuntu 22.04. It is not in Debian 12
  or 13, Ubuntu 24.04, or EPEL 9, so use RADIUS on those.
- **PAM checks only the password.** The account (local, SSSD or an AD join) stays on the server.
  SSH keys skip PAM authentication.
- **Two roles, decided in Radish.** pam_radius sends the PAM service name as `NAS-Identifier`
  when `client_id` is not set (pam_radius USAGE); the paste blocks set it explicitly
  (`client_id=sshd`, `client_id=sudo`). The suggested policy accepts `server-admins` for both and
  `server-readonly` only for `sshd`, so a read-only user's sudo falls to Default and is refused.
  sudoers lets the local group `radish-users` ask; their local passwords are locked, so sudo fails
  closed when Radish refuses or is down.
- **Proxmox VE cannot take a role over PAM.** The two roles are PVE groups with the same names as
  the Radish groups (`server-admins` = PVEAdmin on `/`, `server-readonly` = PVEAuditor on `/`);
  Radish decides who may log in, the PVE group decides what they can do. Keep the two in step.
- **For Debian 12 and Ubuntu 22.04/24.04 clients** (no Message-Authenticator), leave the device
  at "auto" in Radish. Don't use "yes".
- **Sources:**
  - [Fedora packages: pam_radius (EPEL 9)](https://packages.fedoraproject.org/pkgs/pam_radius/pam_radius/epel-9.html)
  - [Debian: libpam-radius-auth](https://packages.debian.org/search?keywords=libpam-radius-auth)
  - [Ubuntu: libpam-radius-auth](https://packages.ubuntu.com/search?keywords=libpam-radius-auth)
  - [Ubuntu: libpam-tacplus](https://packages.ubuntu.com/search?keywords=libpam-tacplus)
  - [Upstream pam_radius (USAGE, Changelog)](https://github.com/FreeRADIUS/pam_radius)

## Still to prove in a lab

- PAN-OS 11.2 firewall and Panorama on real hardware. The policy and FreeRADIUS path is covered
  by the end-to-end test, and the CLI paths come from the PAN-OS docs.
- The Gaia `default-shell` value (`/etc/cli.sh`). Tab-complete it on your Gaia version.
- FortiGate TACACS+ with `admin_prof` on 7.6.6.
- Whether RHEL 9's `selinux-policy` has the `authlogin_radius` boolean. The paste block only sets
  it if it exists.
- sudo through pam_radius on RHEL 9 and Ubuntu 24.04 (the sudo PAM file layout the sed expects).
- Proxmox VE 8/9 with the `server-admins` / `server-readonly` groups.
