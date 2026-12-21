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
| Jenkins (OpenID Connect Authentication plugin 4.737) | OIDC | docs + plugin source | `roles` claim as Jenkins groups, Role-based Authorization Strategy |
| Forgejo 15 LTS / 17.0.4 | OIDC | docs + source | `roles` claim as the group claim: `--admin-group`, `--restricted-group` |
| Swimlane 0.1 | OIDC | source + e2e tests | no roles: the Radish policy decides who may sign in; `sub` + `name` |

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
- **Every person needs a local account (lab-confirmed on RHEL 9, December 2026).** pam_radius only
  checks the password; the user must exist on the server.
  - Create the account with exactly the user name it has in Radish:
    `useradd -m -s /bin/bash -G radish-users <user>`.
  - Lock it with `usermod -L <user>`, so its local password can never be used. Without this the
    login fails even though Radish logs a Pass.
  - A locked account still logs in through Radish, because sshd skips its own locked-account check
    when `UsePAM yes` is set.
  - Expiring the account (`usermod -e`) or giving it the `nologin` shell does block it.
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

## Applications over OpenID Connect

What every application gets from Radish is in [oidc.md](oidc.md). The facts below come from the
current vendor docs and, where the docs say nothing, from the vendor's source. All of it was
checked in December 2026.

### Jenkins (oic-auth 4.737, Jenkins 2.539+)

- **The plugin** is "OpenID Connect Authentication" (`oic-auth`). The latest release, 4.737, needs
  Jenkins 2.539. Earlier versions had advisories about missing audience and issuer checks and
  session fixation, so use the current one.
- **URLs on the Jenkins side:**
  - Redirect URI: `<jenkins-url>/securityRealm/finishLogin`.
  - Post-logout target: `<jenkins-url>/OicLogout`.
  - Register both exactly in *Applications (OIDC)*.
- **PKCE is off unless the `pkce` property is set**, and then it uses S256 (`properties/Pkce.java`).
  Radish requires PKCE by default, so the guide's YAML sets it.
- **Refresh, or Jenkins signs people out.** When the access token expires, Jenkins refreshes only if
  the provider lists `refresh_token` in `grant_types_supported` and gave a refresh token
  (`OicSecurityRealm.canRefreshToken`). Otherwise it sends the user back to sign in. Radish does
  both, and every refresh re-checks the policy.
- **Client authentication.** In well-known mode Jenkins picks `client_secret_basic` or
  `client_secret_post` from the discovery document (`OicServerWellKnownConfiguration`). Radish
  accepts both.
- **Logout.** With "logout from provider" on, Jenkins sends `id_token_hint`, `state` and
  `post_logout_redirect_uri` (from `postLogoutRedirectUrl`) to the `end_session_endpoint`.
- **Claims.**
  - `userNameField` defaults to `sub`; the guide sets `preferred_username`.
  - `groupsFieldName` is a JMESPath to a list of strings; the guide uses `roles`.
  - Groups become Jenkins authorities, visible at `/whoAmI/`.
- **Role-based Authorization Strategy** assigns roles to authorities with
  `entries: - group: "<name>"` (JCasC), matched by exact name.
- **Two plugins.** "OpenId Connect Authentication" (`oic-auth`) adds the realm. It is labelled
  **"Login with OpenID Connect"** and appears only once the plugin is installed and Jenkins has
  restarted. "Role-based Authorization Strategy" (`role-strategy`) adds **Role-Based Strategy** and
  *Manage and Assign Roles*. Installing only role-strategy gives no login option.
- **UI labels** (from the plugin resources):
  - **Discovery via well-known endpoint** and **Well-known configuration endpoint**;
  - **User name field name**, **Full name field name**, **Email field name**, **Groups field name**;
  - **Logout from OpenID Provider** and **Post logout redirect URL**;
  - the properties **Enable Proof Key for Code Exchange (PKCE)** and **Escape Hatch**.
- **Escape hatch.** The **Escape Hatch** property (Username, Secret, Group) is one local account.
  It works at `<jenkins-url>/login` at any time, also when the provider is unreachable. The secret
  is stored as a BCrypt hash, and it is not allowed in FIPS-140 mode. Jenkins runs one security
  realm at a time, so the old local user database is otherwise off.
- **"Could not extract credentials from request"** is thrown when the callback carries an OAuth error
  instead of a code (pac4j `OidcCredentialsExtractor` returns nothing for an error response). The
  reason is in the address bar (`error`, `error_description`) and in Radish Live logs.
- **Rollback without the GUI** (`config.xml` in `JENKINS_HOME`, Jenkins stopped):
  - Put back the realm `hudson.security.HudsonPrivateSecurityRealm` (`disableSignup`,
    `enableCaptcha`) and the authorization `hudson.security.FullControlOnceLoggedInAuthorizationStrategy`
    (`denyAnonymousReadAccess`). The class and field names come from Jenkins core.
  - Local accounts keep their `passwordHash`.
  - jenkins.io's documented fallback: delete `<securityRealm>` and `<authorizationStrategy>` and set
    `<useSecurity>false</useSecurity>`. That leaves Jenkins open until a realm is set again.
  - With Configuration as Code, change `jenkins.yaml` instead; it is applied at every start.
  - To switch a plugin off from the file system, create `plugins/<name>.jpi.disabled`.
  - [Disable access control](https://www.jenkins.io/doc/book/security/access-control/disable/) and
    [Managing plugins](https://www.jenkins.io/doc/book/managing/plugins/).
- **Sources:**
  - [Plugin page](https://plugins.jenkins.io/oic-auth/)
  - [Configuration reference](https://github.com/jenkinsci/oic-auth-plugin/blob/master/docs/configuration/README.md)
  - [Groups from the IdP](https://github.com/jenkinsci/oic-auth-plugin/blob/master/docs/howto/GROUPS_FROM_IDP.md)
  - [Source (OicSecurityRealm, Pkce, EscapeHatch)](https://github.com/jenkinsci/oic-auth-plugin/tree/master/src/main/java/org/jenkinsci/plugins/oic)
  - [Role-based Authorization Strategy](https://github.com/jenkinsci/role-strategy-plugin)

### Swimlane (0.1)

- **What it is.** An engineering workboard with a built-in MCP server
  ([github.com/roobir/swimlane](https://github.com/roobir/swimlane)). The web UI signs in with
  OIDC; Claude Code (MCP) uses Swimlane's own personal access tokens, never Radish.
- **Flow.** Authorization code with PKCE S256, scopes `openid profile`, public client by default
  (`client_secret_basic` when `OIDC_CLIENT_SECRET` is set). Redirect URI = `PUBLIC_URL` +
  `/auth/callback` (`src/http/oidc-client.js`).
- **ID token checks.** RS256 or ES256 via the JWKS (refreshed once on an unknown `kid`), `iss`
  equal to `OIDC_ISSUER`, `aud` contains the client ID, `exp`, `nbf`, `nonce`, and a non-empty
  `sub`. The user is keyed on `oidc:<sub>`, so Radish's stable per-person UUID keeps cards across
  renames.
- **Claims used.** `name`, else `preferred_username` (display name, set at first sign-in only).
  No roles, groups or email: the Radish rule that returns *Swimlane user* is the access control.
- **Errors** come back to Swimlane's sign-in page (`?signin_error=`), including `error` /
  `error_description` from Radish. An unreachable issuer shows "Single sign-on is unavailable".
- **Rollback.** Swimlane's break-glass administrator (`ADMIN_PASSWORD_HASH`, scrypt) signs in
  without Radish; it is a separate user and cannot act as anyone else.

### Forgejo (15.0 LTS and 17.0.4)

- **The authentication source** is `forgejo admin auth add-oauth --provider openidConnect` with
  `--auto-discover-url <issuer>/.well-known/openid-configuration`. In the web UI it is
  *Site administration › Identity & access › Authentication sources › Add authentication source*,
  with type OAuth2 and provider OpenID Connect.
- **Callback URL** = `ROOT_URL` + `user/oauth2/<source name>/callback`, with the name
  path-escaped (`services/auth/source/oauth2/providers.go`). Renaming the source changes the URL.
- **PKCE.** Forgejo sends S256 to `openidConnect` sources (`routers/web/auth/oauth.go`,
  `generateCodeChallenge`).
- **Claims.** They come from the ID token, merged with userinfo after its `sub` is checked (goth
  `providers/openidConnect`). Keep `[oauth2_client] USERNAME` at its default, `nickname`: goth
  falls back from `nickname` to `preferred_username`, which Radish sends. Forgejo 15 has no
  `preferred_username` value (only `userid`, `nickname`, `email`; checked on branch v15.0/forgejo).
- **Group claim** (`--group-claim-name roles`):
  - A list is used as it is; a string is split on commas.
  - `--admin-group` and `--restricted-group` set or clear those flags on **every** sign-in
    (`getUserAdminAndRestrictedFromGroupClaims`).
  - `--group-team-map` maps groups to organisation teams.
- **`OPENID_CONNECT_SCOPES`** in `app.ini`, when set, replaces the source's own scopes.
- **Rollback** (from the source):
  - The CLI cannot deactivate a source; the web UI checkbox "This authentication source is
    activated" can.
  - `forgejo admin auth delete` refuses while users or linked accounts still use the source ("still
    in use"). Convert those users first: *User accounts › Edit › Authentication source "Local"*. A
    user removes a link under *Settings › Security › Linked accounts*.
  - Local accounts (`LoginSource` 0) and linked accounts keep signing in with their password, so
    there is no lock-out while `ENABLE_INTERNAL_SIGNIN` stays true (the default).
- **Account linking.** `ACCOUNT_LINKING = login` asks an existing user to confirm with their Forgejo
  password once. `auto` links by user name or email without asking. Accounts are created on first
  sign-in only with `ENABLE_AUTO_REGISTRATION = true`.
- **Sources:**
  - [Command line: admin auth](https://forgejo.org/docs/latest/admin/command-line/)
  - [Config cheat sheet: oauth2_client](https://forgejo.org/docs/latest/admin/config-cheat-sheet/)
  - [OIDC group mappings](https://forgejo.org/docs/latest/admin/advanced/oidc-group-mappings/)
  - [Forgejo source](https://codeberg.org/forgejo/forgejo) (`services/auth/source/oauth2`, `routers/web/auth/oauth.go`, branch v17.0/forgejo)

## Still to prove in a lab

- PAN-OS 11.2 firewall and Panorama on real hardware. The policy and FreeRADIUS path is covered
  by the end-to-end test, and the CLI paths come from the PAN-OS docs.
- The Gaia `default-shell` value (`/etc/cli.sh`). Tab-complete it on your Gaia version.
- FortiGate TACACS+ with `admin_prof` on 7.6.6.
- Whether RHEL 9's `selinux-policy` has the `authlogin_radius` boolean. The paste block only sets
  it if it exists.
- sudo through pam_radius on RHEL 9 and Ubuntu 24.04 (the sudo PAM file layout the sed expects).
- Proxmox VE 8/9 with the `server-admins` / `server-readonly` groups.
- Jenkins and Forgejo against a real instance. The flows, claims and URLs follow their source
  code, and Radish's own end-to-end tests play the relying party.
