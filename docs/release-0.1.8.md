# Radish 0.1.8

A fix and hardening release. RADIUS and TACACS+ decisions are unchanged: same policy sets, same
rules, same attributes returned. No configuration change is needed to upgrade.

## Fixed

| Problem in 0.1.7 | Effect | Now |
|---|---|---|
| A GUI request with a broken `%`-escape in a cookie, or an unparsable request target, threw outside the request handler | The whole process stopped: GUI, RADIUS and TACACS+ (Kubernetes restarted it; repeated requests kept it down) | The request gets 400 or is treated as having no cookie; nothing else is affected |
| An AD / LDAP source pointing at something that is not LDAP (wrong port, `ldap://` to an LDAPS port, tampering) | The same: the process stopped, including on *Test connection* | That one LDAP request fails with "LDAP server sent an invalid reply; check the URL, port and ldap:// vs ldaps://" |
| The Simulator ran the real sign-in path | A wrong password in the Simulator counted toward the user's lockout and could lock them out; runs added rule hits | Simulations change no counter, timestamp or hit. An AD bind in a simulation is still a real bind, so AD itself counts a wrong password |
| The GUI used the TCP peer address as the client address | Behind an ingress every admin had the proxy's address: the sign-in lockout could block everyone for 5 minutes and the audit trail showed the proxy | `RADISH_TRUSTED_PROXIES` (below) |

## Hardening

- Sign-in and first-run setup refuse requests from another origin (login CSRF).
- TOTP enrolment needs the current password; an enrolled device is replaced only after a superadmin reset.
- The live log stream ends within 25 s when its session expires, signs out or the admin is disabled.
- A JSON import whose rule names a RADIUS profile, shell profile or command set that does not exist is refused and rolled back (0.1.7 imported the rule without a result, so every login through it was rejected). Imported users are checked against the same rules as the form; switching PEAP off in an import removes the stored NT hash at once.
- CSV log export also defuses a leading tab or carriage return (CSV formula injection).
- FreeRADIUS restart back-off starts again at 2 s after a run of 10 minutes or more.
- The policy engine refuses any protocol it has no result type for, instead of treating it as RADIUS.

## New settings

| Where | Default | What it does |
|---|---|---|
| `RADISH_TRUSTED_PROXIES` (env) | empty = socket address, as before | IPs or CIDRs of the ingress / reverse proxy. Only from those is `X-Forwarded-For` believed, walked from the right, so a client cannot forge its address |
| *Settings → Time zone* | empty = server clock, as before | IANA zone (e.g. `Asia/Dubai`) for `time.hour` and `time.weekday` conditions. The scratch image's clock is UTC |
| *Settings → Syslog CA certificate* | empty = public CAs | PEM bundle to trust for syslog over TLS, for a SIEM behind an internal CA |

The dashboard shows **Security warnings** when an enabled AD / LDAP source uses `ldap://` (passwords
in clear text); the LDAP *Test* dialog shows the same warning.

## FortiGate guide

From a field fix on FortiGate-VM 7.6.9 (RADIUS admins and read-only both working):

- The admin block is now a separate step: FortiOS asks for the signed-in admin's own password while
  it saves an administrator, and in one paste the next line was taken as that password.
- The guide names the GUI admin type: **Match all users in a remote server group**. The GUI
  default, *Match a user on a remote server group*, lets only one user name sign in.
- The FortiGate user group in `remote-group` is explained as a FortiGate label; rights come from
  the Radish policy set (admins → `super_admin`, read-only → `radish_readonly`, then deny).
- New gotchas: one wildcard admin only (the first in the list wins), and no `config match` on the
  user group.

## Groundwork for OpenID Connect (nothing exposed yet)

Every internal user gets a **User ID**: a random UUID set by Radish, shown read-only on the user,
kept across renames, exported and imported with the user. It will be the OIDC `sub` claim. Users
also get optional **Display name** and **Email** fields.

## Upgrade and rollback

- On the first start of 0.1.8 the database gains three user columns (`uuid`, `email`,
  `display_name`), every existing user gets a UUID once, and a unique index plus two triggers are
  created (one assigns a UUID to any new user, one refuses any change to it). Nothing else changes.
- Rolling back to 0.1.7 is safe: 0.1.7 ignores the extra columns, and the triggers keep giving
  users it creates a UUID.
- Behind a proxy that rewrites the `Host` header, the new origin check would refuse sign-in. Every
  GUI change already had this check in 0.1.7, so a working 0.1.7 GUI is not affected.

## Test before production

1. Sign in to the GUI; save a device; open *Live logs* (the stream stays connected).
2. A device login over RADIUS (F5, FortiGate) and over TACACS+ passes and shows in *Live logs*.
3. *Identities → Internal users*: open a user and check the User ID; rename a user and check that it stays.
4. *Policy → Simulator* with a wrong password: the user's lockout counter does not change.
5. *Settings*: export the configuration and import it again.
