# Radish as an OpenID Connect provider

Radish 0.2.0 adds single sign-on for web applications. An application such as Jenkins, Forgejo or Swimlane
sends the browser to Radish, the person signs in once, and Radish returns signed tokens that say
who they are and which role the policy gave them for that application.

## How a sign-in is decided

An OIDC sign-in goes through the same policy engine as a RADIUS or TACACS+ login:

| Condition attribute | Value for an OIDC sign-in |
|---|---|
| `request.protocol` | `oidc` |
| `request.service` | `app-login` |
| `request.method` | `password` (sign-in page), `sso` (existing session), `refresh` (token refresh) |
| `device.name` | the application's name in *Applications (OIDC)* |
| `device.vendor` | the application type: `jenkins`, `forgejo`, `swimlane`, `generic-oidc` |
| `oidc.client_id`, `oidc.scope` | the client ID and the requested scopes |

The first matching policy set picks the identity sources (internal users, AD/LDAP), then the
first matching rule returns an **OIDC result** (*Policy › App profiles (OIDC)*): accept or reject,
and the values of the `roles` claim. A rule with no OIDC result rejects, like a RADIUS rule with no
RADIUS profile. The lab seed has an *Applications (OIDC)* policy set; *Device types › Jenkins /
Forgejo / Swimlane › Policy* creates one per application.

The policy runs again on **every single sign-on and every token refresh**. A user who is disabled,
expired, locked, deleted or moved out of the group loses the application at the next refresh (the
access token lifetime, 10 minutes by default), not when the refresh token runs out.

## Endpoints

With `RADISH_OIDC_ISSUER=https://sso.example.com`:

| Endpoint | URL |
|---|---|
| Discovery | `https://sso.example.com/.well-known/openid-configuration` |
| Authorization | `/oidc/authorize` (GET and POST) |
| Token | `/oidc/token` |
| Userinfo | `/oidc/userinfo` (GET and POST, Bearer token) |
| JWKS | `/oidc/jwks` |
| End session (RP-initiated logout) | `/oidc/logout` |
| Sign-in page | `/oidc/login` |

All of them are served on the **OIDC-only listener** (`RADISH_OIDC_PORT`, default 8081), which
serves nothing else: no admin GUI and no `/api`. Publish that port (or the two path prefixes
`/oidc` and `/.well-known`) to the network where browsers and applications are. Keep the GUI port
private. The same routes also answer on the GUI port, so a one-port lab works.

## What Radish supports

| | |
|---|---|
| Flow | Authorization code (`response_type=code`, `response_mode=query`). No implicit or hybrid flow |
| PKCE | S256 only (`plain` is refused). Required by default per application; always required for public clients |
| Client authentication | `client_secret_basic`, `client_secret_post`, or `none` for public clients |
| Signing | RS256, RSA 2048. *Applications › Rotate signing key* adds a key and keeps the previous one in the JWKS |
| Grants | `authorization_code`, `refresh_token` |
| Scopes | `openid` (required), `profile`, `email`, `groups`, `offline_access` |
| Prompt | `none` (returns `login_required` without a session), `login` (always asks for the password), `consent` and `select_account` are accepted; first-party apps are never asked for consent |
| Also | `nonce`, `max_age`, `auth_time`, `at_hash`, the `iss` authorization response parameter (RFC 9207) |
| Not supported | Dynamic client registration, request objects, `claims` parameter, back-channel logout, device flow, `client_credentials` |

## Claims

| Claim | When | Value |
|---|---|---|
| `sub` | always | A stable UUID. Internal users: their User ID, which never changes, even across renames. AD/LDAP users: a name-based UUID of the source and lower-cased user name |
| `roles` | always | The roles of the matched rule's OIDC result, e.g. `["jenkins-admin"]` |
| `preferred_username`, `name` | scope `profile` | User name; display name (internal) or `displayName` (AD/LDAP), else the user name |
| `email`, `email_verified` | scope `email`, if known | Email (internal) or `mail` (AD/LDAP). `email_verified` is `true` because an admin or the directory set it |
| `groups` | scope `groups` | Internal groups, or the AD/LDAP group CNs, filtered by the application's *Groups claim filter* |

The ID token, the access token (a JWT, `typ: at+jwt`, RFC 9068) and userinfo carry the same claims,
so an application can read any of them.

## Lifetimes

| | Default | Where |
|---|---|---|
| ID and access token | 10 minutes | per application |
| Refresh token | 12 hours, rotated on every use, fixed end | per application (0 = no refresh tokens) |
| Authorization code | 60 seconds, single use | fixed |
| Sign-in page link | 15 minutes | fixed |
| Single sign-on session | 12 hours | `RADISH_OIDC_SESSION_HOURS` |

## Security choices

- **Redirect URIs are compared exactly.** No wildcards and no prefix matching (RFC 9700 2.1). An
  unknown client or an unregistered `redirect_uri` is shown as an error page; Radish never
  redirects there, so it cannot be used as an open redirector.
- **Codes are single use.** Presenting a code a second time is refused, and every token issued for
  it is revoked (RFC 6749 4.1.2).
- **Refresh tokens rotate.** Using an old refresh token again revokes the whole family, since one
  of the two holders must be an attacker (RFC 9700 4.14.2).
- **Secrets.** Client secrets are 256-bit random values, shown once and stored as SHA-256. The
  signing keys are encrypted with `RADISH_SECRET_KEY`. Session cookies and refresh tokens are stored
  only as hashes.
- **Sign-in page.** It is separate from the admin GUI: its own cookie (`HttpOnly`, `SameSite=Lax`,
  `__Host-` and `Secure` behind TLS), and requests from another origin are refused. The page
  calls `/oidc/login` with `fetch` and navigates itself, so the strict CSP stays as it is. A wrong
  password, an unknown user, a locked account and "no policy set" all get the same message. The
  reason is in Live logs. Wrong passwords count toward the user lockout in Settings, and an
  address is held off for 15 minutes after 20 failures.
- **A session belongs to the source that checked the password.** Single sign-on and refresh only
  continue when the policy set picks the same identity source. An AD user named like an internal
  user is never taken for them.
- **Live logs** record every sign-in, single sign-on, code exchange, refresh and logout (protocol
  OIDC), with the policy set, rule, result and the roles issued. Tokens are never logged.

## Known limits in 0.2.0

- Pending sign-ins and authorization codes are kept in memory. A restart in the middle of a
  sign-in means signing in again. Sessions and refresh tokens are in SQLite and survive restarts.
- There is no TOTP for end users yet; administrators keep theirs on the GUI.
- With `RADISH_OIDC_ISSUER` unset, the issuer follows each request's host. That is fine for a lab,
  but set it before connecting a real application.
