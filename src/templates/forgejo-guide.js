// Device types › Forgejo › Guide: the steps in the order that works, with Forgejo's own labels
// (checked against the v17 locale and source, December 2026), the checks, the usual mistakes
// and the rollback. The paste block (app.ini + CLI, then the rollback after ROLLBACK_MARKER) is
// in forgejo.js; steps show its two halves with until / from.

export const ROLLBACK_MARKER = '# --- Rollback: back to Forgejo sign-in only ---';

export default {
  summary: 'Forgejo sign-in goes to Radish over OpenID Connect. Radish decides who may sign in and returns forgejo-admin, forgejo-user or forgejo-restricted; Forgejo sets site admin and restricted users from it on every sign-in.',
  prerequisites: [
    'Forgejo 15 LTS or later (checked against 15.0.13 and 17.0.4) with ROOT_URL set to the address people use. Nothing to install: OpenID Connect sources are built in.',
    'A shell where the forgejo command runs as the Forgejo user (in Docker: docker exec -u git <container> forgejo ...), or a site administrator account for the web UI.',
    'Forgejo and the browsers reach the Radish issuer URL over HTTPS.',
    'RADISH_OIDC_ISSUER set on Radish and the OIDC port (/oidc, /.well-known) published through your ingress.',
    'A local Forgejo admin account that stays as break-glass: local sign-in keeps working next to Radish.',
  ],
  steps: [
    { title: 'Register Forgejo in Radish', text: 'Work Centers › Applications (OIDC) › New. Name: forgejo. Client ID: forgejo. Application type: Forgejo (not the default "Other OIDC application": the policy matches on the type). Redirect URI: <forgejo-url>/user/oauth2/radish/callback, where <forgejo-url> is ROOT_URL without the trailing slash and radish is the source name used below (change both together). No post-logout URI: Forgejo does not sign out of the provider. Keep "Require PKCE (S256)" on (Forgejo sends it). Create, then copy the client secret Radish shows once.' },
    { title: 'Create the policy', text: 'Device types › Forgejo › Policy › Create policy set: forgejo-admins get "Forgejo admin", forgejo-users "Forgejo user"; Default denies everyone else. Do this on upgraded installs too: the lab sample with an OIDC policy is only created on a new database. Add a rule for "Forgejo restricted" if you have contractors.' },
    { title: 'Put people in the groups', text: 'Identities › Internal users › the user › Identity groups: forgejo-admins or forgejo-users; for AD users, the AD group. GUI administrators are separate accounts. Check it: Operations › Policy simulator, Protocol OIDC, Application forgejo, the user name, no password. Expect "Signed in" and "roles": ["forgejo-admin"] (or forgejo-user).' },
    { title: 'Fill in the guide', text: 'Type the issuer, the Forgejo URL, the client ID and the secret in the boxes above; the block below fills itself.' },
    { title: 'Configure Forgejo', text: 'Run the add-oauth command (the [oauth2_client] lines are optional: only for automatic account creation, then restart Forgejo). The web UI keeps the client secret out of your shell history: Site administration › Identity & access › Authentication sources › Add authentication source. Authentication type OAuth2, Authentication name radish, OAuth2 provider OpenID Connect, the same Client ID (Key) and Client Secret, OpenID Connect Auto Discovery URL <issuer>/.well-known/openid-configuration; "Additional scopes" profile,email,groups (comma separated; openid is added by Forgejo); "Claim name providing group names for this source" roles, "Group claim value for administrator users" forgejo-admin, "Group claim value for restricted users" forgejo-restricted; keep "This authentication source is activated" ticked.', code: 'oidc', until: ROLLBACK_MARKER },
    { title: 'Existing accounts', text: 'With ACCOUNT_LINKING = login, a person whose Forgejo account already exists signs in with Radish once and then confirms with their old Forgejo password; the accounts are linked from then on, and the local password keeps working.' },
    { title: 'Test', text: 'In a private window open Forgejo: the sign-in page shows "Sign in with radish". It goes to the Radish page and back. A forgejo-admin user sees Site administration; take them out of the group in Radish and the next sign-in removes it. The local admin still signs in with the normal form.' },
    { title: 'Roll back (shell on the Forgejo host)', text: 'If Radish is unreachable or you want Forgejo sign-in only. Local and linked accounts are never locked out: they sign in with their Forgejo password. To turn Radish off, deactivate or delete the source as below.', code: 'oidc', from: ROLLBACK_MARKER },
  ],
  verify: [
    'Live logs (protocol OIDC) shows authentication Pass with the Forgejo rule and the role it returned.',
    'forgejo admin auth list shows the radish source as active.',
    'A forgejo-admin user sees Site administration; a forgejo-user does not.',
  ],
  gotchas: [
    'An error after the Radish page means Radish sent an error back: the address bar shows error= and error_description=, and Live logs (OIDC) shows the reason. access_denied with rule Default means the user is in no Forgejo group, or the application type is not Forgejo.',
    'Leave [oauth2_client] USERNAME at its default (nickname): the account name then comes from preferred_username, which Radish sends. Forgejo 15 does not accept USERNAME = preferred_username.',
    'Linking an existing site admin: admin and restricted are set from the roles claim at every Radish sign-in, so give that person the Forgejo admin result in Radish first, or their admin flag is removed when they sign in with Radish.',
    'OPENID_CONNECT_SCOPES in app.ini replaces the source\'s scopes when set: leave it empty or include profile email groups.',
    'The source name is part of the callback URL: renaming the source breaks sign-in until the redirect URI in Radish matches.',
    'Admin and restricted flags change at sign-in only; an open Forgejo session keeps its flags until it ends.',
    'Git over HTTPS needs a Forgejo access token or SSH key: a Radish password does not work there.',
    'ACCOUNT_LINKING = auto links by user name or email without asking: only use it if both are managed in Radish or AD.',
  ],
};
