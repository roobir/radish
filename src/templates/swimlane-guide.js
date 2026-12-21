// Device types › Swimlane › Guide: register Swimlane, allow the engineers, configure the
// container, test, and fall back to Swimlane's break-glass administrator. The paste block
// (settings, then the rollback after ROLLBACK_MARKER) is in swimlane.js; steps show its two
// halves with until / from.

export const ROLLBACK_MARKER = '# --- Rollback: Swimlane without Radish ---';

export default {
  summary: 'Swimlane\'s web UI signs in with Radish over OpenID Connect. Radish decides who may use the board (the swimlane-users group); Swimlane needs only the subject and a display name. Claude Code connects with Swimlane\'s own personal access tokens, so MCP keeps working even if Radish is down.',
  prerequisites: [
    'Swimlane 0.1 or later, reachable over HTTPS at the address people use (its PUBLIC_URL).',
    'Swimlane reaches the Radish issuer URL over HTTPS (for discovery, keys and the token exchange); browsers reach it too.',
    'RADISH_OIDC_ISSUER set on Radish and the OIDC port (/oidc, /.well-known) published through your ingress.',
    'Optional but recommended: Swimlane\'s break-glass administrator (ADMIN_PASSWORD_HASH) for when Radish is unavailable.',
  ],
  steps: [
    { title: 'Register Swimlane in Radish', text: 'Work Centers › Applications (OIDC) › New. Name: swimlane. Client ID: swimlane. Application type: Swimlane (the policy matches on it). Redirect URI: <swimlane-url>/auth/callback, where <swimlane-url> is Swimlane\'s PUBLIC_URL without a trailing slash. No post-logout URI: Swimlane does not sign out of Radish. Keep "Require PKCE (S256)" on and tick "Public client": Swimlane sends no secret unless OIDC_CLIENT_SECRET is set. For a confidential client instead, generate the client secret and give it to Swimlane as OIDC_CLIENT_SECRET.' },
    { title: 'Create the policy', text: 'Device types › Swimlane › Policy › Create policy set: members of swimlane-users get "Swimlane user"; Default denies everyone else. Swimlane does not read the role: whoever Radish lets through can use the board, so keep the group to your engineers.' },
    { title: 'Put people in the group', text: 'Identities › Internal users › the user › Identity groups: swimlane-users (or map an AD group). Check it: Operations › Policy simulator, Protocol OIDC, Application swimlane, the user name, no password: expect "Signed in" and "roles": ["swimlane-user"].' },
    { title: 'Fill in the guide', text: 'Type the issuer, the Swimlane URL, the client ID and (for a confidential client) the secret in the boxes above; the block below fills itself.' },
    { title: 'Configure Swimlane', text: 'Set the values on the Swimlane container and restart it. OIDC_ISSUER must equal the issuer in Radish\'s discovery document exactly (no trailing slash). PUBLIC_URL must match the redirect URI you registered. Without a client secret, leave OIDC_CLIENT_SECRET out of the Secret.', code: 'oidc', until: ROLLBACK_MARKER },
    { title: 'Test', text: 'In a private window open Swimlane: the sign-in page shows "Sign in with single sign-on". It goes to the Radish page and back to the board with your display name in the top bar. A user outside swimlane-users is refused on the Radish page.' },
    { title: 'Roll back', text: 'If Radish is unavailable: Swimlane\'s break-glass administrator signs in with the form under the SSO button (when ADMIN_PASSWORD_HASH is set), and Claude Code keeps syncing through tokens. To move to another identity provider, change the OIDC settings as below.', code: 'oidc', from: ROLLBACK_MARKER },
  ],
  verify: [
    'Live logs (protocol OIDC) shows authentication Pass with the Swimlane rule.',
    'Swimlane\'s log has no "sign-in failed" lines; the board shows the person\'s name from Radish.',
    'A user outside swimlane-users gets access_denied on the Radish page.',
  ],
  gotchas: [
    'Swimlane shows sign-in errors on its own sign-in page: "Single sign-on is unavailable right now" means Swimlane cannot reach the issuer (DNS, egress NetworkPolicy, proxy, certificate trust); "issuer … is not …" means OIDC_ISSUER differs from the issuer in the discovery document.',
    '"invalid_client client authentication failed" on Swimlane\'s sign-in page after the Radish page: the application is confidential but Swimlane has no OIDC_CLIENT_SECRET (or a different one). Tick "Public client" in Radish, or put the secret in swimlane-secrets and restart Swimlane.',
    '"unknown or disabled client_id" on the Radish page: the Client ID is not exactly swimlane (case-sensitive; the Name is a separate field) or the application is disabled.',
    'Redirect URIs are compared exactly: https, host, port and the /auth/callback path. Changing Swimlane\'s PUBLIC_URL means changing the redirect URI in Radish too.',
    'Display names come from the name claim (Radish sends it with the profile scope), else preferred_username. People can change their name in Swimlane afterwards; it is not overwritten at the next sign-in.',
    'Swimlane identifies people by sub, which Radish keeps stable per person (a UUID), so renaming a user in Radish keeps their cards.',
    'Signing out of Swimlane ends that person\'s Swimlane sessions; it does not sign them out of Radish.',
    'Revoking someone in Radish stops new sign-ins; their open Swimlane session lasts until it expires (SESSION_HOURS, default 12) or they sign out, and their MCP tokens stay valid until they revoke them in Swimlane.',
  ],
};
