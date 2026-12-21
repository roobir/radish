// Swimlane (github.com/roobir/swimlane, 0.1): an engineering workboard with a built-in MCP
// server. The web UI signs in with OpenID Connect (authorization code + PKCE S256, scopes
// openid profile); MCP clients use Swimlane's own personal access tokens, not Radish.
// Checked against Swimlane's source: it needs `sub` (required) and `name` or
// preferred_username for the display name; it reads no roles, groups or email, so Radish's
// policy alone decides who may sign in. Redirect URI = PUBLIC_URL + /auth/callback; ID tokens
// must be RS256 or ES256 (Radish signs RS256). Rollback: Swimlane's break-glass administrator
// (ADMIN_PASSWORD_HASH) keeps working without Radish. The guide text is in swimlane-guide.js.
import guide, { ROLLBACK_MARKER } from './swimlane-guide.js';

const ROLLBACK = `${ROLLBACK_MARKER}
# Swimlane has no other identity provider built in; without Radish only its break-glass
# administrator signs in (ADMIN_PASSWORD_HASH set). To keep people working while Radish is down:
# 1. Make sure the administrator is enabled (prints the value to put in the Secret):
node scripts/hash-password.mjs
#    kubectl -n swimlane patch secret swimlane-secrets --type merge -p '{"stringData":{"ADMIN_PASSWORD_HASH":"<value>"}}'
# 2. To point Swimlane at another identity provider instead, change OIDC_ISSUER / OIDC_CLIENT_ID
#    (and OIDC_CLIENT_SECRET) and restart: kubectl -n swimlane rollout restart deploy/swimlane
# Claude Code keeps working throughout: MCP uses Swimlane tokens, not Radish.`;

export default {
  key: 'swimlane',
  label: 'Swimlane',
  category: 'Applications (OIDC)',
  protocols: ['OIDC'],
  notes: 'Swimlane\'s web UI signs in through Radish (OpenID Connect with PKCE). It reads no roles: the Radish policy decides who may use the board. MCP uses Swimlane\'s own tokens.',
  radiusProfiles: [],
  shellProfiles: [],
  commandSets: [],
  oidcProfiles: [
    { name: 'Swimlane user', roles: ['swimlane-user'], description: 'May sign in to the Swimlane board (Swimlane ignores the role; it only needs the sign-in to succeed)' },
  ],
  snippet: () => ({
    oidc: `# Swimlane settings (environment of the swimlane container; Kubernetes/OpenShift shown).
# 1. Non-secret values (Deployment env or the swimlane-config ConfigMap)
PUBLIC_URL={{appUrl}}
OIDC_ISSUER={{issuer}}
OIDC_CLIENT_ID={{clientId}}
OIDC_SCOPES=openid profile

# 2. Secrets (never in git). Public client with PKCE: leave OIDC_CLIENT_SECRET out.
kubectl -n swimlane create secret generic swimlane-secrets \\
  --from-literal=SESSION_SECRET="$(openssl rand -hex 32)" \\
  --from-literal=OIDC_CLIENT_SECRET='{{clientSecret}}'

# 3. Apply and restart
kubectl -n swimlane rollout restart deploy/swimlane
kubectl -n swimlane logs deploy/swimlane | grep -i -E 'listening|sign-in'
${ROLLBACK}`,
  }),
  guide,
};
