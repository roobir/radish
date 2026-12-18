// Forgejo (checked against the v15.0 LTS and v17.0.4 docs and source, December 2026). An
// "OpenID Connect" authentication source (provider openidConnect) reads the roles claim as its group claim:
// --admin-group and --restricted-group set those flags on every sign-in (and clear them when
// the role is gone), and --group-team-map can put people in organisation teams.
// Verified in the source: callback URL = ROOT_URL + user/oauth2/<source name, path-escaped>/
// callback; Forgejo sends PKCE S256 to openidConnect sources; claims come from the ID token
// merged with userinfo; a string group claim is split on commas, a list is used as it is.
// [oauth2_client] USERNAME stays at its default, nickname: goth falls back from nickname to
// preferred_username (what Radish sends). v15 has no USERNAME = preferred_username at all.
// Rollback facts (source): a source still used by accounts cannot be deleted ("still in use");
// the CLI cannot deactivate a source, the web UI can; local and linked accounts keep signing in
// with their Forgejo password. The guide text lives in forgejo-guide.js.
import guide, { ROLLBACK_MARKER } from './forgejo-guide.js';

const profile = (name, roles, description) => ({ name, roles, description });

const ROLLBACK = `${ROLLBACK_MARKER}
# Local sign-in never stops: the local admin and every account that existed before Radish sign in
# with their Forgejo password as always (keep [service] ENABLE_INTERNAL_SIGNIN = true, the default).
# Run as the Forgejo user; in Docker: docker exec -u git <container> forgejo ...
# 1. Find the source ID
forgejo admin auth list
# 2a. Switch Radish sign-in off, keep the source: Site administration > Identity & access >
#     Authentication sources > radish > untick "This authentication source is activated" >
#     Update authentication source. (The CLI has no switch for this.)
# 2b. Or delete it. Forgejo refuses while accounts still use it ("still in use"):
forgejo admin auth delete --id <id>
#     First, for each account Radish sign-in created: Site administration > User accounts > Edit >
#     Authentication source "Local" and set a password. Linked accounts: the user removes it under
#     Settings > Security > Linked accounts > Remove linked account.
# 3. app.ini: remove the [oauth2_client] lines added above (or ENABLE_AUTO_REGISTRATION = false),
#    then restart Forgejo.`;

export default {
  key: 'forgejo',
  label: 'Forgejo',
  category: 'Applications (OIDC)',
  protocols: ['OIDC'],
  notes: 'Forgejo signs in through Radish (OpenID Connect authentication source). The roles claim sets admin and restricted users and can map teams.',
  radiusProfiles: [],
  shellProfiles: [],
  commandSets: [],
  oidcProfiles: [
    profile('Forgejo admin', ['forgejo-admin'], 'Site administrator (--admin-group forgejo-admin)'),
    profile('Forgejo user', ['forgejo-user'], 'Normal user'),
    profile('Forgejo restricted', ['forgejo-restricted'], 'Restricted user: only sees what they are added to (--restricted-group forgejo-restricted)'),
  ],
  snippet: () => ({
    oidc: `# 1. Optional, app.ini: only to create accounts automatically for people who have none yet.
#    The defaults already link existing accounts (ACCOUNT_LINKING = login) and leave avatars alone.
[oauth2_client]
ENABLE_AUTO_REGISTRATION = true
ACCOUNT_LINKING = login
UPDATE_AVATAR = false

# 2. The authentication source (run as the Forgejo user; in Docker: docker exec -u git <container> ...)
forgejo admin auth add-oauth \\
  --name radish \\
  --provider openidConnect \\
  --key "{{clientId}}" \\
  --secret "{{clientSecret}}" \\
  --auto-discover-url "{{issuer}}/.well-known/openid-configuration" \\
  --scopes openid --scopes profile --scopes email --scopes groups \\
  --group-claim-name roles \\
  --admin-group forgejo-admin \\
  --restricted-group forgejo-restricted

# 3. Check it
forgejo admin auth list
${ROLLBACK}`,
  }),
  guide,
};
