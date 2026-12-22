// Any other web application that speaks OpenID Connect (authorization code flow). The values
// below are what every OIDC client asks for, so this is the starting point for apps without a
// dedicated guide (Grafana, Argo CD, Portainer, Proxmox VE OpenID realm and the like).

export default {
  key: 'generic-oidc',
  label: 'Other OIDC application',
  category: 'Applications (OIDC)',
  protocols: ['OIDC'],
  notes: 'Settings any OpenID Connect client needs: discovery URL, client ID and secret, scopes, and which claim carries roles.',
  radiusProfiles: [],
  shellProfiles: [],
  commandSets: [],
  oidcProfiles: [
    { name: 'DenyAccess (OIDC)', decision: 'reject', roles: [], description: 'Refuse the sign-in (Default rules)' },
    { name: 'App admin', roles: ['app-admin'], description: 'Example: an administrator role for one application' },
    { name: 'App user', roles: ['app-user'], description: 'Example: a normal user role for one application' },
  ],
  snippet: () => ({
    oidc: `Issuer:                 {{issuer}}
Discovery URL:          {{issuer}}/.well-known/openid-configuration
Authorization endpoint: {{issuer}}/oidc/authorize
Token endpoint:         {{issuer}}/oidc/token
Userinfo endpoint:      {{issuer}}/oidc/userinfo
JWKS:                   {{issuer}}/oidc/jwks
End session (logout):   {{issuer}}/oidc/logout
Client ID:              {{clientId}}
Client secret:          {{clientSecret}}   (public client: none, leave it out)
Scopes:                 openid profile email groups
Token auth method:      client_secret_basic (client_secret_post also works); none for a public client
PKCE:                   S256
ID token signing:       RS256
User name claim:        preferred_username
Display name claim:     name
Email claim:            email
Role claim:             roles   (what the matched Radish rule returns for this app)
Group claim:            groups  (directory groups, filtered per application)
Subject (sub):          a stable UUID per person`,
  }),
  guide: {
    summary: 'Connect any OpenID Connect application: register it in Radish, give it the discovery URL and its client credentials, and map the roles claim to the app\'s own roles. For an application you write yourself, copy the prompt for Claude below the steps.',
    prerequisites: [
      'The application supports OpenID Connect with the authorization code flow.',
      'It reaches the issuer URL over HTTPS; browsers reach it too.',
      'Its redirect (callback) URL, from its documentation or settings page.',
    ],
    steps: [
      { title: 'Register the application', text: 'Work Centers › Applications (OIDC) › New: type "Other OIDC application", its exact redirect URI (no wildcards), and a client ID. If the application sends no secret, tick "Public client"; otherwise copy the client secret Radish shows once.' },
      { title: 'Create the policy', text: 'Policy › App profiles (OIDC): one result per role the app knows (roles = the values the app maps). Then a policy set with request.protocol = oidc and device.name = the application name, one rule per group, Default denies. Set the rule\'s App result (OIDC): the role the application receives comes from that result, not from the rule\'s name.' },
      { title: 'Configure the application', text: 'Fill in the boxes above and copy the values below into the application\'s OIDC settings.', code: 'oidc' },
    ],
    verify: ['Sign-in goes to the Radish page and back; Live logs shows OIDC authentication Pass with your rule and the roles returned.', 'A user outside the groups is refused on the Radish page.'],
    gotchas: [
      'invalid_client at the token step: the application sends no secret but "Public client" is not ticked (or the other way round).',
      'Signed in, but the application says a role is missing: open the rule and check its App result (OIDC), then the roles of that App profile.',
      'Redirect URIs are compared exactly: scheme, host, port, path and trailing slash all count.',
      'Apps that cannot do PKCE: untick "Require PKCE" for that confidential client only.',
      'If the app needs the email verified, Radish sends email_verified true for addresses set by an admin or the directory.',
    ],
  },
};
