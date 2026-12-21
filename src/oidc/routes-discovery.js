// OpenID Provider metadata (OIDC Discovery 1.0, RFC 8414) and the JWKS. Both are public and
// cacheable for a few minutes, and carry a wildcard CORS header so browser-based apps can read
// them. Everything Radish does not support is left out rather than advertised.
export const SCOPES = ['openid', 'profile', 'email', 'groups', 'offline_access'];
export const CLAIMS = ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'azp', 'at_hash', 'preferred_username', 'name', 'email', 'email_verified', 'groups', 'roles'];

export function metadata(issuer) {
  return {
    issuer,
    authorization_endpoint: `${issuer}/oidc/authorize`,
    token_endpoint: `${issuer}/oidc/token`,
    userinfo_endpoint: `${issuer}/oidc/userinfo`,
    jwks_uri: `${issuer}/oidc/jwks`,
    end_session_endpoint: `${issuer}/oidc/logout`,
    scopes_supported: SCOPES,
    claims_supported: CLAIMS,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    // Jenkins only refreshes (instead of signing the user out) when refresh_token is listed here.
    grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    code_challenge_methods_supported: ['S256'],
    prompt_values_supported: ['none', 'login', 'consent', 'select_account'],
    claims_parameter_supported: false,
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    authorization_response_iss_parameter_supported: true,
  };
}

export function registerDiscovery(app, { issuerOf, keys }) {
  const publicJson = (response, body) => {
    response.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'public, max-age=300', 'access-control-allow-origin': '*', 'cross-origin-resource-policy': 'cross-origin' });
    response.end(JSON.stringify(body));
  };
  app.get('/.well-known/openid-configuration', ({ request, response }) => publicJson(response, metadata(issuerOf(request))));
  app.get('/oidc/jwks', ({ response }) => publicJson(response, keys.jwks()));
}
