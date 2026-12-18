// Mints the token response for a client: an ID token (OIDC Core 2) and a JWT access token
// (RFC 9068 profile, typ at+jwt) that carry the same claims, so apps that read either one, or
// call userinfo, see the same person, groups and roles. Refresh tokens come from store.js.
import { randomToken } from '../lib/secrets.js';
import { atHash } from './jwt.js';

const ID_CLAIMS_FROM_SCOPE = ['preferred_username', 'name', 'email', 'email_verified', 'groups'];

export function createTokenMinter({ keys }) {
  // grant: {client, claims, scope, authTime, nonce?}. Returns the JSON body for /token.
  function mint({ issuer, client, claims, scope, authTime, nonce, refreshToken }) {
    const iat = Math.floor(Date.now() / 1000);
    const exp = iat + client.accessTokenSeconds;
    const accessToken = keys.sign({ typ: 'at+jwt' }, {
      iss: issuer, sub: claims.sub, aud: client.clientId, client_id: client.clientId, scope,
      iat, exp, jti: randomToken(12), auth_time: authTime, ...claims,
    });
    const idToken = keys.sign({ typ: 'JWT' }, {
      iss: issuer, sub: claims.sub, aud: client.clientId, azp: client.clientId, iat, exp, auth_time: authTime,
      ...(nonce ? { nonce } : {}), at_hash: atHash(accessToken),
      roles: claims.roles, ...Object.fromEntries(ID_CLAIMS_FROM_SCOPE.filter((name) => name in claims).map((name) => [name, claims[name]])),
    });
    return {
      access_token: accessToken, token_type: 'Bearer', expires_in: client.accessTokenSeconds, scope, id_token: idToken,
      ...(refreshToken ? { refresh_token: refreshToken } : {}),
    };
  }

  return { mint };
}
