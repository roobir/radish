// Compact JWS (RFC 7515) for the OpenID Provider, with node:crypto only: RS256 signatures,
// base64url, the at_hash of OIDC Core 3.1.3.6, and verification against Radish's own JWKS
// (the userinfo endpoint and RP-initiated logout read tokens Radish issued).
import crypto from 'node:crypto';

export const b64url = (input) => Buffer.from(input).toString('base64url');
const fromB64url = (text) => Buffer.from(String(text), 'base64url');

export function signJwt(header, payload, privateKey) {
  const head = b64url(JSON.stringify({ alg: 'RS256', ...header }));
  const body = b64url(JSON.stringify(payload));
  const signature = crypto.sign('sha256', Buffer.from(`${head}.${body}`), privateKey);
  return `${head}.${body}.${signature.toString('base64url')}`;
}

// Left half of the SHA-256 of the access token, base64url (the hash matches RS256).
export const atHash = (accessToken) => crypto.createHash('sha256').update(accessToken).digest().subarray(0, 16).toString('base64url');

// Returns {header, payload} or throws with the reason. keys: [{kid, publicKey}]. Expiry is
// checked unless allowExpired (logout accepts an expired id_token_hint, as OIDC allows).
export function verifyJwt(token, keys, { issuer, typ, allowExpired = false, now = Date.now() } = {}) {
  const parts = String(token ?? '').split('.');
  if (parts.length !== 3) throw new Error('not a compact JWT');
  let header;
  let payload;
  try { header = JSON.parse(fromB64url(parts[0])); payload = JSON.parse(fromB64url(parts[1])); } catch { throw new Error('JWT is not valid JSON'); }
  if (header.alg !== 'RS256') throw new Error(`unexpected alg ${header.alg}`);
  if (typ && header.typ !== typ) throw new Error(`unexpected token type ${header.typ}`);
  const key = keys.find((candidate) => candidate.kid === header.kid);
  if (!key) throw new Error('signed with an unknown key');
  if (!crypto.verify('sha256', Buffer.from(`${parts[0]}.${parts[1]}`), key.publicKey, fromB64url(parts[2]))) throw new Error('bad signature');
  if (issuer && payload.iss !== issuer) throw new Error('issued by another issuer');
  if (!allowExpired && !(Number(payload.exp) * 1000 > now)) throw new Error('expired');
  return { header, payload };
}
