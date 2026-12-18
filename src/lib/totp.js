// Time-based one-time passwords (RFC 6238, SHA-1, 6 digits, 30 s) for optional GUI 2FA.
// Secrets are base32 so any authenticator app accepts them; one step of clock skew allowed.
import crypto from 'node:crypto';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer) {
  let bits = 0; let value = 0; let out = '';
  for (const byte of buffer) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  let bits = 0; let value = 0; const out = [];
  for (const char of String(text).toUpperCase().replace(/[\s=]/g, '')) {
    const index = ALPHABET.indexOf(char);
    if (index < 0) throw new Error(`invalid base32 character '${char}'`);
    value = (value << 5) | index; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

export const newTotpSecret = () => base32Encode(crypto.randomBytes(20));

export function totpCode(secret, time = Date.now(), step = 30) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(time / 1000 / step)));
  const mac = crypto.createHmac('sha1', base32Decode(secret)).update(counter).digest();
  const offset = mac[mac.length - 1] & 15;
  const number = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return String(number).padStart(6, '0');
}

// The 30-second step the code belongs to, or null. Callers that must refuse a replayed code
// (sign-in) remember the last step used and refuse it or any earlier one.
export function totpStep(secret, code, time = Date.now()) {
  if (!/^\d{6}$/.test(String(code ?? ''))) return null;
  const drift = [-1, 0, 1].find((d) => crypto.timingSafeEqual(
    Buffer.from(totpCode(secret, time + d * 30_000)), Buffer.from(String(code))));
  return drift === undefined ? null : Math.floor(time / 30_000) + drift;
}

export const verifyTotp = (secret, code, time = Date.now()) => totpStep(secret, code, time) !== null;

export const otpauthUri = (secret, account, issuer = 'Radish') =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}`;
