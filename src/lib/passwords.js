// Password hashing for GUI admins, internal users and enable passwords: scrypt with a random
// salt, stored as "scrypt$N$r$p$salt$hash". Verification is constant-time.
import crypto from 'node:crypto';

const N = 2 ** 15;
const R = 8;
const P = 1;
const KEY_LENGTH = 32;
const MAX_MEMORY = 128 * N * R * 2;

export const MIN_ADMIN_PASSWORD = 12;

export function hashPassword(password) {
  if (typeof password !== 'string' || password.length === 0) throw new Error('password must be a non-empty string');
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, KEY_LENGTH, { N, r: R, p: P, maxmem: MAX_MEMORY });
  return ['scrypt', N, R, P, salt.toString('base64'), hash.toString('base64')].join('$');
}

export function verifyPassword(password, stored) {
  if (typeof password !== 'string' || password.length === 0 || !stored) return false;
  const [scheme, n, r, p, salt, hash] = String(stored).split('$');
  if (scheme !== 'scrypt') return false;
  const expected = Buffer.from(hash, 'base64');
  const actual = crypto.scryptSync(password, Buffer.from(salt, 'base64'), expected.length, {
    N: Number(n), r: Number(r), p: Number(p), maxmem: MAX_MEMORY,
  });
  return crypto.timingSafeEqual(actual, expected);
}

// A hash of a password nobody knows, so "user not found" costs as much as a wrong password.
export const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

export function passwordProblems(password, minimum = MIN_ADMIN_PASSWORD) {
  const problems = [];
  if (typeof password !== 'string' || password.length < minimum) problems.push(`at least ${minimum} characters`);
  else if (new Set(password).size < 6) problems.push('more varied characters');
  return problems;
}
