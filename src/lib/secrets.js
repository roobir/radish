// Encrypts secrets at rest (RADIUS shared secrets, TACACS+ keys, LDAP bind passwords, TOTP).
// AES-256-GCM with a master key from RADISH_SECRET_KEY (k8s Secret). Without one, a key is
// generated once into the data volume so a lab starts cleanly; the log says so.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const PREFIX = 'v1:';

export function parseKey(text) {
  const trimmed = String(text).trim();
  const key = /^[0-9a-f]{64}$/i.test(trimmed) ? Buffer.from(trimmed, 'hex') : Buffer.from(trimmed, 'base64');
  if (key.length !== 32) throw new Error('RADISH_SECRET_KEY must be 32 bytes as 64 hex characters or base64 (openssl rand -hex 32)');
  return key;
}

export function loadMasterKey({ secretKey, dataDir }, log = console) {
  if (secretKey) return parseKey(secretKey);
  const file = path.join(dataDir, 'master.key');
  if (fs.existsSync(file)) return parseKey(fs.readFileSync(file, 'utf8'));
  const key = crypto.randomBytes(32);
  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(file, key.toString('hex'), { mode: 0o600 });
  log.warn(`radish: no RADISH_SECRET_KEY set; generated ${file}. Set the env var from a Secret for production.`);
  return key;
}

export function createSecretBox(key) {
  return {
    encrypt(plain) {
      if (plain === null || plain === undefined || plain === '') return null;
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
      const body = Buffer.concat([cipher.update(String(plain), 'utf8'), cipher.final()]);
      return PREFIX + Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
    },
    decrypt(sealed) {
      if (!sealed) return '';
      if (!sealed.startsWith(PREFIX)) throw new Error('secret is not in the Radish v1 format');
      const raw = Buffer.from(sealed.slice(PREFIX.length), 'base64');
      if (raw.length < 28) throw new Error('sealed secret is truncated');
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12), { authTagLength: 16 });
      decipher.setAuthTag(raw.subarray(12, 28));
      return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
    },
  };
}

export const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');
export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');

export function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}
