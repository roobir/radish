// OIDC signing keys: RSA 2048 for RS256, the one algorithm every OIDC client must accept
// (OIDC Discovery 3; Jenkins, Forgejo, Grafana and Proxmox all verify it). Private keys are
// stored AES-GCM encrypted with RADISH_SECRET_KEY in the settings table. Rotation keeps the
// previous key in the JWKS so tokens signed just before a rotation still verify.
import crypto from 'node:crypto';
import { signJwt } from './jwt.js';

const SETTING = 'oidcKeys';
const KEEP = 2;

export function createKeyStore({ db, box }) {
  let cache = null;

  const load = () => {
    if (cache) return cache;
    const stored = db.getSetting(SETTING, []);
    cache = stored.map((entry) => ({
      kid: entry.kid, createdAt: entry.createdAt,
      privateKey: crypto.createPrivateKey(box.decrypt(entry.privateEnc)),
      publicKey: crypto.createPublicKey(entry.publicPem),
      entry,
    }));
    return cache;
  };

  function generate() {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    return {
      kid: crypto.randomBytes(9).toString('base64url'), createdAt: new Date().toISOString(),
      privateEnc: box.encrypt(privateKey.export({ type: 'pkcs8', format: 'pem' })),
      publicPem: publicKey.export({ type: 'spki', format: 'pem' }),
    };
  }

  // Adds a new active key and keeps the newest KEEP; returns the new kid.
  function rotate() {
    const next = [...db.getSetting(SETTING, []), generate()].slice(-KEEP);
    db.setSetting(SETTING, next);
    cache = null;
    return next.at(-1).kid;
  }

  const active = () => {
    if (!load().length) rotate();
    return load().at(-1);
  };

  return {
    rotate,
    sign: (header, payload) => { const key = active(); return signJwt({ ...header, kid: key.kid }, payload, key.privateKey); },
    verificationKeys: () => { active(); return load().map(({ kid, publicKey }) => ({ kid, publicKey })); },
    jwks: () => {
      active();
      return { keys: load().map(({ kid, publicKey }) => ({ ...publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' })) };
    },
    describe: () => { active(); return load().map(({ kid, createdAt }, index, all) => ({ kid, createdAt, active: index === all.length - 1 })); },
  };
}
