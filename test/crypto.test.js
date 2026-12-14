// Crypto building blocks: MD4/NT hash, scrypt passwords, AES-GCM secret box, TOTP, X.509.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { md4, ntHash } from '../src/lib/md4.js';
import { hashPassword, verifyPassword, passwordProblems } from '../src/lib/passwords.js';
import { createSecretBox, parseKey } from '../src/lib/secrets.js';
import { totpCode, verifyTotp, base32Encode, base32Decode } from '../src/lib/totp.js';
import { generateKeyPair, createCertificate } from '../src/lib/x509.js';

test('MD4 matches RFC 1320 vectors and the NT hash of "password"', () => {
  assert.equal(md4('').toString('hex'), '31d6cfe0d16ae931b73c59d7e0c089c0');
  assert.equal(md4('abc').toString('hex'), 'a448017aaf21d8525fc10ae87aa6729d');
  assert.equal(md4('12345678901234567890123456789012345678901234567890123456789012345678901234567890').toString('hex'), 'e33b4ddc9c38f2199c3e7b164fcc0536');
  assert.equal(ntHash('password'), '8846f7eaee8fb117ad06bdd830b7586c');
});

test('scrypt passwords verify, reject wrong ones and are salted', () => {
  const stored = hashPassword('correct horse battery');
  assert.ok(verifyPassword('correct horse battery', stored));
  assert.ok(!verifyPassword('wrong', stored));
  assert.ok(!verifyPassword('', stored));
  assert.notEqual(stored, hashPassword('correct horse battery'));
  assert.deepEqual(passwordProblems('short'), ['at least 12 characters']);
  assert.deepEqual(passwordProblems('aaaaaaaaaaaaaaaa'), ['more varied characters']);
});

test('secret box round-trips, is randomized and detects tampering', () => {
  const box = createSecretBox(crypto.randomBytes(32));
  const sealed = box.encrypt('s3cret');
  assert.match(sealed, /^v1:/);
  assert.equal(box.decrypt(sealed), 's3cret');
  assert.notEqual(sealed, box.encrypt('s3cret'));
  assert.equal(box.encrypt(''), null);
  const tampered = sealed.slice(0, -4) + (sealed.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  assert.throws(() => box.decrypt(tampered));
  assert.throws(() => parseKey('too-short'), /32 bytes/);
});

test('TOTP matches RFC 6238 (SHA-1) and allows one step of drift', () => {
  const secret = base32Encode(Buffer.from('12345678901234567890'));
  assert.equal(base32Decode(secret).toString(), '12345678901234567890');
  assert.equal(totpCode(secret, 59_000), '287082');
  assert.equal(totpCode(secret, 1_111_111_109_000), '081804');
  assert.ok(verifyTotp(secret, '287082', 59_000 + 30_000));
  assert.ok(!verifyTotp(secret, '287082', 59_000 + 120_000));
  assert.ok(!verifyTotp(secret, 'abc'));
});

test('certificates: CA signs a server certificate that Node and OpenSSL accept', () => {
  const ca = generateKeyPair();
  const caPem = createCertificate({ subject: { commonName: 'Test CA' }, publicKey: ca.publicKey, signingKey: ca.privateKey, isCA: true, days: 30 });
  const server = generateKeyPair();
  const serverPem = createCertificate({ subject: { commonName: 'radish.test' }, issuer: { commonName: 'Test CA' }, publicKey: server.publicKey,
    signingKey: ca.privateKey, issuerPublicKey: ca.publicKey, dnsNames: ['radish.test'], usages: ['serverAuth'] });
  const caCert = new crypto.X509Certificate(caPem);
  const serverCert = new crypto.X509Certificate(serverPem);
  assert.ok(caCert.ca);
  assert.ok(caCert.verify(ca.publicKey));
  assert.ok(serverCert.verify(ca.publicKey));
  assert.ok(serverCert.checkIssued(caCert));
  assert.ok(!serverCert.ca);
  assert.equal(serverCert.subjectAltName, 'DNS:radish.test');
  assert.deepEqual(serverCert.keyUsage, ['1.3.6.1.5.5.7.3.1']);
  assert.ok(serverCert.checkPrivateKey(server.privateKey));
});
