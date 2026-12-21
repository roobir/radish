// EAP certificates: a built-in CA (created on first start) issues the server certificate that
// FreeRADIUS presents for PEAP/TTLS/TLS. Admins can upload their own server cert + key + CA
// (e.g. from your enterprise PKI) instead. Files live in <data>/certs with private keys at mode 600.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { generateKeyPair, createCertificate, keyToPem, describeCertificate } from '../lib/x509.js';

export function createCertificateStore({ dataDir, serverName = 'radish' }) {
  const dir = path.join(dataDir, 'certs');
  const files = { ca: path.join(dir, 'ca.pem'), caKey: path.join(dir, 'ca.key'), cert: path.join(dir, 'server.pem'), key: path.join(dir, 'server.key') };
  const write = (file, text, secret = false) => fs.writeFileSync(file, text, { mode: secret ? 0o600 : 0o644 });

  function issueServer(name = serverName) {
    const caKey = crypto.createPrivateKey(fs.readFileSync(files.caKey));
    const caCert = new crypto.X509Certificate(fs.readFileSync(files.ca));
    const keys = generateKeyPair();
    write(files.cert, createCertificate({
      subject: { commonName: name }, issuer: { commonName: 'Radish EAP CA' }, publicKey: keys.publicKey,
      signingKey: caKey, issuerPublicKey: caCert.publicKey, days: 825, dnsNames: [name], usages: ['serverAuth'],
    }));
    write(files.key, keyToPem(keys.privateKey), true);
  }

  function ensure() {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!fs.existsSync(files.ca) || !fs.existsSync(files.caKey)) {
      const keys = generateKeyPair();
      write(files.ca, createCertificate({ subject: { commonName: 'Radish EAP CA' }, publicKey: keys.publicKey, signingKey: keys.privateKey, isCA: true, days: 3650 }));
      write(files.caKey, keyToPem(keys.privateKey), true);
      issueServer();
    } else if (!fs.existsSync(files.cert) || !fs.existsSync(files.key)) {
      issueServer();
    }
    return { ca: files.ca, cert: files.cert, key: files.key };
  }

  // Replace the server certificate with an uploaded one. Validates that key and cert match and
  // that the CA bundle verifies the certificate before anything is written.
  function upload({ certPem, keyPem, caPem }) {
    const cert = new crypto.X509Certificate(certPem);
    const key = crypto.createPrivateKey(keyPem);
    if (!cert.checkPrivateKey(key)) throw new Error('the private key does not belong to the certificate');
    // A name match (checkIssued) is not proof: some certificate in the bundle must have signed it.
    // Every certificate in the bundle is tried, so a chain pasted root-first still works.
    const bundle = String(caPem ?? '').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
    if (!bundle.length) throw new Error('the CA bundle holds no PEM certificate');
    if (!bundle.some((pem) => cert.verify(new crypto.X509Certificate(pem).publicKey))) throw new Error('no certificate in the CA bundle signed the server certificate');
    write(files.cert, certPem);
    write(files.key, key.export({ type: 'pkcs8', format: 'pem' }), true);
    write(files.ca, caPem);
    fs.rmSync(files.caKey, { force: true }); // the built-in CA no longer matches ca.pem
  }

  function describe() {
    const read = (file) => (fs.existsSync(file) ? describeCertificate(fs.readFileSync(file, 'utf8')) : null);
    return { server: read(files.cert), ca: read(files.ca), builtInCa: fs.existsSync(files.caKey) };
  }

  return { ensure, issueServer, upload, describe, caPem: () => fs.readFileSync(files.ca, 'utf8'), paths: () => ensure() };
}
