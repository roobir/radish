// Builds X.509 v3 certificates with node:crypto keys and the ASN.1 helpers: the built-in CA
// and the EAP server certificate FreeRADIUS presents for PEAP/TTLS/TLS. RSA-2048 + SHA-256
// because every supplicant (Windows, macOS, phones, switches) accepts it.
import crypto from 'node:crypto';
import * as asn1 from './asn1.js';

const OID = {
  commonName: '2.5.4.3', organization: '2.5.4.10', sha256WithRSA: '1.2.840.113549.1.1.11',
  basicConstraints: '2.5.29.19', keyUsage: '2.5.29.15', extKeyUsage: '2.5.29.37', subjectAltName: '2.5.29.17',
  subjectKeyId: '2.5.29.14', authorityKeyId: '2.5.29.35', serverAuth: '1.3.6.1.5.5.7.3.1', clientAuth: '1.3.6.1.5.5.7.3.2',
};

const name = ({ commonName, organization = 'Radish' }) => asn1.sequence([
  asn1.set([asn1.sequence([asn1.oid(OID.organization), asn1.utf8(organization)])]),
  asn1.set([asn1.sequence([asn1.oid(OID.commonName), asn1.utf8(commonName)])]),
]);

const extension = (id, critical, valueDer) => asn1.sequence([
  asn1.oid(id), ...(critical ? [asn1.bool(true)] : []), asn1.octets(valueDer),
]);

const keyId = (publicKey) => crypto.createHash('sha1').update(publicKey.export({ type: 'spki', format: 'der' })).digest();

export function generateKeyPair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

// options: subject {commonName}, issuer {commonName} (defaults to subject), publicKey,
// signingKey, issuerPublicKey, days, isCA, dnsNames[], usages ['serverAuth','clientAuth'].
export function createCertificate(options) {
  const { subject, publicKey, signingKey, days = 825, isCA = false, dnsNames = [], usages = [] } = options;
  const issuer = options.issuer ?? subject;
  const issuerPublicKey = options.issuerPublicKey ?? publicKey;
  const notBefore = new Date(Date.now() - 5 * 60_000);
  const notAfter = new Date(notBefore.getTime() + days * 86_400_000);
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0] & 0x7f) | 0x40; // positive and no leading zero byte: DER needs minimal INTEGERs
  const algorithm = asn1.sequence([asn1.oid(OID.sha256WithRSA), asn1.nul()]);

  const extensions = [
    extension(OID.basicConstraints, true, asn1.sequence(isCA ? [asn1.bool(true)] : [])),
    // CA: keyCertSign + cRLSign (0x06, 1 unused bit); leaf: digitalSignature + keyEncipherment (0xa0, 5 unused).
    extension(OID.keyUsage, true, isCA ? asn1.bitString(Buffer.from([0x06]), 1) : asn1.bitString(Buffer.from([0xa0]), 5)),
    extension(OID.subjectKeyId, false, asn1.octets(keyId(publicKey))),
    extension(OID.authorityKeyId, false, asn1.sequence([asn1.tlv(0x80, keyId(issuerPublicKey))])),
  ];
  if (usages.length) extensions.push(extension(OID.extKeyUsage, false, asn1.sequence(usages.map((u) => asn1.oid(OID[u])))));
  if (dnsNames.length) extensions.push(extension(OID.subjectAltName, false, asn1.sequence(dnsNames.map((dns) => asn1.tlv(0x82, Buffer.from(dns))))));

  const tbs = asn1.sequence([
    asn1.explicit(0, asn1.integer(2)),
    asn1.integer(serial),
    algorithm,
    name(issuer),
    asn1.sequence([asn1.time(notBefore), asn1.time(notAfter)]),
    name(subject),
    publicKey.export({ type: 'spki', format: 'der' }),
    asn1.explicit(3, asn1.sequence(extensions)),
  ]);
  const signature = crypto.sign('sha256', tbs, signingKey);
  return toPem(asn1.sequence([tbs, algorithm, asn1.bitString(signature)]));
}

export function toPem(der) {
  const body = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;
}

export const keyToPem = (privateKey) => privateKey.export({ type: 'pkcs8', format: 'pem' });

export function describeCertificate(pem) {
  const cert = new crypto.X509Certificate(pem);
  return {
    subject: cert.subject, issuer: cert.issuer, validFrom: cert.validFrom, validTo: cert.validTo,
    fingerprint256: cert.fingerprint256, serialNumber: cert.serialNumber, ca: cert.ca,
    subjectAltName: cert.subjectAltName ?? '',
  };
}
