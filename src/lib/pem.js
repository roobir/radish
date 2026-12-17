// Checks a PEM bundle of CA certificates pasted into Settings (syslog over TLS), so a typo is
// refused when saving instead of failing silently on every forwarded log line later.
import crypto from 'node:crypto';

const MAX_BUNDLE = 20_000;
const BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

// Returns '' when the text is empty or every block is a certificate, otherwise the problem.
export function checkCaBundle(text) {
  const trimmed = String(text ?? '').trim();
  if (!trimmed) return '';
  if (trimmed.length > MAX_BUNDLE) return `longer than ${MAX_BUNDLE} characters`;
  const blocks = trimmed.match(BLOCK) ?? [];
  if (!blocks.length) return 'paste one or more PEM blocks (-----BEGIN CERTIFICATE----- ...)';
  if (trimmed.replace(BLOCK, '').trim()) return 'only PEM certificate blocks are allowed, no other text';
  for (const [index, block] of blocks.entries()) {
    // Not limited to CA:TRUE certificates: pinning a SIEM's self-signed certificate is valid too.
    try { new crypto.X509Certificate(block); } catch (error) { return `block ${index + 1} is not a valid certificate (${error.message})`; }
  }
  return '';
}
