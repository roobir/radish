// The address of the browser behind the GUI request. Radish normally sits behind an ingress or
// reverse proxy, so the socket address is the proxy's. X-Forwarded-For is believed only when
// the socket peer is in RADISH_TRUSTED_PROXIES (IPs or CIDRs, comma separated); otherwise any
// client could pick its own address and dodge the sign-in lockout. Empty list = socket address.
import net from 'node:net';
import { cleanIp, contains, validAddress } from '../devices.js';

export function parseTrustedProxies(text = '') {
  const entries = String(text).split(',').map((item) => item.trim()).filter(Boolean);
  const invalid = entries.filter((entry) => !validAddress(entry));
  if (invalid.length) throw new Error(`RADISH_TRUSTED_PROXIES: not an IP or CIDR: ${invalid.join(', ')}`);
  return entries;
}

// True when the request's socket peer is a trusted proxy, so its X-Forwarded-* headers count.
export const createTrustCheck = (trustedProxies = []) => (request) =>
  trustedProxies.some((entry) => contains(entry, cleanIp(request.socket?.remoteAddress)));

export function createClientIp(trustedProxies = []) {
  const trusted = (ip) => trustedProxies.some((entry) => contains(entry, ip));

  // Walk X-Forwarded-For from the right (the hop nearest Radish): the first address that is not
  // a trusted proxy is the client. A malformed hop stops the walk at the last trusted address.
  return function clientIp(request) {
    let address = cleanIp(request.socket?.remoteAddress);
    if (!trustedProxies.length || !trusted(address)) return address;
    const header = request.headers['x-forwarded-for'];
    const hops = (Array.isArray(header) ? header.join(',') : String(header ?? '')).split(',').map((hop) => cleanIp(hop.trim())).filter(Boolean);
    for (const hop of hops.reverse()) {
      if (!net.isIP(hop)) break;
      address = hop;
      if (!trusted(hop)) break;
    }
    return address;
  };
}
