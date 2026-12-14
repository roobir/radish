// Network device lookup by source address. A device's address is a single IP or a CIDR range;
// the most specific match wins, so a /32 entry overrides a /24 "whole lab subnet" entry.
import net from 'node:net';

export const cleanIp = (address) => String(address ?? '').replace(/^::ffff:/, '');

export function prefixLength(address) {
  const [base, bits] = String(address).split('/');
  if (bits !== undefined) return Number(bits);
  return net.isIPv6(base) ? 128 : 32;
}

export function contains(address, ip) {
  const [base, bits] = String(address).trim().split('/');
  if (!net.isIP(base) || !net.isIP(ip) || net.isIPv6(base) !== net.isIPv6(ip)) return false;
  if (bits === undefined) return base === ip;
  const list = new net.BlockList();
  const family = net.isIPv6(base) ? 'ipv6' : 'ipv4';
  list.addSubnet(base, Number(bits), family);
  return list.check(ip, family);
}

export function validAddress(address) {
  const [base, bits, extra] = String(address ?? '').trim().split('/');
  if (extra !== undefined || !net.isIP(base)) return false;
  if (bits === undefined) return true;
  const max = net.isIPv6(base) ? 128 : 32;
  return /^\d+$/.test(bits) && Number(bits) >= 0 && Number(bits) <= max;
}

export function createDevices({ db, box }) {
  function findByIp(address) {
    const ip = cleanIp(address);
    const candidates = db.all('SELECT * FROM devices WHERE enabled = 1').filter((device) => contains(device.address, ip));
    candidates.sort((a, b) => prefixLength(b.address) - prefixLength(a.address));
    const device = candidates[0];
    if (!device) return null;
    return {
      id: device.id, name: device.name, vendor: device.vendor, location: device.location, address: device.address, ip,
      radiusSecret: box.decrypt(device.radius_secret_enc), tacacsKey: box.decrypt(device.tacacs_key_enc),
      coaPort: device.coa_port, requireMessageAuthenticator: device.require_message_authenticator,
    };
  }

  function findById(id) {
    const device = db.get('SELECT * FROM devices WHERE id = ?', id);
    if (!device) return null;
    return { ...device, radiusSecret: box.decrypt(device.radius_secret_enc), tacacsKey: box.decrypt(device.tacacs_key_enc) };
  }

  return { findByIp, findById };
}

export const deviceContext = (device) => (device
  ? { name: device.name, vendor: device.vendor, location: device.location, ip: device.ip }
  : { name: 'unknown', vendor: '', location: '', ip: '' });
