// A small RADIUS client codec (RFC 2865/2866/5176): Access-Request for tests and the GUI test
// tool, CoA-Request / Disconnect-Request for the Live Sessions page. Every request carries
// Message-Authenticator (Blast-RADIUS hardening) and replies are verified before use.
import crypto from 'node:crypto';
import dgram from 'node:dgram';

export const CODE = { ACCESS_REQUEST: 1, ACCESS_ACCEPT: 2, ACCESS_REJECT: 3, ACCOUNTING_REQUEST: 4, ACCOUNTING_RESPONSE: 5,
  DISCONNECT_REQUEST: 40, DISCONNECT_ACK: 41, DISCONNECT_NAK: 42, COA_REQUEST: 43, COA_ACK: 44, COA_NAK: 45 };

export const ATTR = { 'User-Name': 1, 'User-Password': 2, 'NAS-IP-Address': 4, 'NAS-Port': 5, 'Service-Type': 6, 'Framed-IP-Address': 8,
  'Reply-Message': 18, Class: 25, 'Vendor-Specific': 26, 'Session-Timeout': 27, 'Called-Station-Id': 30, 'Calling-Station-Id': 31,
  'NAS-Identifier': 32, 'Acct-Status-Type': 40, 'Acct-Session-Id': 44, 'NAS-Port-Type': 61, 'Tunnel-Type': 64, 'Tunnel-Medium-Type': 65,
  'Message-Authenticator': 80, 'Tunnel-Private-Group-Id': 81, 'Error-Cause': 101 };
const NAMES = Object.fromEntries(Object.entries(ATTR).map(([name, type]) => [type, name]));
const INTEGER = new Set([5, 6, 27, 40, 61, 64, 65, 101]);

const md5 = (...parts) => crypto.createHash('md5').update(Buffer.concat(parts)).digest();

function hidePassword(password, secret, authenticator) {
  const plain = Buffer.from(password);
  const padded = Buffer.alloc(Math.max(16, Math.ceil(plain.length / 16) * 16));
  plain.copy(padded);
  const out = Buffer.alloc(padded.length);
  let previous = authenticator;
  for (let offset = 0; offset < padded.length; offset += 16) {
    const key = md5(Buffer.from(secret), previous);
    for (let i = 0; i < 16; i++) out[offset + i] = padded[offset + i] ^ key[i];
    previous = out.subarray(offset, offset + 16);
  }
  return out;
}

function encodeValue(type, value) {
  if (Buffer.isBuffer(value)) return value;
  if (INTEGER.has(type)) { const b = Buffer.alloc(4); b.writeUInt32BE(Number(value)); return b; }
  if (type === 4 || type === 8) return Buffer.from(String(value).split('.').map(Number));
  return Buffer.from(String(value));
}

// attributes: [[name|type, value]] or [[26, {vendor, type, value}]]
export function encode({ code, id, secret, attributes, authenticator = null }) {
  const isAccess = code === CODE.ACCESS_REQUEST;
  const requestAuth = isAccess ? crypto.randomBytes(16) : Buffer.alloc(16);
  const parts = [];
  for (const [key, value] of attributes) {
    const type = typeof key === 'number' ? key : ATTR[key];
    if (!type) throw new Error(`unknown RADIUS attribute '${key}'`);
    let data;
    if (type === 2) data = hidePassword(value, secret, requestAuth);
    else if (type === 26) {
      const inner = Buffer.concat([Buffer.from([value.type, 2 + Buffer.byteLength(String(value.value))]), Buffer.from(String(value.value))]);
      data = Buffer.concat([Buffer.from([0, 0, 0, 0]), inner]);
      data.writeUInt32BE(value.vendor, 0);
    } else data = encodeValue(type, value);
    parts.push(Buffer.concat([Buffer.from([type, data.length + 2]), data]));
  }
  parts.push(Buffer.from([80, 18, ...Buffer.alloc(16)]));
  const body = Buffer.concat(parts);
  const packet = Buffer.concat([Buffer.from([code, id, 0, 0]), authenticator ?? requestAuth, body]);
  packet.writeUInt16BE(packet.length, 2);
  const mac = crypto.createHmac('md5', secret).update(packet).digest();
  mac.copy(packet, packet.length - 16);
  if (!isAccess) md5(packet, Buffer.from(secret)).copy(packet, 4); // CoA/Disconnect/Accounting request authenticator
  return { packet, requestAuth: packet.subarray(4, 20) };
}

export function decode(packet, secret, requestAuth) {
  const code = packet[0];
  const length = packet.readUInt16BE(2);
  const expected = md5(packet.subarray(0, 4), requestAuth, packet.subarray(20, length), Buffer.from(secret));
  if (!expected.equals(packet.subarray(4, 20))) throw new Error('RADIUS response authenticator mismatch (wrong shared secret?)');
  const attributes = [];
  for (let at = 20; at + 2 <= length;) {
    const type = packet[at];
    const size = packet[at + 1];
    if (size < 2) throw new Error('malformed RADIUS attribute length');
    const raw = packet.subarray(at + 2, at + size);
    if (type === 26) attributes.push({ name: 'Vendor-Specific', vendor: raw.readUInt32BE(0), type: raw[4], value: raw.subarray(6).toString('utf8') });
    else attributes.push({ name: NAMES[type] ?? `Attr-${type}`, value: INTEGER.has(type) ? raw.readUInt32BE(0) : raw.toString('utf8') });
    at += size;
  }
  return { code, attributes };
}

export function send({ host, port, secret, code, attributes, timeoutMs = 3000, retries = 1 }) {
  const id = crypto.randomInt(256);
  const { packet, requestAuth } = encode({ code, id, secret, attributes });
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket(host.includes(':') ? 'udp6' : 'udp4');
    let attempts = 0;
    let timer;
    const finish = (fn, value) => { clearTimeout(timer); socket.close(); fn(value); };
    const attempt = () => {
      attempts += 1;
      socket.send(packet, port, host);
      timer = setTimeout(() => (attempts > retries ? finish(reject, new Error(`no RADIUS reply from ${host}:${port}`)) : attempt()), timeoutMs);
    };
    socket.on('message', (message) => {
      if (message[1] !== id) return;
      try { finish(resolve, decode(message, secret, requestAuth)); } catch (error) { finish(reject, error); }
    });
    socket.on('error', (error) => finish(reject, error));
    attempt();
  });
}
