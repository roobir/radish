// Minimal ASN.1 BER/DER encoder and decoder shared by the LDAP client and the certificate
// builder. Encoders return Buffers; decode() returns {tag, constructed, value, children}.

function lengthBytes(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  for (let n = length; n > 0; n >>= 8) bytes.unshift(n & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

export const tlv = (tag, content) => {
  const body = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), lengthBytes(body.length), body]);
};

export function integer(value, tag = 0x02) {
  if (Buffer.isBuffer(value)) {
    const trimmed = value[0] & 0x80 ? Buffer.concat([Buffer.from([0]), value]) : value;
    return tlv(tag, trimmed);
  }
  const bytes = [];
  let n = value;
  do { bytes.unshift(n & 0xff); n = Math.floor(n / 256); } while (n > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(tag, Buffer.from(bytes));
}

export const octets = (value, tag = 0x04) => tlv(tag, Buffer.from(value ?? ''));
export const utf8 = (text) => tlv(0x0c, Buffer.from(text, 'utf8'));
export const bool = (value, tag = 0x01) => tlv(tag, Buffer.from([value ? 0xff : 0]));
export const enumerated = (value) => integer(value, 0x0a);
export const sequence = (items, tag = 0x30) => tlv(tag, items);
export const set = (items) => tlv(0x31, items);
export const nul = () => Buffer.from([0x05, 0x00]);
export const bitString = (bytes, unusedBits = 0) => tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), bytes]));
export const explicit = (number, inner) => tlv(0xa0 | number, [inner]);

export function oid(dotted) {
  const parts = dotted.split('.').map(Number);
  const bytes = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const chunk = [part & 0x7f];
    for (let n = part >> 7; n > 0; n >>= 7) chunk.unshift((n & 0x7f) | 0x80);
    bytes.push(...chunk);
  }
  return tlv(0x06, Buffer.from(bytes));
}

export function time(date) {
  const iso = date.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
  return date.getUTCFullYear() < 2050 ? tlv(0x17, Buffer.from(iso.slice(2))) : tlv(0x18, Buffer.from(iso));
}

// Decode one element at `offset`. Returns null when the buffer does not yet hold all of it.
export function decode(buffer, offset = 0) {
  if (buffer.length < offset + 2) return null;
  const tag = buffer[offset];
  let length = buffer[offset + 1];
  let header = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4) throw new Error(`unsupported BER length form (${count} bytes)`);
    if (buffer.length < offset + 2 + count) return null;
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + buffer[offset + 2 + i];
    header += count;
  }
  const end = offset + header + length;
  if (buffer.length < end) return null;
  const value = buffer.subarray(offset + header, end);
  const constructed = Boolean(tag & 0x20);
  const node = { tag, constructed, value, size: end - offset, children: [] };
  if (constructed) {
    for (let at = 0; at < value.length;) {
      const child = decode(value, at);
      if (!child) throw new Error('truncated BER element inside a constructed value');
      node.children.push(child);
      at += child.size;
    }
  }
  return node;
}

export function readInteger(node) {
  let n = 0;
  for (const byte of node.value) n = n * 256 + byte;
  return node.value.length && node.value[0] & 0x80 ? n - 2 ** (8 * node.value.length) : n;
}
