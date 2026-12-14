// TACACS+ wire format (RFC 8907): 12-byte header, MD5 pseudo-pad body obfuscation, and the
// body layouts for authentication, authorization and accounting.
// size-exception: one protocol table (every body layout side by side); splitting it per packet
// type would scatter the shared field readers.
import crypto from 'node:crypto';

export const TYPE = { AUTHEN: 1, AUTHOR: 2, ACCT: 3 };
export const FLAG = { UNENCRYPTED: 0x01, SINGLE_CONNECT: 0x04 };
export const AUTHEN_STATUS = { PASS: 1, FAIL: 2, GETDATA: 3, GETUSER: 4, GETPASS: 5, RESTART: 6, ERROR: 7 };
export const AUTHEN_TYPE = { 1: 'ascii', 2: 'pap', 3: 'chap', 5: 'mschap', 6: 'mschapv2' };
export const AUTHEN_SERVICE = { 0: 'none', 1: 'login', 2: 'enable', 3: 'ppp', 7: 'x25', 9: 'nasi' };
export const AUTHOR_STATUS = { PASS_ADD: 0x01, PASS_REPL: 0x02, FAIL: 0x10, ERROR: 0x11 };
export const ACCT_FLAG = { START: 0x02, STOP: 0x04, WATCHDOG: 0x08 };
export const ACCT_STATUS = { SUCCESS: 0x01, ERROR: 0x02 };
export const HEADER_LENGTH = 12;
export const MAX_BODY = 65_535;

export function parseHeader(buffer) {
  return {
    version: buffer[0], type: buffer[1], seq: buffer[2], flags: buffer[3],
    sessionId: buffer.readUInt32BE(4), length: buffer.readUInt32BE(8),
  };
}

// The pseudo pad: MD5(session_id, key, version, seq_no [, previous hash]) repeated to length.
export function obfuscate(body, header, key) {
  if (!key) return Buffer.from(body);
  const sessionId = Buffer.alloc(4);
  sessionId.writeUInt32BE(header.sessionId);
  const base = Buffer.concat([sessionId, Buffer.from(key), Buffer.from([header.version, header.seq])]);
  const out = Buffer.alloc(body.length);
  let previous = Buffer.alloc(0);
  for (let offset = 0; offset < body.length; offset += 16) {
    previous = crypto.createHash('md5').update(Buffer.concat([base, previous])).digest();
    for (let i = 0; i < 16 && offset + i < body.length; i++) out[offset + i] = body[offset + i] ^ previous[i];
  }
  return out;
}

export function buildPacket(request, seq, body, key, extraFlags = 0) {
  const header = { version: request.version, type: request.type, seq, flags: (request.flags & FLAG.SINGLE_CONNECT) | extraFlags, sessionId: request.sessionId };
  const out = Buffer.alloc(HEADER_LENGTH);
  out[0] = header.version; out[1] = header.type; out[2] = seq; out[3] = header.flags;
  out.writeUInt32BE(header.sessionId, 4);
  out.writeUInt32BE(body.length, 8);
  return Buffer.concat([out, obfuscate(body, header, key)]);
}

// Reads consecutive length-prefixed strings after a fixed part.
function reader(body, offset) {
  let at = offset;
  return (length) => {
    if (at + length > body.length) throw new Error('TACACS+ body shorter than its declared field lengths (wrong shared key?)');
    const value = body.subarray(at, at + length);
    at += length;
    return value;
  };
}

const splitArg = (text) => {
  const index = text.search(/[=*]/);
  return index < 0 ? { name: text, value: '', optional: false } : { name: text.slice(0, index), value: text.slice(index + 1), optional: text[index] === '*' };
};

export function parseAuthenStart(body) {
  if (body.length < 8) throw new Error('TACACS+ authentication START is too short (wrong shared key?)');
  const read = reader(body, 8);
  return {
    action: body[0], privLvl: body[1], authenType: body[2], service: body[3],
    user: read(body[4]).toString('utf8'), port: read(body[5]).toString('utf8'),
    remoteAddress: read(body[6]).toString('utf8'), data: read(body[7]),
  };
}

export function parseAuthenContinue(body) {
  if (body.length < 5) throw new Error('TACACS+ authentication CONTINUE is too short');
  const read = reader(body, 5);
  return { userMessage: read(body.readUInt16BE(0)).toString('utf8'), data: read(body.readUInt16BE(2)), abort: Boolean(body[4] & 1) };
}

export function buildAuthenReply(status, message = '', { noEcho = false, data = '' } = {}) {
  const messageBytes = Buffer.from(message);
  const dataBytes = Buffer.from(data);
  const head = Buffer.alloc(6);
  head[0] = status; head[1] = noEcho ? 1 : 0;
  head.writeUInt16BE(messageBytes.length, 2);
  head.writeUInt16BE(dataBytes.length, 4);
  return Buffer.concat([head, messageBytes, dataBytes]);
}

// Authorization REQUEST and accounting REQUEST share the layout after accounting's flags byte.
function parseArgsBody(body, offset) {
  if (body.length < offset + 8) throw new Error('TACACS+ request is too short (wrong shared key?)');
  const count = body[offset + 7];
  const read = reader(body, offset + 8 + count);
  const user = read(body[offset + 4]).toString('utf8');
  const port = read(body[offset + 5]).toString('utf8');
  const remoteAddress = read(body[offset + 6]).toString('utf8');
  const args = [];
  for (let i = 0; i < count; i++) args.push(splitArg(read(body[offset + 8 + i]).toString('utf8')));
  return { authenMethod: body[offset], privLvl: body[offset + 1], authenType: body[offset + 2], service: body[offset + 3], user, port, remoteAddress, args };
}

export const parseAuthorRequest = (body) => parseArgsBody(body, 0);
export const parseAcctRequest = (body) => ({ flags: body[0], ...parseArgsBody(body, 1) });

export function buildAuthorReply(status, args = [], message = '') {
  const encoded = args.map((arg) => Buffer.from(`${arg.name}${arg.optional ? '*' : '='}${arg.value}`));
  const messageBytes = Buffer.from(message);
  const head = Buffer.alloc(6 + encoded.length);
  head[0] = status; head[1] = encoded.length;
  head.writeUInt16BE(messageBytes.length, 2);
  head.writeUInt16BE(0, 4);
  encoded.forEach((arg, i) => { head[6 + i] = arg.length; });
  return Buffer.concat([head, messageBytes, ...encoded]);
}

export function buildAcctReply(status, message = '') {
  const messageBytes = Buffer.from(message);
  const head = Buffer.alloc(5);
  head.writeUInt16BE(messageBytes.length, 0);
  head.writeUInt16BE(0, 2);
  head[4] = status;
  return Buffer.concat([head, messageBytes]);
}

// Client-side builders, used by the tests and the GUI "test TACACS+" tool.
export function buildAuthenStart({ action = 1, privLvl = 1, authenType = 2, service = 1, user = '', port = 'tty0', remoteAddress = '', data = '' }) {
  const parts = [user, port, remoteAddress, data].map((value) => Buffer.from(value));
  return Buffer.concat([Buffer.from([action, privLvl, authenType, service, ...parts.map((part) => part.length)]), ...parts]);
}

export function buildArgsRequest({ authenMethod = 6, privLvl = 1, authenType = 1, service = 1, user = '', port = 'tty0', remoteAddress = '', args = [] }, acctFlags = null) {
  const encoded = args.map((arg) => Buffer.from(arg));
  const strings = [user, port, remoteAddress].map((value) => Buffer.from(value));
  const fixed = [authenMethod, privLvl, authenType, service, ...strings.map((s) => s.length), encoded.length, ...encoded.map((a) => a.length)];
  return Buffer.concat([Buffer.from(acctFlags === null ? fixed : [acctFlags, ...fixed]), ...strings, ...encoded]);
}
