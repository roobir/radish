// Minimal LDAPv3 client (bind, search, unbind) over ldap:// or ldaps:// with no dependencies.
// Enough for AD/LDAP identity sources: service bind, user lookup, user bind, group reads.
import net from 'node:net';
import tls from 'node:tls';
import * as asn1 from '../lib/asn1.js';
import { parseFilter } from './filter.js';

const RESULT_NAMES = { 0: 'success', 32: 'noSuchObject', 34: 'invalidDNSyntax', 49: 'invalidCredentials', 50: 'insufficientAccessRights', 53: 'unwillingToPerform' };

export class LdapError extends Error {
  constructor(code, message) { super(`LDAP ${RESULT_NAMES[code] ?? `result ${code}`}${message ? `: ${message}` : ''}`); this.code = code; }
}

export function connect({ url, timeoutMs = 5000, tlsVerify = true, caPem = '' }) {
  const target = new URL(url);
  const secure = target.protocol === 'ldaps:';
  if (!secure && target.protocol !== 'ldap:') throw new Error(`LDAP URL must start with ldap:// or ldaps:// (got ${url})`);
  const port = Number(target.port || (secure ? 636 : 389));
  const options = { host: target.hostname, port, servername: net.isIP(target.hostname) ? undefined : target.hostname,
    rejectUnauthorized: tlsVerify, ...(caPem ? { ca: caPem } : {}) };
  return new Promise((resolve, reject) => {
    const socket = secure ? tls.connect(options) : net.connect(options);
    const timer = setTimeout(() => { socket.destroy(); reject(new Error(`LDAP connect to ${target.host} timed out after ${timeoutMs} ms`)); }, timeoutMs);
    socket.once(secure ? 'secureConnect' : 'connect', () => { clearTimeout(timer); resolve(new LdapConnection(socket, timeoutMs)); });
    socket.once('error', (error) => { clearTimeout(timer); reject(new Error(`LDAP connect to ${target.host}: ${error.message}`)); });
  });
}

class LdapConnection {
  constructor(socket, timeoutMs) {
    this.socket = socket; this.timeoutMs = timeoutMs; this.nextId = 1; this.buffer = Buffer.alloc(0); this.pending = new Map();
    socket.on('data', (chunk) => this.onData(chunk));
    socket.on('error', (error) => this.failAll(error));
    socket.on('close', () => this.failAll(new Error('LDAP connection closed')));
  }

  // Runs in a socket event handler, where a throw would end the whole Radish process (RADIUS
  // and TACACS+ included). A reply that is not LDAP (wrong port, TLS mismatch, tampering) fails
  // the pending requests on this connection and closes it instead.
  onData(chunk) {
    try {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      for (let message = asn1.decode(this.buffer); message; message = asn1.decode(this.buffer)) {
        this.buffer = this.buffer.subarray(message.size);
        const [idNode, op] = message.children;
        if (message.tag !== 0x30 || idNode?.tag !== 0x02 || !op) throw new Error('reply is not an LDAP message');
        this.pending.get(asn1.readInteger(idNode))?.onMessage(op);
      }
    } catch (error) {
      this.failAll(new Error(`LDAP server sent an invalid reply (${error.message}); check the URL, port and ldap:// vs ldaps://`));
      this.socket.destroy();
    }
  }

  failAll(error) { for (const entry of this.pending.values()) entry.reject(error); this.pending.clear(); }

  request(protocolOp, collect) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`LDAP request timed out after ${this.timeoutMs} ms`)); }, this.timeoutMs);
      const done = (fn) => (value) => { clearTimeout(timer); this.pending.delete(id); fn(value); };
      this.pending.set(id, { onMessage: (op) => collect(op, done(resolve), done(reject)), reject: done(reject) });
      this.socket.write(asn1.sequence([asn1.integer(id), protocolOp]));
    });
  }

  bind(dn, password) {
    // An empty password is an anonymous "unauthenticated bind" that AD accepts: never allow it.
    if (dn && !password) return Promise.reject(new LdapError(49, 'empty password refused'));
    const op = asn1.sequence([asn1.integer(3), asn1.octets(dn ?? ''), asn1.tlv(0x80, Buffer.from(password ?? ''))], 0x60);
    return this.request(op, (response, resolve, reject) => {
      const [code, , message] = response.children;
      const result = asn1.readInteger(code);
      if (result === 0) resolve(true); else reject(new LdapError(result, message?.value.toString()));
    });
  }

  search({ base, filter, attributes = [], sizeLimit = 50 }) {
    const op = asn1.sequence([
      asn1.octets(base), asn1.enumerated(2), asn1.enumerated(0), asn1.integer(sizeLimit), asn1.integer(Math.ceil(this.timeoutMs / 1000)),
      asn1.bool(false), parseFilter(filter), asn1.sequence(attributes.map((name) => asn1.octets(name))),
    ], 0x63);
    const entries = [];
    return this.request(op, (response, resolve, reject) => {
      if (response.tag === 0x64) entries.push(readEntry(response));
      else if (response.tag === 0x65) {
        const [code, , message] = response.children;
        const result = asn1.readInteger(code);
        // 4 = sizeLimitExceeded: keep what arrived; 32 = base does not exist: no entries.
        if ([0, 4, 32].includes(result)) resolve(entries); else reject(new LdapError(result, message?.value.toString()));
      }
    });
  }

  close() {
    try { this.socket.end(asn1.sequence([asn1.integer(this.nextId++), Buffer.from([0x42, 0x00])])); } catch { /* already closed */ }
    this.socket.destroy();
  }
}

function readEntry(node) {
  const [dn, attrs] = node.children;
  const attributes = {};
  for (const attr of attrs.children) {
    const [type, values] = attr.children;
    attributes[type.value.toString().toLowerCase()] = values.children.map((v) => v.value.toString('utf8'));
  }
  return { dn: dn.value.toString('utf8'), attributes };
}
