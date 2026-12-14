// RFC 4515 LDAP search filters: escaping user input and encoding a filter string to BER.
// Supports & | ! = ~= >= <= presence (=*), substrings (a*b*c) and extensible match
// (attr:1.2.840.113556.1.4.1941:=value, used for AD nested groups).
import * as asn1 from '../lib/asn1.js';

// Escape a value before it goes into a filter, so a user name cannot change the filter.
export function escapeFilterValue(value) {
  return String(value).replace(/[\\*()\0]/g, (char) => `\\${char.charCodeAt(0).toString(16).padStart(2, '0')}`);
}

function unescapeValue(text) {
  return Buffer.from(text.replace(/\\([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(Number.parseInt(hex, 16))), 'latin1');
}

export function parseFilter(text) {
  const source = String(text).trim();
  const wrapped = source.startsWith('(') ? source : `(${source})`;
  const [node, end] = parseAt(wrapped, 0);
  if (end !== wrapped.length) throw new Error(`unexpected text after LDAP filter at position ${end}: '${wrapped.slice(end)}'`);
  return node;
}

function parseAt(text, index) {
  if (text[index] !== '(') throw new Error(`LDAP filter must start with '(' at position ${index}`);
  const op = text[index + 1];
  if (op === '&' || op === '|' || op === '!') {
    const children = [];
    let at = index + 2;
    while (text[at] === '(') { const [child, next] = parseAt(text, at); children.push(child); at = next; }
    if (text[at] !== ')') throw new Error(`missing ')' in LDAP filter at position ${at}`);
    if (op === '!' && children.length !== 1) throw new Error('LDAP NOT filter must hold exactly one filter');
    const tag = { '&': 0xa0, '|': 0xa1, '!': 0xa2 }[op];
    return [asn1.tlv(tag, children), at + 1];
  }
  const close = findClose(text, index + 1);
  return [encodeItem(text.slice(index + 1, close)), close + 1];
}

function findClose(text, from) {
  for (let at = from; at < text.length; at++) {
    if (text[at] === '\\') { at += 2; continue; }
    if (text[at] === '(') throw new Error(`unescaped '(' inside an LDAP filter item at position ${at}`);
    if (text[at] === ')') return at;
  }
  throw new Error('LDAP filter item is not closed');
}

function encodeItem(item) {
  const match = /^([^=~<>:]*)(:[^=]*)?(~=|>=|<=|:=|=)(.*)$/s.exec(item);
  if (!match) throw new Error(`cannot parse LDAP filter item '${item}'`);
  const [, attr, extensible, operator, value] = match;
  if (extensible || operator === ':=') return encodeExtensible(attr, extensible ?? '', value);
  if (!attr) throw new Error(`LDAP filter item '${item}' has no attribute`);
  if (operator === '=' && value === '*') return asn1.tlv(0x87, Buffer.from(attr));
  if (operator === '=' && /(^|[^\\])\*/.test(value)) return encodeSubstrings(attr, value);
  const tag = { '=': 0xa3, '>=': 0xa5, '<=': 0xa6, '~=': 0xa8 }[operator];
  return asn1.sequence([asn1.octets(attr), asn1.octets(unescapeValue(value))], tag);
}

function encodeSubstrings(attr, value) {
  const parts = value.split(/(?<!\\)\*/);
  const pieces = [];
  parts.forEach((part, i) => {
    if (!part) return;
    const tag = i === 0 ? 0x80 : i === parts.length - 1 ? 0x82 : 0x81;
    pieces.push(asn1.tlv(tag, unescapeValue(part)));
  });
  return asn1.sequence([asn1.octets(attr), asn1.sequence(pieces)], 0xa4);
}

function encodeExtensible(attr, extensible, value) {
  const segments = extensible.split(':').filter(Boolean);
  const dnAttributes = segments.includes('dn');
  const rule = segments.find((segment) => segment !== 'dn');
  const items = [];
  if (rule) items.push(asn1.tlv(0x81, Buffer.from(rule)));
  if (attr) items.push(asn1.tlv(0x82, Buffer.from(attr)));
  items.push(asn1.tlv(0x83, unescapeValue(value)));
  if (dnAttributes) items.push(asn1.tlv(0x84, Buffer.from([0xff])));
  return asn1.sequence(items, 0xa9);
}
