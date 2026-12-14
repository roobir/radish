// LDAP client against an in-process fake directory: service bind, user search, groups (direct
// and nested), user bind, wrong passwords, empty passwords and filter-injection escaping.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import * as asn1 from '../src/lib/asn1.js';
import { parseFilter, escapeFilterValue } from '../src/ldap/filter.js';
import { lookupUser, testSource, cnOf } from '../src/ldap/directory.js';

const USERS = { 'cn=svc,dc=lab': 'svc-pass', 'cn=alice,ou=users,dc=lab': 'alice-pass' };
const seenFilters = [];

function fakeDirectory() {
  const server = net.createServer((socket) => {
    let buffer = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      for (let message = asn1.decode(buffer); message; message = asn1.decode(buffer)) {
        buffer = buffer.subarray(message.size);
        const [idNode, op] = message.children;
        const id = asn1.readInteger(idNode);
        const reply = (tag, children) => socket.write(asn1.sequence([asn1.integer(id), asn1.sequence(children, tag)]));
        const result = (tag, code) => reply(tag, [asn1.enumerated(code), asn1.octets(''), asn1.octets('')]);
        if (op.tag === 0x60) {
          const dn = op.children[1].value.toString();
          const password = op.children[2].value.toString();
          result(0x61, USERS[dn] && USERS[dn] === password ? 0 : 49);
        } else if (op.tag === 0x63) {
          const filter = op.children[6];
          seenFilters.push(filter);
          const entry = (dn, attrs) => reply(0x64, [asn1.octets(dn), asn1.sequence(Object.entries(attrs).map(([k, v]) => asn1.sequence([asn1.octets(k), asn1.set(v.map((x) => asn1.octets(x)))])))]);
          if (filter.tag === 0xa3 && filter.children[1].value.toString() === 'alice') entry('cn=alice,ou=users,dc=lab', { memberOf: ['CN=WAF-Admins,OU=Groups,DC=lab', 'CN=Domain Users,DC=lab'] });
          if (filter.tag === 0xa9) entry('CN=NetSec-All,OU=Groups,DC=lab', { cn: ['NetSec-All'] });
          result(0x65, 0);
        } else if (op.tag === 0x42) socket.end();
      }
    });
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

test('filter parsing encodes equality, AND, presence, substrings and extensible match', () => {
  assert.equal(parseFilter('(sAMAccountName=alice)')[0], 0xa3);
  assert.equal(parseFilter('(&(objectClass=user)(cn=a*b*c))')[0], 0xa0);
  assert.equal(parseFilter('(mail=*)')[0], 0x87);
  assert.equal(parseFilter('(member:1.2.840.113556.1.4.1941:=CN=x,DC=y)')[0], 0xa9);
  assert.throws(() => parseFilter('(cn=a'), /not closed/);
  assert.equal(escapeFilterValue('a*b(c)\\'), 'a\\2ab\\28c\\29\\5c');
  assert.equal(cnOf('CN=WAF\\, Admins,OU=x'), 'WAF, Admins');
});

test('lookupUser: groups, nested groups, password check and failure modes', async (t) => {
  const server = await fakeDirectory();
  t.after(() => server.close());
  const source = { url: `ldap://127.0.0.1:${server.address().port}`, bind_dn: 'cn=svc,dc=lab', bind_password: 'svc-pass', base_dn: 'dc=lab',
    user_filter: '(sAMAccountName={username})', group_attribute: 'memberOf', nested_groups: 0, tls_verify: 1, ca_pem: '', timeout_ms: 2000 };

  const ok = await lookupUser(source, 'alice', 'alice-pass');
  assert.equal(ok.found, true);
  assert.equal(ok.passwordOk, true);
  assert.deepEqual(ok.groups, ['WAF-Admins', 'Domain Users']);

  assert.equal((await lookupUser(source, 'alice', 'wrong')).passwordOk, false);
  assert.equal((await lookupUser(source, 'alice', '')).passwordOk, false, 'an empty password must never bind');
  assert.equal((await lookupUser(source, 'bob', 'x')).found, false);

  const nested = await lookupUser({ ...source, nested_groups: 1 }, 'alice', null);
  assert.ok(nested.groups.includes('NetSec-All'));
  assert.equal(nested.passwordOk, null);

  await lookupUser(source, 'al*ce)(|(cn=*', null);
  const injected = seenFilters.at(-1);
  assert.equal(injected.tag, 0xa3, 'the injected filter stays a single equality match');
  assert.equal(injected.children[1].value.toString(), 'al*ce)(|(cn=*');

  await assert.rejects(lookupUser({ ...source, bind_password: 'bad' }, 'alice', null), /invalidCredentials/);
  assert.equal((await testSource(source, '')).ok, true);
  assert.deepEqual((await testSource(source, 'alice')).groups, ['WAF-Admins', 'Domain Users']);
  assert.equal((await testSource({ ...source, url: 'ldap://127.0.0.1:1' }, '')).ok, false);
});
