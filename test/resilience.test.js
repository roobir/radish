// Inputs that used to end the whole Radish process (GUI, RADIUS and TACACS+ together): broken
// %-escapes in a cookie or path, an unparsable request target, and an LDAP "server" that does
// not speak LDAP. Each must fail only its own request, and every service must keep answering.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createRadish } from '../src/app.js';
import { connect } from '../src/ldap/client.js';
import { lookupUser } from '../src/ldap/directory.js';
import { parseCookies } from '../src/web/http.js';
import { testConfig, quietLog } from './helpers.js';

// Raw HTTP/1.1, because fetch() refuses to send some of these requests at all.
function rawRequest(port, text) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.write(text));
    let reply = '';
    socket.on('data', (chunk) => { reply += chunk; });
    socket.on('end', () => resolve(reply));
    socket.on('error', reject);
  });
}
const statusOf = (reply) => Number(/^HTTP\/1\.1 (\d{3})/.exec(reply)?.[1] ?? 0);
const tcpOpen = (port) => new Promise((resolve) => {
  const socket = net.connect(port, '127.0.0.1', () => { socket.destroy(); resolve(true); });
  socket.on('error', () => resolve(false));
});

test('cookie parsing drops values with a broken %-escape instead of throwing', () => {
  assert.deepEqual(parseCookies('radish=%E0%A4%A; theme=dark%20mode'), { theme: 'dark mode' });
  assert.deepEqual(parseCookies('a=%'), {});
});

test('malformed cookies, paths and request targets fail one request, not the process', async (t) => {
  const config = await testConfig({ radiusEnabled: false });
  const radish = createRadish(config, quietLog);
  const { http, tacacs } = await radish.start();
  t.after(() => radish.stop());
  const close = 'Host: radish.test\r\nConnection: close\r\n\r\n';
  const cookie = await rawRequest(http.port, `GET /api/session HTTP/1.1\r\nCookie: radish=%E0%A4%A\r\n${close}`);
  assert.equal(statusOf(cookie), 200, 'a broken cookie counts as no cookie');
  assert.match(cookie, /"authenticated":false/);
  assert.equal(statusOf(await rawRequest(http.port, `GET /api/r/users/%E0%A4%A HTTP/1.1\r\n${close}`)), 400);
  assert.equal(statusOf(await rawRequest(http.port, `GET http://[ HTTP/1.1\r\n${close}`)), 400);
  assert.equal(statusOf(await rawRequest(http.port, `GET /healthz HTTP/1.1\r\n${close}`)), 200, 'GUI still up');
  assert.ok(await tcpOpen(tacacs.port), 'TACACS+ still listening');
});

// Answers every request with an HTTP error page, like an LDAP URL pointing at a web port.
function notLdapServer(t) {
  const server = net.createServer((socket) => socket.on('data', () => socket.write('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nServer: a-web-server-on-the-ldap-port-padding-padding-padding\r\n\r\n')));
  t.after(() => server.close());
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)));
}

test('an LDAP source that does not speak LDAP fails cleanly with a hint', async (t) => {
  const port = await notLdapServer(t);
  const connection = await connect({ url: `ldap://127.0.0.1:${port}`, timeoutMs: 2000 });
  await assert.rejects(connection.bind('cn=svc,dc=lab', 'secret'), /invalid reply .*ldap:\/\/ vs ldaps:\/\//);
  connection.close();
  const source = { url: `ldap://127.0.0.1:${port}`, timeout_ms: 2000, tls_verify: 0, ca_pem: '', bind_dn: 'cn=svc,dc=lab', bind_password: 'secret', base_dn: 'dc=lab', user_filter: '(uid={username})', group_attribute: 'memberOf', nested_groups: 0 };
  await assert.rejects(lookupUser(source, 'alice', 'pw'), /invalid reply/);
});
