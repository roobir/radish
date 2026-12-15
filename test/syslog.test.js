// Syslog forwarding: authentications and admin changes (audit trail) both reach a real UDP
// listener as RFC 5424 lines, and JSON format carries the same fields.
import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { createSyslogForwarder, formatEntry } from '../src/logs/syslog.js';
import { createAudit } from '../src/audit.js';

test('auth entries and admin changes are forwarded over UDP', async (t) => {
  const server = dgram.createSocket('udp4');
  const received = [];
  server.on('message', (message) => received.push(message.toString()));
  await new Promise((resolve) => server.bind(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const syslog = createSyslogForwarder({ warn() {} });
  syslog.configure({ enabled: true, host: '127.0.0.1', port: server.address().port, protocol: 'udp', format: 'rfc5424' });
  const fakeDb = { run() {} };
  const audit = createAudit(fakeDb, { forward: syslog.forward });

  syslog.forward({ ts: '2026-12-15T10:00:00Z', protocol: 'radius', kind: 'authentication', outcome: 'pass', username: 'ann', reason: 'Access-Accept' });
  audit.record('devadmin', 'create suggested policy', 'device type', 'labber-pve', 'labber-pve sign-in');
  for (let i = 0; i < 50 && received.length < 2; i++) await new Promise((r) => setTimeout(r, 20));

  assert.equal(received.length, 2);
  assert.match(received[0], /^<86>1 2026-12-15T10:00:00Z \S+ radish - authentication \[radish@32473 .*username="ann"/);
  assert.match(received[1], /radish - audit \[radish@32473 protocol="admin" kind="audit" outcome="info" username="devadmin".*\] info devadmin create suggested policy device type labber-pve/);
  assert.equal(syslog.stats().sent, 2);
});

test('json format carries the same fields', () => {
  const line = JSON.parse(formatEntry({ ts: 't', kind: 'audit', outcome: 'info', username: 'x', reason: 'r' }, 'json'));
  assert.deepEqual([line.app, line.kind, line.username], ['radish', 'audit', 'x']);
});
