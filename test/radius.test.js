// RADIUS: the packet codec, CoA against a fake device, and (when FreeRADIUS is installed) the
// full path device -> radiusd -> rlm_rest -> Radish policy -> Access-Accept with vendor VSAs.
import test from 'node:test';
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { encode, decode, send, CODE } from '../src/radius/packet.js';
import { createRadish } from '../src/app.js';
import { hashPassword } from '../src/lib/passwords.js';
import { now } from '../src/db/database.js';
import { testConfig, quietLog } from './helpers.js';

const SECRET = 'radius-secret-123';

test('codec: Message-Authenticator and response authenticator are checked', () => {
  const { packet, requestAuth } = encode({ code: CODE.ACCESS_REQUEST, id: 7, secret: SECRET, attributes: [['User-Name', 'bob'], ['User-Password', 'pw']] });
  assert.equal(packet[0], CODE.ACCESS_REQUEST);
  // encode() with the request authenticator builds a valid response (as a device would).
  const reply = encode({ code: CODE.ACCESS_ACCEPT, id: 7, secret: SECRET, attributes: [['Reply-Message', 'hi']], authenticator: requestAuth });
  assert.equal(decode(reply.packet, SECRET, requestAuth).attributes[0].value, 'hi');
  assert.throws(() => decode(reply.packet, 'other-secret', requestAuth), /authenticator mismatch/);
  const forged = Buffer.from(reply.packet);
  forged[forged.length - 20] ^= 0xff;
  assert.throws(() => decode(forged, SECRET, requestAuth), /authenticator mismatch/);
});

function fakeCoaDevice(t) {
  const socket = dgram.createSocket('udp4');
  socket.on('message', (message, remote) => {
    const ack = message[0] === CODE.DISCONNECT_REQUEST ? CODE.DISCONNECT_ACK : CODE.COA_ACK;
    const { packet } = encode({ code: ack, id: message[1], secret: SECRET, attributes: [], authenticator: message.subarray(4, 20) });
    socket.send(packet, remote.port, remote.address);
  });
  t.after(() => socket.close());
  return new Promise((resolve) => socket.bind(0, '127.0.0.1', () => resolve(socket.address().port)));
}

async function waitForReply(options, deadline = Date.now() + 15_000) {
  for (;;) {
    try { return await send({ ...options, timeoutMs: 700, retries: 0 }); } catch (error) {
      if (Date.now() > deadline) throw error;
    }
  }
}

test('FreeRADIUS end to end: PAP F5 WAF admin, reject, MAB, accounting and CoA', async (t) => {
  const config = await testConfig();
  if (!config.freeradiusFound) return t.skip('FreeRADIUS is not installed here (CI runs this in the image build)');
  const radish = createRadish(config, quietLog);
  await radish.start();
  t.after(() => radish.stop());
  const coaPort = await fakeCoaDevice(t);
  const ts = now();
  radish.db.run('INSERT INTO devices (name, address, vendor, radius_secret_enc, coa_port, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)', 'bigip-lab', '127.0.0.1', 'f5-bigip', radish.box.encrypt(SECRET), coaPort, ts, ts);
  radish.db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', 'waf1', hashPassword('Radius-Pass1'), '["waf-admins"]', ts, ts);
  radish.db.run('INSERT INTO endpoints (mac, group_name, created_at, updated_at) VALUES (?, ?, ?, ?)', 'aa:bb:cc:dd:ee:01', 'printers', ts, ts);
  const target = { host: '127.0.0.1', port: config.radiusAuthPort, secret: SECRET };

  const accept = await waitForReply({ ...target, code: CODE.ACCESS_REQUEST, attributes: [['User-Name', 'waf1'], ['User-Password', 'Radius-Pass1'], ['Service-Type', 1]] });
  assert.equal(accept.code, CODE.ACCESS_ACCEPT);
  const vsa = (type) => accept.attributes.find((a) => a.vendor === 3375 && a.type === type);
  assert.equal(vsa(12).value, 'waf-admin');
  assert.equal(Buffer.from(vsa(1).value, 'utf8').readUInt32BE(0), 800);

  const reject = await send({ ...target, code: CODE.ACCESS_REQUEST, attributes: [['User-Name', 'waf1'], ['User-Password', 'wrong']] });
  assert.equal(reject.code, CODE.ACCESS_REJECT);

  const mab = await send({ ...target, code: CODE.ACCESS_REQUEST, attributes: [['User-Name', 'aabbccddee01'], ['User-Password', 'aabbccddee01'], ['Calling-Station-Id', 'AA-BB-CC-DD-EE-01'], ['Service-Type', 10], ['NAS-Port-Type', 15]] });
  assert.equal(mab.code, CODE.ACCESS_ACCEPT);
  assert.ok(mab.attributes.some((a) => a.name === 'Tunnel-Private-Group-Id' && a.value.endsWith('99')));

  await assert.rejects(send({ ...target, secret: 'not-the-secret', code: CODE.ACCESS_REQUEST, attributes: [['User-Name', 'waf1'], ['User-Password', 'x']], timeoutMs: 800, retries: 0 }));

  const acct = await send({ host: '127.0.0.1', port: config.radiusAcctPort, secret: SECRET, code: CODE.ACCOUNTING_REQUEST,
    attributes: [['Acct-Status-Type', 1], ['Acct-Session-Id', 'sess-1'], ['User-Name', 'waf1'], ['Calling-Station-Id', 'aa:bb:cc:dd:ee:01']] });
  assert.equal(acct.code, CODE.ACCOUNTING_RESPONSE);
  const session = radish.db.get("SELECT * FROM radius_sessions WHERE status = 'active'");
  assert.equal(session.username, 'waf1');

  const logs = radish.logs.query({ protocol: 'radius', kind: 'authentication' });
  assert.deepEqual(logs.map((entry) => entry.outcome), ['pass', 'fail', 'pass']);
  assert.equal(logs[2].profile, 'F5 WAF Application Security Administrator');
  assert.ok(!JSON.stringify(logs).includes('Radius-Pass1'), 'passwords never reach the log');

  const sessionKey = radish.db.get('SELECT session_id FROM radius_sessions').session_id;
  const coa = await radish.sessions.changeOfAuthorization(sessionKey, 'disconnect', 'tester');
  assert.equal(coa.ok, true, coa.message);
});
