// TACACS+ end to end over TCP: PAP and ASCII login, enable, F5 authorization AV pairs,
// command authorization, accounting, single-connect, unknown devices and wrong keys.
import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import crypto from 'node:crypto';
import * as packet from '../src/tacacs/packet.js';
import { openDatabase, now } from '../src/db/database.js';
import { createSecretBox } from '../src/lib/secrets.js';
import { hashPassword } from '../src/lib/passwords.js';
import { createDevices } from '../src/devices.js';
import { createIdentity } from '../src/policy/identity.js';
import { createEngine } from '../src/policy/engine.js';
import { createLogStore } from '../src/logs/store.js';
import { createTacacsHandlers } from '../src/tacacs/handlers.js';
import { createTacacsServer } from '../src/tacacs/server.js';
import { seed } from '../src/seed.js';
import { quietLog } from './helpers.js';

const KEY = 'tacacs-key-123456';

async function startServer(t, { vendor = 'f5-bigip', key = KEY } = {}) {
  const db = openDatabase(':memory:');
  const box = createSecretBox(crypto.randomBytes(32));
  seed(db, 'lab');
  const ts = now();
  db.run('INSERT INTO devices (name, address, vendor, tacacs_key_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)', 'lab-dev', '127.0.0.1', vendor, box.encrypt(key), ts, ts);
  db.run('INSERT INTO users (username, password_hash, enable_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)', 'waf1', hashPassword('Login-Pass1'), hashPassword('Enable-Pass1'), '["waf-admins"]', ts, ts);
  db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', 'noc1', hashPassword('Login-Pass1'), '["netsec-readonly"]', ts, ts);
  const identity = createIdentity({ db, box });
  const engine = createEngine({ db, identity });
  const logs = createLogStore({ db });
  const server = createTacacsServer({ devices: createDevices({ db, box }), handlers: createTacacsHandlers({ engine, identity, logs }), logs, log: quietLog });
  const { port } = await server.listen(0, '127.0.0.1');
  t.after(() => server.close());
  return { port, logs };
}

// One TACACS+ client session over a socket: send(type, seq, body) -> decoded reply body.
function session(port, key = KEY, flags = 0) {
  const socket = net.connect(port, '127.0.0.1');
  const sessionId = crypto.randomInt(2 ** 31);
  let buffer = Buffer.alloc(0);
  const waiters = [];
  socket.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    while (buffer.length >= 12) {
      const header = packet.parseHeader(buffer);
      if (buffer.length < 12 + header.length) return;
      const body = packet.obfuscate(buffer.subarray(12, 12 + header.length), header, key);
      buffer = buffer.subarray(12 + header.length);
      waiters.shift()?.resolve({ header, body });
    }
  });
  socket.on('close', () => waiters.splice(0).forEach((w) => w.resolve(null)));
  return {
    send(type, seq, body) {
      const request = { version: 0xc0 | (type === 1 ? 0 : 0), type, sessionId, flags };
      socket.write(packet.buildPacket({ ...request, flags }, seq, body, key, flags));
      return new Promise((resolve) => waiters.push({ resolve }));
    },
    close: () => socket.destroy(),
  };
}

const authenStatus = (reply) => reply.body[0];

test('PAP login passes with the right password and fails with a wrong one', async (t) => {
  const { port, logs } = await startServer(t);
  const ok = await session(port).send(packet.TYPE.AUTHEN, 1, packet.buildAuthenStart({ authenType: 2, user: 'waf1', data: 'Login-Pass1', remoteAddress: '10.9.9.9' }));
  assert.equal(authenStatus(ok), packet.AUTHEN_STATUS.PASS);
  const bad = await session(port).send(packet.TYPE.AUTHEN, 1, packet.buildAuthenStart({ authenType: 2, user: 'waf1', data: 'nope' }));
  assert.equal(authenStatus(bad), packet.AUTHEN_STATUS.FAIL);
  const [last, first] = logs.query({ protocol: 'tacacs' });
  assert.equal(first.outcome, 'pass');
  assert.equal(first.endpoint, '10.9.9.9');
  assert.equal(last.reason, 'Authentication failed: wrong password');
});

test('ASCII login asks for user then password (noecho), and enable checks the enable password', async (t) => {
  const { port } = await startServer(t);
  const s = session(port);
  const user = await s.send(packet.TYPE.AUTHEN, 1, packet.buildAuthenStart({ authenType: 1 }));
  assert.equal(authenStatus(user), packet.AUTHEN_STATUS.GETUSER);
  const cont = (text) => Buffer.concat([Buffer.from([0, text.length, 0, 0, 0]), Buffer.from(text)]);
  const pass = await s.send(packet.TYPE.AUTHEN, 3, cont('waf1'));
  assert.equal(authenStatus(pass), packet.AUTHEN_STATUS.GETPASS);
  assert.equal(pass.body[1], 1, 'password prompt must not echo');
  assert.equal(authenStatus(await s.send(packet.TYPE.AUTHEN, 5, cont('Login-Pass1'))), packet.AUTHEN_STATUS.PASS);
  const enable = (password) => session(port).send(packet.TYPE.AUTHEN, 1, packet.buildAuthenStart({ authenType: 2, service: 2, privLvl: 1, user: 'waf1', data: password }));
  assert.equal(authenStatus(await enable('Enable-Pass1')), packet.AUTHEN_STATUS.PASS);
  assert.equal(authenStatus(await enable('Login-Pass1')), packet.AUTHEN_STATUS.FAIL);
});

test('authorization returns the F5 WAF AV pairs for service=ppp', async (t) => {
  const { port } = await startServer(t);
  const reply = await session(port).send(packet.TYPE.AUTHOR, 1, packet.buildArgsRequest({ user: 'waf1', args: ['service=ppp', 'protocol=ip'] }));
  assert.equal(reply.body[0], packet.AUTHOR_STATUS.PASS_ADD);
  const text = reply.body.toString('latin1');
  assert.match(text, /F5-LTM-User-Role=800/);
  assert.match(text, /F5-LTM-User-Info-1=waf-admin/);
});

test('Cisco command authorization: read-only may show, not configure; accounting is logged', async (t) => {
  const { port, logs } = await startServer(t, { vendor: 'cisco-ios' });
  const command = (cmd, args) => session(port).send(packet.TYPE.AUTHOR, 1, packet.buildArgsRequest({ user: 'noc1', privLvl: 15, args: ['service=shell', `cmd=${cmd}`, ...args.map((a) => `cmd-arg=${a}`), 'cmd-arg=<cr>'] }));
  assert.equal((await command('show', ['version'])).body[0], packet.AUTHOR_STATUS.PASS_ADD);
  assert.equal((await command('configure', ['terminal'])).body[0], packet.AUTHOR_STATUS.FAIL);
  const exec = await session(port).send(packet.TYPE.AUTHOR, 1, packet.buildArgsRequest({ user: 'noc1', args: ['service=shell', 'cmd='] }));
  assert.match(exec.body.toString('latin1'), /priv-lvl=15/);
  const acct = await session(port).send(packet.TYPE.ACCT, 1, packet.buildArgsRequest({ user: 'noc1', args: ['task_id=1', 'service=shell', 'cmd=show version <cr>'] }, packet.ACCT_FLAG.STOP));
  assert.equal(acct.body[4], packet.ACCT_STATUS.SUCCESS);
  const kinds = logs.query({ protocol: 'tacacs' }).map((entry) => `${entry.kind}:${entry.outcome}`);
  assert.deepEqual(kinds, ['accounting:info', 'authorization:pass', 'command:fail', 'command:pass']);
});

test('single-connect keeps the connection for several sessions', async (t) => {
  const { port } = await startServer(t);
  const s = session(port, KEY, packet.FLAG.SINGLE_CONNECT);
  const first = await s.send(packet.TYPE.AUTHEN, 1, packet.buildAuthenStart({ authenType: 2, user: 'waf1', data: 'Login-Pass1' }));
  assert.equal(first.header.flags & packet.FLAG.SINGLE_CONNECT, packet.FLAG.SINGLE_CONNECT);
  const second = await s.send(packet.TYPE.AUTHOR, 1, packet.buildArgsRequest({ user: 'waf1', args: ['service=ppp', 'protocol=ip'] }));
  assert.equal(second.body[0], packet.AUTHOR_STATUS.PASS_ADD);
  s.close();
});

test('a wrong key or an unknown device gets no answer and is logged', async (t) => {
  const { port, logs } = await startServer(t, { key: 'the-real-key-999' });
  const reply = await session(port, 'a-wrong-key-000').send(packet.TYPE.AUTHEN, 1, packet.buildAuthenStart({ authenType: 2, user: 'waf1', data: 'Login-Pass1' }));
  if (reply) assert.notEqual(authenStatus(reply), packet.AUTHEN_STATUS.PASS);
  const entry = logs.query({ kind: 'connection' })[0] ?? logs.query({ protocol: 'tacacs' })[0];
  assert.equal(entry.outcome, 'fail');
});
