// Vendor onboarding regressions found in the 0.1.6 review: paste blocks the device CLI accepts,
// FortiGate admin line order, Panorama's own config tree, NT hashes only with PEAP, and a real
// FreeRADIUS Panorama login (PAP accepted with the Panorama role, CHAP refused and explained).
import test from 'node:test';
import assert from 'node:assert/strict';
import { snippetFor, snippetTemplate, describeLibrary } from '../src/templates/index.js';
import { blockPart } from '../public/js/blocks.js';
import { validateResource } from '../src/web/validate.js';
import { resourceDefinitions } from '../src/web/resources.js';
import { createSecretBox } from '../src/lib/secrets.js';
import { send, CODE } from '../src/radius/packet.js';
import { createRadish } from '../src/app.js';
import { hashPassword } from '../src/lib/passwords.js';
import { now } from '../src/db/database.js';
import { testConfig, quietLog } from './helpers.js';
import crypto from 'node:crypto';

const SETTINGS = { server: '192.0.2.10', authPort: 1812, acctPort: 1813, tacacsPort: 49, secret: 'S3cret-value', tacacsKey: 'K3y-value' };
const lines = (text) => text.split('\n').filter((line) => line.trim());

test('PAN-OS, Panorama and Gaia paste blocks hold commands only (their CLIs reject comment lines)', () => {
  for (const key of ['paloalto-panos', 'paloalto-panorama', 'checkpoint-gaia']) {
    const snippet = snippetFor(key, SETTINGS);
    for (const part of ['radius', 'tacacs']) {
      for (const line of lines(snippet[part])) assert.doesNotMatch(line, /^\s*(#|!|\/\/)/, `${key} ${part}: "${line}"`);
    }
  }
});

test('Panorama configures its own server and authentication profiles, with PAP', () => {
  const { radius, tacacs } = snippetFor('paloalto-panorama', SETTINGS);
  for (const text of [radius, tacacs]) {
    assert.doesNotMatch(text, /^set shared /m, 'the shared tree on Panorama is pushed to firewalls');
    assert.match(text, /^set deviceconfig system authentication-profile /m);
    assert.match(text, /protocol PAP$/m);
  }
  assert.match(radius, /^set panorama server-profile radius RADISH server radish ip-address 192\.0\.2\.10 port 1812 secret S3cret-value$/m);
});

test('FortiGate wildcard admins set the VDOM before the remote group', () => {
  const snippet = snippetFor('fortinet-fortigate', SETTINGS);
  for (const part of ['radius', 'tacacs']) {
    const text = snippet[part];
    const vdom = text.indexOf('set vdom "root"');
    const group = text.indexOf('set remote-group');
    assert.ok(vdom > 0 && group > vdom, `${part}: vdom must come before remote-group`);
    assert.match(text, /set accprofile-override enable/);
  }
  assert.match(snippet.radius, /set secret "S3cret-value"/);
  assert.match(snippet.tacacs, /set authen-type pap\n\s+set authorization enable/);
});

// Field report from FortiGate-VM 7.6.9: FortiOS asks for the admin's own password while it saves
// an administrator, so the admin block is pasted on its own, and the GUI default admin type
// ("Match a user on a remote server group") lets only one user in.
test('FortiGate guide pastes the admin block separately and names the right admin type', () => {
  const guide = describeLibrary().find((type) => type.key === 'fortinet-fortigate').guide;
  const block = snippetTemplate('fortinet-fortigate').radius;
  const parts = guide.steps.filter((step) => step.code === 'radius').map((step) => blockPart(block, step));
  assert.equal(parts.length, 2);
  assert.ok(!parts[0].includes('config system admin') && parts[0].includes('config user radius') && parts[0].includes('config system accprofile'));
  assert.ok(parts[1].startsWith('config system admin') && parts[1].includes('set wildcard enable'));
  assert.equal(lines(parts.join('\n')).join('\n'), lines(block).join('\n'), 'the two steps together are the whole block');
  assert.match(guide.steps.map((step) => step.text).join(' '), /Match all users in a remote server group/);
  assert.ok(guide.gotchas.some((text) => /Match a user on a remote server group.*only the one user name/.test(text)));
  assert.equal(blockPart('edited block without the marker', { until: 'config system admin' }), 'edited block without the marker', 'an edited block is shown whole');
  assert.equal(blockPart('edited block without the marker', { from: 'config system admin' }), '');
});

test('NT hashes are stored only while PEAP-MSCHAPv2 is allowed', () => {
  const box = createSecretBox(crypto.randomBytes(32));
  const users = resourceDefinitions().users;
  const plain = validateResource(users, { username: 'alice', password: 'Password-123' }, { box });
  assert.deepEqual(plain.errors, []);
  assert.equal(plain.values.nt_hash_enc, null);
  const peap = validateResource(users, { username: 'bob', password: 'Password-123', allow_peap: true }, { box });
  assert.ok(peap.values.nt_hash_enc, 'PEAP users keep an encrypted NT hash');
  const off = validateResource(users, { allow_peap: false }, { box, existing: { allow_peap: 1, nt_hash_enc: peap.values.nt_hash_enc } });
  assert.equal(off.values.nt_hash_enc, null, 'turning PEAP off drops the hash');
  const on = validateResource(users, { allow_peap: true }, { box, existing: { allow_peap: 0, nt_hash_enc: null } });
  assert.match(on.errors.join(), /set the password again/);
});

test('FreeRADIUS end to end: Panorama PAP gets the Panorama role, CHAP is refused with a reason', async (t) => {
  const config = await testConfig();
  if (!config.freeradiusFound) return t.skip('FreeRADIUS is not installed here (CI runs this in the image build)');
  const radish = createRadish(config, quietLog);
  await radish.start();
  t.after(() => radish.stop());
  const ts = now();
  const secret = 'radius-secret-123';
  radish.db.run('INSERT INTO devices (name, address, vendor, radius_secret_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)', 'panorama-lab', '127.0.0.1', 'paloalto-panorama', radish.box.encrypt(secret), ts, ts);
  radish.db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', 'pano1', hashPassword('Panorama-Pass1'), '["netsec-admins"]', ts, ts);
  const target = { host: '127.0.0.1', port: config.radiusAuthPort, secret };
  // What PAN-OS sends: no Service-Type; NAS-Identifier is the authentication profile name.
  const request = [['User-Name', 'pano1'], ['User-Password', 'Panorama-Pass1'], ['NAS-Identifier', 'RADISH-ADMINS']];
  let accept;
  for (const deadline = Date.now() + 15_000; ;) {
    try { accept = await send({ ...target, code: CODE.ACCESS_REQUEST, attributes: request, timeoutMs: 700, retries: 0 }); break; } catch (error) {
      if (Date.now() > deadline) throw error;
    }
  }
  assert.equal(accept.code, CODE.ACCESS_ACCEPT);
  const role = accept.attributes.find((a) => a.vendor === 25461 && a.type === 3);
  assert.equal(role?.value, 'superuser', 'PaloAlto-Panorama-Admin-Role');
  assert.ok(!accept.attributes.some((a) => a.vendor === 25461 && a.type === 1), 'never the firewall role attribute');

  const chap = await send({ ...target, code: CODE.ACCESS_REQUEST, attributes: [['User-Name', 'pano1'], [3, Buffer.alloc(17)]] });
  assert.equal(chap.code, CODE.ACCESS_REJECT);
  const [last] = radish.logs.query({ protocol: 'radius', kind: 'authentication' });
  assert.match(last.reason, /CHAP is not supported/);
});
