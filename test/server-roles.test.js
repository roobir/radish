// Admin and read-only roles on Linux servers and Proxmox VE, decided in Radish (0.1.7).
// pam_radius sends the PAM service as NAS-Identifier (client_id=sshd / sudo / proxmox-ve), so
// with the suggested policy a read-only user passes SSH and is refused sudo, an admin passes
// both, and Proxmox accepts both groups with their own profile. Also: the guide form fills the
// paste blocks with the typed values (a secret with "$&" stays as typed).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRadish } from '../src/app.js';
import { addPlan } from '../src/seed.js';
import { policyPlan } from '../src/templates/policies.js';
import { snippetTemplate } from '../src/templates/index.js';
import { fillGuide } from '../public/js/pages/guide-fill.js';
import { send, CODE } from '../src/radius/packet.js';
import { hashPassword } from '../src/lib/passwords.js';
import { now } from '../src/db/database.js';
import { testConfig, quietLog } from './helpers.js';

const SECRET = 'radius-secret-123';

test('guide blocks are filled with the default ports and the server address from Settings', () => {
  const text = snippetTemplate('linux-rhel').radius;
  const filled = fillGuide(text, { serverAddress: '192.0.2.10' });
  assert.match(filled, /'192\.0\.2\.10:1812 {3}<radius-shared-secret> {3}5'/);
  assert.doesNotMatch(filled, /\{\{/);
  assert.match(snippetTemplate('linux').radius, /client_id=sudo' \/etc\/pam\.d\/sudo/);
});

test('FreeRADIUS end to end: Linux admins get SSH and sudo, read-only SSH only; Proxmox takes both', async (t) => {
  const config = await testConfig();
  if (!config.freeradiusFound) return t.skip('FreeRADIUS is not installed here (CI runs this in the image build)');
  const radish = createRadish(config, quietLog);
  await radish.start();
  t.after(() => radish.stop());
  const ts = now();
  const db = radish.db;
  db.run('INSERT INTO devices (name, address, vendor, radius_secret_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)', 'vm-lab', '127.0.0.1', 'linux', radish.box.encrypt(SECRET), ts, ts);
  db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', 'adm1', hashPassword('Admin-Pass-1'), '["server-admins"]', ts, ts);
  db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', 'ro1', hashPassword('Read-Pass-1'), '["server-readonly"]', ts, ts);
  db.transaction(() => { addPlan(db, policyPlan('linux')); addPlan(db, policyPlan('proxmox-ve')); });

  // 2.5 s per try: FreeRADIUS holds a reject back for about a second (reject_delay).
  const ask = async (user, password, service) => {
    const attributes = [['User-Name', user], ['User-Password', password], ['NAS-Identifier', service]];
    for (const deadline = Date.now() + 15_000; ;) {
      try { return (await send({ host: '127.0.0.1', port: config.radiusAuthPort, secret: SECRET, code: CODE.ACCESS_REQUEST, attributes, timeoutMs: 2500, retries: 0 })).code; } catch (error) {
        if (Date.now() > deadline) throw error;
      }
    }
  };
  assert.equal(await ask('adm1', 'Admin-Pass-1', 'sshd'), CODE.ACCESS_ACCEPT, 'admin SSH');
  assert.equal(await ask('adm1', 'Admin-Pass-1', 'sudo'), CODE.ACCESS_ACCEPT, 'admin sudo');
  assert.equal(await ask('ro1', 'Read-Pass-1', 'sshd'), CODE.ACCESS_ACCEPT, 'read-only SSH');
  assert.equal(await ask('ro1', 'Read-Pass-1', 'sudo'), CODE.ACCESS_REJECT, 'read-only sudo is refused');
  const [last] = radish.logs.query({ protocol: 'radius', kind: 'authentication' });
  assert.equal(last.rule, 'Default');

  db.run("UPDATE devices SET vendor = 'proxmox-ve' WHERE name = 'vm-lab'");
  assert.equal(await ask('ro1', 'Read-Pass-1', 'proxmox-ve'), CODE.ACCESS_ACCEPT, 'Proxmox read-only');
  assert.equal(radish.logs.query({ protocol: 'radius', kind: 'authentication' })[0].profile, 'Proxmox read-only (PVEAuditor)');
});
