// The demo world: a throwaway Radish (lab sample, real FreeRADIUS from the local install, see
// test/helpers.js), invented devices and users, and a stream of RADIUS logins so the live log
// and dashboard move. Everything is made up: documentation-range addresses (192.0.2.0/24) for
// the listed devices; the one that sends traffic is this machine (127.0.0.1).
import { createRadish } from '../src/app.js';
import { hashPassword } from '../src/lib/passwords.js';
import { now } from '../src/db/database.js';
import { send, CODE } from '../src/radius/packet.js';
import { testConfig, quietLog } from '../test/helpers.js';

const SECRET = 'demo-radius-secret';
// Mostly people the F5 policy lets in; eve (no admin group) shows a policy deny now and then.
const USERS = [['ana', 'waf-admins'], ['ben', 'netsec-admins'], ['chris', 'netsec-readonly'], ['dana', 'netsec-admins'], ['farid', 'waf-admins'], ['eve', 'contractors']];
const DEVICES = [['bigip-edge', '127.0.0.1'], ['pa-dc1-fw1', '192.0.2.21'], ['panorama', '192.0.2.20'], ['cp-gw1', '192.0.2.31'], ['core-sw1', '192.0.2.41']];
const PASSWORD = 'Demo-Password-1';

export async function startWorld() {
  const config = await testConfig();
  if (!config.freeradiusFound) throw new Error('FreeRADIUS is not installed (brew install freeradius-server)');
  const radish = createRadish(config, quietLog);
  await radish.start();
  const t = now();
  const device = (name, address, vendor) => radish.db.run('INSERT INTO devices (name, address, vendor, radius_secret_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)', name, address, vendor, radish.box.encrypt(SECRET), t, t);
  device('bigip-edge', '127.0.0.1', 'f5-bigip');
  device('pa-dc1-fw1', '192.0.2.21', 'paloalto-panos');
  device('panorama', '192.0.2.20', 'paloalto-panorama');
  device('cp-gw1', '192.0.2.31', 'checkpoint-gaia');
  device('core-sw1', '192.0.2.41', 'cisco-ios');
  device('pve-01', '192.0.2.51', 'proxmox-ve');
  for (const [name, group] of USERS) radish.db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', name, hashPassword(PASSWORD), JSON.stringify([group]), t, t);
  seedHistory(radish.db);
  const base = `http://127.0.0.1:${config.httpPort}`;
  await fetch(`${base}/api/setup`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: 'test-setup-token', username: 'admin', password: 'Demo-Admin-Pass-1' }) });

  const login = (user, password) => send({ host: '127.0.0.1', port: config.radiusAuthPort, secret: SECRET, code: CODE.ACCESS_REQUEST, timeoutMs: 1500, retries: 2,
    attributes: [['User-Name', user], ['User-Password', password], ['Service-Type', 6], ['Calling-Station-Id', '198.51.100.7']] }).catch(() => null);
  for (let i = 0; i < 40 && !(await login('ana', PASSWORD)); i++) await new Promise((r) => setTimeout(r, 500)); // radiusd warming up

  // A login every ~0.9 s: mostly right passwords, now and then a wrong one or an unknown group.
  let timer = null;
  let n = 0;
  const traffic = (on) => {
    clearInterval(timer);
    if (on) timer = setInterval(() => { const [user] = USERS[n % USERS.length]; n += 1; login(user, n % 9 === 0 ? 'wrong-password' : PASSWORD); }, 900);
  };
  for (let i = 0; i < 12; i++) { const [user] = USERS[i % USERS.length]; await login(user, i % 9 === 4 ? 'nope' : PASSWORD); }
  return { base, traffic, stop: async () => { traffic(false); await radish.stop(); } };
}

// A working day of earlier authentications, so the dashboard's hourly chart has a shape: busy
// office hours, a quiet night, about 6% failures (wrong passwords and policy denies).
function seedHistory(db) {
  const insert = (ts, outcome, user, [device, ip], reason) => db.run(
    'INSERT INTO auth_log (ts, protocol, kind, outcome, username, device, device_ip, policy_set, rule, profile, identity_source, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    ts, 'radius', 'authentication', outcome, user, device, ip, 'Device Admin', outcome === 'pass' ? 'NetSec admins' : 'Default', outcome === 'pass' ? 'Administrator' : 'DenyAccess', 'internal', reason);
  let seed = 7;
  const random = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
  for (let hoursAgo = 23; hoursAgo >= 1; hoursAgo--) {
    const at = new Date(Date.now() - hoursAgo * 3600_000);
    const hour = at.getHours();
    const count = hour >= 8 && hour <= 18 ? 14 + Math.round(random() * 12) : Math.round(random() * 3);
    for (let i = 0; i < count; i++) {
      const ts = new Date(at.getTime() + random() * 3600_000).toISOString();
      const user = USERS[Math.floor(random() * (USERS.length - 1))][0];
      const fail = random() < 0.06;
      insert(ts, fail ? 'fail' : 'pass', user, DEVICES[Math.floor(random() * DEVICES.length)], fail ? 'Authentication failed: wrong password' : 'Access-Accept');
    }
  }
}
