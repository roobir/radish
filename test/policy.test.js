// Conditions, command sets and the policy engine on the seeded lab and enterprise policies.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { evaluate, validateBlock } from '../src/policy/conditions.js';
import { authorizeCommand, splitCommand, validateCommandRules } from '../src/policy/commands.js';
import { openDatabase, now } from '../src/db/database.js';
import { createSecretBox } from '../src/lib/secrets.js';
import { hashPassword } from '../src/lib/passwords.js';
import { createIdentity } from '../src/policy/identity.js';
import { createEngine } from '../src/policy/engine.js';
import { seed } from '../src/seed.js';

const ctx = (extra = {}) => ({ request: { protocol: 'radius', service: 'device-admin', method: 'pap' }, device: { name: 'bigip1', vendor: 'f5-bigip', ip: '10.1.1.5' },
  identity: { username: 'alice', groups: ['waf-admins', 'Domain Users'] }, endpoint: {}, radius: { 'NAS-Port-Type': 'Virtual' }, tacacs: {}, ...extra });

test('conditions: operators, multi-valued groups, any/all and CIDR', () => {
  assert.ok(evaluate({ match: 'all', items: [] }, ctx()));
  assert.ok(evaluate({ items: [{ attr: 'identity.groups', op: 'equals', value: 'WAF-ADMINS' }] }, ctx()));
  assert.ok(!evaluate({ items: [{ attr: 'identity.groups', op: 'not_equals', value: 'waf-admins' }] }, ctx()));
  assert.ok(evaluate({ items: [{ attr: 'device.ip', op: 'in_cidr', value: '10.1.0.0/16, 192.168.0.0/24' }] }, ctx()));
  assert.ok(evaluate({ match: 'any', items: [{ attr: 'device.vendor', op: 'equals', value: 'cisco-ios' }, { attr: 'radius.NAS-Port-Type', op: 'equals', value: 'virtual' }] }, ctx()));
  assert.ok(evaluate({ items: [{ attr: 'device.name', op: 'matches', value: '^big' }, { attr: 'device.vendor', op: 'in', value: 'f5-bigip,paloalto-panos' }] }, ctx()));
  assert.ok(!evaluate({ items: [{ attr: 'endpoint.group', op: 'exists' }] }, ctx()));
  assert.deepEqual(validateBlock({ items: [{ attr: 'bad attr', op: 'nope' }] }).length, 2);
  assert.match(validateBlock({ items: [{ attr: 'device.name', op: 'matches', value: '(' }] })[0], /condition 1/);
});

test('command sets: first match wins, default applies, no set permits', () => {
  const set = { default_action: 'deny', rules: [{ action: 'deny', command: 'show', arguments: 'running-config' }, { action: 'permit', command: 'show|ping' }] };
  assert.equal(authorizeCommand(set, 'show', 'version').permit, true);
  assert.equal(authorizeCommand(set, 'show', 'running-config').permit, false);
  assert.equal(authorizeCommand(set, 'configure', 'terminal').permit, false);
  assert.equal(authorizeCommand(null, 'reload', '').permit, true);
  assert.deepEqual(splitCommand([{ name: 'service', value: 'shell' }, { name: 'cmd', value: 'show' }, { name: 'cmd-arg', value: 'ip' }, { name: 'cmd-arg', value: '<cr>' }]),
    { command: 'show', args: 'ip', line: 'show ip' });
  assert.equal(validateCommandRules([{ action: 'maybe', command: '' }]).length, 2);
});

function engineFor(mode) {
  const db = openDatabase(':memory:');
  const box = createSecretBox(crypto.randomBytes(32));
  seed(db, mode);
  const t = now();
  const addUser = (name, groups) => db.run('INSERT INTO users (username, password_hash, groups, created_at, updated_at) VALUES (?, ?, ?, ?, ?)', name, hashPassword('Lab-Passw0rd!'), JSON.stringify(groups), t, t);
  addUser('waf1', ['waf-admins']);
  addUser('noc1', ['netsec-readonly']);
  return { db, engine: createEngine({ db, identity: createIdentity({ db, box }) }) };
}

test('lab seed: F5 WAF admin gets role 800, read-only gets auditor, wrong password fails', async () => {
  const { engine } = engineFor('lab');
  const waf = await engine.decide(ctx({ identity: { username: 'waf1' } }), { password: 'Lab-Passw0rd!' });
  assert.equal(waf.outcome, 'accept');
  assert.equal(waf.policySet, 'F5 Device Admin');
  assert.equal(waf.rule, 'WAF admins');
  assert.ok(waf.radiusProfile.attributes.some((a) => a.name === 'F5-LTM-User-Role' && a.value === '800'));
  const noc = await engine.decide(ctx({ identity: { username: 'noc1' } }), { password: 'Lab-Passw0rd!' });
  assert.ok(noc.radiusProfile.attributes.some((a) => a.name === 'F5-LTM-User-Role' && a.value === '80'));
  const bad = await engine.decide(ctx({ identity: { username: 'waf1' } }), { password: 'nope' });
  assert.equal(bad.reasonCode, 'BAD_PASSWORD');
  const unknown = await engine.decide(ctx({ identity: { username: 'ghost' } }), { password: 'x' });
  assert.equal(unknown.reasonCode, 'USER_NOT_FOUND');
});

test('lab seed: Cisco read-only gets the show-only command set over TACACS+', async () => {
  const { engine } = engineFor('lab');
  const decision = await engine.decide(ctx({ request: { protocol: 'tacacs', service: 'device-admin', method: 'ascii' }, device: { name: 'sw1', vendor: 'cisco-ios', ip: '10.2.2.2' }, identity: { username: 'noc1' } }), { mode: 'lookup' });
  assert.equal(decision.policySet, 'Network Devices (Cisco, Juniper, Arista)');
  assert.equal(decision.commandSet.name, 'Show and ping only');
  assert.equal(authorizeCommand(decision.commandSet, 'configure', 'terminal').permit, false);
});

test('MAB: unknown endpoint rejected, registered printer gets VLAN 99', async () => {
  const { db, engine } = engineFor('lab');
  const mab = (mac) => engine.decide(ctx({ request: { protocol: 'radius', service: 'network-access', method: 'mab' }, device: { name: 'sw1', vendor: 'cisco-ios' }, endpoint: { mac } }), { mode: 'mab' });
  assert.equal((await mab('aa:bb:cc:00:00:01')).reasonCode, 'UNKNOWN_ENDPOINT');
  db.run('INSERT INTO endpoints (mac, group_name, created_at, updated_at) VALUES (?, ?, ?, ?)', 'aa:bb:cc:00:00:01', 'printers', now(), now());
  const ok = await mab('aa:bb:cc:00:00:01');
  assert.equal(ok.outcome, 'accept');
  assert.ok(ok.radiusProfile.attributes.some((a) => a.name === 'Tunnel-Private-Group-Id' && a.value === '99'));
});

test('f5-waf seed: only WAF admins on F5 pass; everything else is denied', async () => {
  const { db, engine } = engineFor('f5-waf');
  assert.equal(db.get('SELECT COUNT(*) AS n FROM radius_profiles').n, 2);
  const waf = await engine.decide(ctx({ identity: { username: 'waf1' } }), { password: 'Lab-Passw0rd!' });
  assert.equal(waf.outcome, 'accept');
  assert.equal(waf.profile, 'F5 WAF Application Security Administrator');
  const noc = await engine.decide(ctx({ identity: { username: 'noc1' } }), { password: 'Lab-Passw0rd!' });
  assert.equal(noc.reasonCode, 'DENY_PROFILE');
  const cisco = await engine.decide(ctx({ device: { name: 'sw', vendor: 'cisco-ios' }, identity: { username: 'waf1' } }), { password: 'Lab-Passw0rd!' });
  assert.equal(cisco.policySet, 'Default');
  assert.equal(cisco.outcome, 'reject');
});
