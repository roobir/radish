// Vendor templates: every RADIUS attribute and enum value exists in the FreeRADIUS dictionaries
// (so a seeded profile can never break a live login), snippets render, seeds link correctly.
import test from 'node:test';
import assert from 'node:assert/strict';
import { LIBRARY, VENDORS, snippetFor } from '../src/templates/index.js';
import { loadDictionary } from '../src/radius/dictionary.js';
import { openDatabase } from '../src/db/database.js';
import { seed } from '../src/seed.js';
import { findFreeRadius } from './helpers.js';

const SETTINGS = { server: '192.0.2.10', authPort: 1812, acctPort: 1813, tacacsPort: 49, secret: 'S', tacacsKey: 'K' };

test('template RADIUS attributes and named values exist in the dictionaries', (t) => {
  const freeradius = findFreeRadius();
  if (!freeradius) return t.skip('FreeRADIUS dictionaries not installed here');
  const dictionary = loadDictionary(freeradius.dictDir);
  for (const template of LIBRARY) {
    for (const profile of template.radiusProfiles) {
      for (const { name, value } of profile.attributes) {
        const entry = dictionary.get(name);
        assert.ok(entry, `${template.key} / ${profile.name}: unknown attribute ${name}`);
        if (entry.values.length && !/^\d+$/.test(value)) assert.ok(entry.values.includes(value), `${name} has no value named ${value}`);
      }
    }
  }
});

test('every vendor renders RADIUS and TACACS+ snippets with the server and secrets', () => {
  for (const vendor of VENDORS) {
    const snippet = snippetFor(vendor.key, SETTINGS);
    assert.equal(typeof snippet.radius, 'string');
    assert.ok(snippet.radius.includes('192.0.2.10'), `${vendor.key} snippet names the server`);
  }
  const f5 = snippetFor('f5-bigip', SETTINGS);
  assert.match(f5.radius, /role web-application-security-administrator/);
  assert.match(f5.radius, /default-role no-access/);
  assert.match(f5.tacacs, /service ppp protocol ip/);
});

test('seeds link every rule to existing results', () => {
  for (const mode of ['lab', 'enterprise', 'f5-waf']) {
    const db = openDatabase(':memory:');
    seed(db, mode);
    const rules = db.all('SELECT * FROM policy_rules');
    assert.ok(rules.length > 0);
    for (const rule of rules) assert.ok(rule.radius_profile_id || rule.shell_profile_id || rule.oidc_profile_id, `${mode}: rule ${rule.name} has no result`);
    assert.equal(seed(db, mode), false, 'seeding runs only once');
  }
});

test('every seed plan references profiles that exist in the library', async () => {
  const { SEED_PLANS } = await import('../src/seed-plans.js');
  const names = new Set(LIBRARY.flatMap((t) => [...t.radiusProfiles, ...t.shellProfiles, ...t.commandSets, ...(t.oidcProfiles ?? [])].map((p) => p.name)));
  for (const [mode, plan] of Object.entries(SEED_PLANS)) {
    for (const set of plan.sets) for (const rule of set.rules) for (const name of [rule.radius, rule.shell, rule.commands, rule.oidc].filter(Boolean)) {
      assert.ok(names.has(name), `${mode} / ${set.name} / ${rule.name}: unknown profile '${name}'`);
    }
  }
});

test('Panorama uses the Panorama role attribute, not the firewall one', () => {
  const panorama = LIBRARY.find((t) => t.key === 'paloalto-panorama');
  for (const profile of panorama.radiusProfiles) assert.ok(profile.attributes.every((a) => a.name.startsWith('PaloAlto-Panorama-')), profile.name);
});

test('device configuration overrides fill placeholders per device', async () => {
  const { snippetFor, snippetTemplate } = await import('../src/templates/index.js');
  assert.match(snippetTemplate('f5-bigip').radius, /\{\{server\}\}.*\{\{secret\}\}/s);
  const out = snippetFor('f5-bigip', SETTINGS, { 'f5-bigip': { radius: 'server {{server}} port {{authPort}} secret {{secret}}' } });
  assert.equal(out.radius, 'server 192.0.2.10 port 1812 secret S');
  assert.equal(out.customized, true);
  assert.match(out.tacacs, /service ppp protocol ip/, 'TACACS+ stays built-in when only RADIUS was customised');
});

test('every suggested policy returns profiles of its own platform, and its groups are described', async () => {
  const { POLICIES, GROUP_DESCRIPTIONS } = await import('../src/templates/policies.js');
  for (const [key, policy] of Object.entries(POLICIES)) {
    const template = LIBRARY.find((t) => t.key === key);
    assert.ok(template, `policy for unknown device type ${key}`);
    const own = new Set([...template.radiusProfiles, ...template.shellProfiles, ...template.commandSets, ...(template.oidcProfiles ?? [])].map((p) => p.name));
    for (const rule of policy.rules) {
      for (const name of [rule.radius, rule.shell, rule.commands, rule.oidc].filter(Boolean)) assert.ok(own.has(name), `${key} / ${rule.name}: '${name}' is not a ${key} profile`);
      if (rule.group) assert.ok(GROUP_DESCRIPTIONS[rule.group], `${key}: group ${rule.group} has no description`);
    }
  }
});
