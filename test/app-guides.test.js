// The Jenkins and Forgejo guides: every step that shows a paste block gets the right half of it
// (setup before the rollback marker, rollback after it), and the labels the guides rely on are
// present, so an edit cannot silently drop the plugins, PKCE, the escape hatch or the rollback.
import test from 'node:test';
import assert from 'node:assert/strict';
import { findTemplate, snippetTemplate } from '../src/templates/index.js';
import { blockPart } from '../public/js/blocks.js';

for (const key of ['jenkins', 'forgejo']) {
  test(`${key} guide: setup and rollback halves of the paste block`, () => {
    const template = findTemplate(key);
    const block = snippetTemplate(key).oidc;
    const coded = template.guide.steps.filter((step) => step.code);
    assert.equal(coded.length, 2, 'one setup step, one rollback step');
    const [setup, rollback] = coded.map((step) => blockPart(block, step));
    assert.ok(setup && rollback, 'both halves are non-empty');
    assert.ok(!setup.includes('Rollback'), 'the setup half stops before the rollback');
    assert.match(rollback, /^# --- Rollback/);
    assert.ok(setup.length + rollback.length <= block.length);
  });
}

test('the guides name what people actually look for', () => {
  const text = (key) => JSON.stringify(findTemplate(key).guide) + snippetTemplate(key).oidc;
  const jenkins = text('jenkins');
  for (const phrase of ['OpenId Connect Authentication', 'Role-based Authorization Strategy', 'Login with OpenID Connect', 'Enable Proof Key for Code Exchange (PKCE)',
    'Escape Hatch', 'Add Group', 'hudson.security.HudsonPrivateSecurityRealm', '<useSecurity>false</useSecurity>', 'oic-auth.jpi.disabled', 'Application type: Jenkins']) {
    assert.ok(jenkins.includes(phrase), `Jenkins guide mentions ${phrase}`);
  }
  const forgejo = text('forgejo');
  for (const phrase of ['--provider openidConnect', '--group-claim-name roles', 'This authentication source is activated', 'forgejo admin auth delete', 'Authentication source "Local"', 'Application type: Forgejo']) {
    assert.ok(forgejo.includes(phrase), `Forgejo guide mentions ${phrase}`);
  }
});
