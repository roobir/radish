// Guides whose paste block is split across steps. Jenkins and Forgejo: setup before the rollback
// marker, rollback after it, and the labels they rely on stay present (plugins, PKCE, escape
// hatch, rollback). Linux: PAM first, then the per-person account (useradd, radish-users, -L).
import test from 'node:test';
import assert from 'node:assert/strict';
import { findTemplate, snippetTemplate } from '../src/templates/index.js';
import { blockPart } from '../public/js/blocks.js';

for (const key of ['jenkins', 'forgejo', 'swimlane']) {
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
  const swimlane = text('swimlane');
  for (const phrase of ['/auth/callback', 'Require PKCE (S256)', 'Application type: Swimlane', 'ADMIN_PASSWORD_HASH', 'OIDC_ISSUER', 'swimlane-users']) {
    assert.ok(swimlane.includes(phrase), `Swimlane guide mentions ${phrase}`);
  }
  const forgejo = text('forgejo');
  for (const phrase of ['--provider openidConnect', '--group-claim-name roles', 'This authentication source is activated', 'forgejo admin auth delete', 'Authentication source "Local"', 'Application type: Forgejo']) {
    assert.ok(forgejo.includes(phrase), `Forgejo guide mentions ${phrase}`);
  }
});

for (const key of ['linux-rhel', 'linux']) {
  test(`${key} guide: the local account step has its own block with useradd, the group and usermod -L`, () => {
    const template = findTemplate(key);
    const block = snippetTemplate(key).radius;
    const steps = template.guide.steps.filter((step) => step.code === 'radius');
    assert.equal(steps.length, 2, 'PAM step and account step');
    const [pam, accounts] = steps.map((step) => blockPart(block, step));
    assert.ok(!pam.includes('useradd'), 'the PAM paste does not create example users');
    assert.match(accounts, /useradd -m -s \/bin\/bash -G radish-users alice/);
    assert.match(accounts, /usermod -L alice/);
    assert.match(accounts, /usermod -aG radish-users alice/);
  });
}
