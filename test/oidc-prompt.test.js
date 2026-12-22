// The copy-paste prompt for building or fixing an application's Radish sign-in: the right client
// instructions per choice, no secret in the text, and only placeholders the guide form fills.
import test from 'node:test';
import assert from 'node:assert/strict';
import { oidcPrompt } from '../public/js/oidc-prompt.js';
import { metadata } from '../src/oidc/routes-discovery.js';

const all = ['build', 'fix'].flatMap((task) => ['public', 'confidential'].map((client) => [task, client, oidcPrompt({ task, client })]));

test('every prompt is complete, has no secret placeholder and only known placeholders', () => {
  for (const [task, client, text] of all) {
    assert.ok(!text.includes('undefined') && !text.includes('{{clientSecret}}'), `${task}/${client}`);
    assert.deepEqual([...new Set(text.match(/\{\{\w+\}\}/g))].sort(), ['{{appUrl}}', '{{clientId}}', '{{issuer}}', '{{role}}']);
    for (const phrase of ['PKCE S256', 'SameSite=Lax', 'state', 'nonce', 'invalid_client']) assert.ok(text.includes(phrase), `${task}/${client}: ${phrase}`);
  }
});

test('the client type and the task decide the instructions', () => {
  for (const [task, client, text] of all) {
    assert.equal(text.includes('OIDC_CLIENT_SECRET'), client === 'confidential');
    assert.equal(text.includes('"Public client" ticked'), client === 'public');
    assert.equal(text.includes('What happens now:'), task === 'fix');
  }
});

test('what the prompt says about Radish matches its discovery document', () => {
  const meta = metadata('https://sso.example.com');
  assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
  assert.deepEqual(meta.id_token_signing_alg_values_supported, ['RS256']);
  for (const method of ['client_secret_basic', 'client_secret_post', 'none']) assert.ok(meta.token_endpoint_auth_methods_supported.includes(method));
  for (const claim of ['sub', 'preferred_username', 'name', 'roles']) assert.ok(meta.claims_supported.includes(claim));
});
