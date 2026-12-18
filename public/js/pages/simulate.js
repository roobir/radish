// Policy simulator: run a pretend request through the engine and see which policy set and rule
// match, which result is returned, and every step on the way. Nothing is logged or sent.
import { get, post } from '../api.js';
import { h, clear, pageHead, outcomeBadge, fail } from '../dom.js';

export async function render(main) {
  const [{ items: devices }, { items: apps }] = await Promise.all([get('/api/r/devices'), get('/api/r/oidc_clients')]);
  const input = (id, label, attributes = {}) => [h('label', { for: id }, label), h('input', { id, ...attributes })];
  const select = (id, label, options) => [h('label', { for: id }, label), h('select', { id }, options.map(([value, text]) => h('option', { value }, text)))];
  const form = h('div', { class: 'form-grid' },
    h('div', {}, select('s-protocol', 'Protocol', [['radius', 'RADIUS'], ['tacacs', 'TACACS+'], ['oidc', 'OIDC (application sign-in)']])),
    h('div', {}, select('s-app', 'Application (OIDC)', [['', '(none)'], ...apps.map((a) => [a.id, `${a.name} (${a.client_id})`])])),
    h('div', {}, select('s-method', 'Method', [['pap', 'PAP / login'], ['ascii', 'TACACS+ ASCII login'], ['mab', 'MAB'], ['eap-peap', 'EAP-PEAP'], ['eap-tls', 'EAP-TLS']])),
    h('div', {}, select('s-device', 'Network device', [['', '(none)'], ...devices.map((d) => [d.id, `${d.name} (${d.vendor})`])])),
    h('div', {}, input('s-username', 'User name')),
    h('div', {}, input('s-password', 'Password (empty = skip the password check)', { type: 'password', autocomplete: 'off' })),
    h('div', {}, input('s-mac', 'Endpoint MAC (MAB)', { placeholder: 'aa:bb:cc:dd:ee:ff' })),
    h('div', {}, input('s-command', 'TACACS+ command (optional)', { placeholder: 'show running-config' })));
  const result = h('div', {});

  async function run() {
    const value = (id) => form.querySelector(`#${id}`).value;
    try {
      const decision = await post('/api/simulate', {
        protocol: value('s-protocol'), method: value('s-method'), deviceId: value('s-device') || null, clientId: value('s-app') || null,
        username: value('s-username'), password: value('s-password'), mac: value('s-mac'), command: value('s-command'),
      });
      const profile = decision.radiusProfile ?? decision.shellProfile;
      const oidc = decision.claims ?? null;
      clear(result).append(h('div', { class: 'panel' },
        h('div', { class: 'row' }, outcomeBadge(decision.outcome === 'accept' ? 'pass' : 'fail'), h('h2', { style: 'margin:0' }, oidc || value('s-protocol') === 'oidc' ? (decision.outcome === 'accept' ? 'Signed in' : 'Refused') : decision.outcome === 'accept' ? 'Access-Accept' : 'Access-Reject'), h('span', { class: 'muted' }, `mode: ${decision.mode}`)),
        decision.reason ? h('p', {}, decision.reason) : null,
        h('dl', { class: 'kv' }, h('dt', {}, 'Policy set'), h('dd', {}, decision.policySet || '—'), h('dt', {}, 'Rule'), h('dd', {}, decision.rule || '—'),
          h('dt', {}, 'Identity source'), h('dd', {}, decision.identitySource || '—'), h('dt', {}, 'Groups'), h('dd', {}, (decision.groups ?? []).join(', ') || '—'),
          h('dt', {}, 'Result'), h('dd', {}, decision.profile || '—'), decision.commandSet ? [h('dt', {}, 'Command set'), h('dd', {}, decision.commandSet.name)] : null),
        profile?.attributes?.length ? [h('h3', { style: 'margin-top:14px' }, 'Returned attributes'),
          h('pre', { class: 'snippet' }, profile.attributes.map((a) => `${a.name} ${a.optional ? '*=' : '='} ${a.value}`).join('\n'))] : null,
        oidc ? [h('h3', { style: 'margin-top:14px' }, 'Claims the application receives'), h('pre', { class: 'snippet' }, JSON.stringify(oidc, null, 2))] : null,
        h('h3', { style: 'margin-top:14px' }, 'Steps'), h('ol', { class: 'steps' }, decision.steps.map((s) => h('li', {}, s)))));
    } catch (error) { fail(error); }
  }

  main.append(pageHead('Policy simulator', 'Test a policy before a real device or application does. Uses live data; nothing is logged. For OIDC pick an application; without a password it runs what single sign-on and token refresh run.'),
    h('div', { class: 'panel' }, form, h('p', {}, h('button', { class: 'primary', onClick: run }, 'Simulate'))), result);
}
