// Work Centers › Applications (OIDC): the panel above the list with what every application
// needs (issuer, discovery URL, the guides), signing-key rotation for superadmins, and the
// dialog that shows a newly generated client secret exactly once.
import { get, post } from '../api.js';
import { h, modal, toast, fail, badge, confirmAction } from '../dom.js';
import { snippetBlock } from './guide-fill.js';

export async function oidcPanel() {
  let info;
  try { info = await get('/api/oidc/info'); } catch (error) { fail(error); return h('div', {}); }
  const keys = info.keys.map((key) => `${key.kid}${key.active ? ' (active)' : ''} from ${new Date(key.createdAt).toLocaleDateString()}`).join(', ');
  const rotate = async () => {
    if (!(await confirmAction('Rotate the signing key? New tokens use the new key; the previous key stays published so tokens issued before keep working until they expire.', { action: 'Rotate', danger: false }))) return;
    try { await post('/api/oidc/keys/rotate'); toast('Signing key rotated', 'ok'); } catch (error) { fail(error); }
  };
  return h('div', { class: 'panel stack' },
    h('div', { class: 'row' }, h('h3', { style: 'margin:0' }, 'What applications need'), info.issuerConfigured ? badge('Issuer set', 'pass') : badge('Issuer not set', 'fail')),
    info.issuerConfigured ? null : h('p', { style: 'margin:0' }, 'RADISH_OIDC_ISSUER is not set, so the issuer follows the address each browser used. Set it to the public URL apps use (e.g. https://sso.example.com) before connecting a real application.'),
    h('dl', { class: 'kv' },
      h('dt', {}, 'Issuer'), h('dd', { class: 'mono' }, info.issuer),
      h('dt', {}, 'Discovery URL'), h('dd', { class: 'mono' }, info.discoveryUrl),
      h('dt', {}, 'Publish'), h('dd', {}, `/oidc/* and /.well-known/* on port ${info.oidcPort || 'of the GUI'} (the OIDC-only listener); keep the GUI port private.`),
      h('dt', {}, 'Signing keys'), h('dd', { class: 'mono' }, keys || 'created on first use')),
    h('p', { class: 'muted', style: 'margin:0' }, 'Step-by-step guides: ', h('a', { href: '#/devicetypes/jenkins' }, 'Jenkins'), ', ', h('a', { href: '#/devicetypes/forgejo' }, 'Forgejo'), ', ', h('a', { href: '#/devicetypes/generic-oidc' }, 'any other OIDC application'), '.'),
    h('div', { class: 'row' }, h('button', { class: 'small', onClick: rotate }, 'Rotate signing key')));
}

export async function newClientSecret(client, onDone) {
  let result;
  try { result = await post(`/api/oidc/clients/${client.id}/secret`); } catch (error) { fail(error); return; }
  const close = modal(`${client.name}: client secret`, h('div', { class: 'stack' },
    h('p', { style: 'margin:0' }, 'Copy it now into the application. Radish keeps only a hash and cannot show it again; "New secret" replaces it and the old one stops working at once.'),
    h('div', {}, h('label', {}, 'Client ID'), snippetBlock(result.clientId)),
    h('div', {}, h('label', {}, 'Client secret'), snippetBlock(result.clientSecret))),
  { footer: [h('span', { class: 'spacer' }), h('button', { class: 'primary', onClick: () => close() }, 'I have copied it')], onClose: () => onDone?.() });
}
