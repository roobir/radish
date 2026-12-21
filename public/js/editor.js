// Edit dialog for any resource, plus the device configuration and LDAP test dialogs.
// Save and Delete sit in the dialog footer; Delete asks for confirmation and is admin-only.
import { get, post, put, del } from './api.js';
import { h, fail, toast, modal, confirmAction } from './dom.js';
import { buildForm } from './form.js';
import { icon } from './icons.js';

// Dropdown contents for every edit form: one small request (names only, sorted by the server),
// kept until something is saved or deleted, so opening dialogs one after another costs nothing.
let helpers = null;
export const invalidateHelpers = () => { helpers = null; };
export function loadHelpers() {
  helpers ??= get('/api/options').catch((error) => { helpers = null; throw error; });
  return helpers;
}

const nameOf = (item) => item?.name ?? item?.username ?? item?.mac ?? '';

// preset: values for a new item (e.g. policy_set_id); canWrite: show Save/Delete.
export async function editItem(resource, schema, item, onSaved, { preset = {}, canWrite = true } = {}) {
  const definition = schema.resources[resource];
  const form = buildForm(definition, { ...preset, ...item }, schema, { ...(await loadHelpers()), hidden: preset.policy_set_id ? ['policy_set_id'] : [] });
  const save = async () => {
    try {
      const body = { ...form.read(), ...(preset.policy_set_id ? { policy_set_id: preset.policy_set_id } : {}) };
      const saved = item?.id ? await put(`/api/r/${resource}/${item.id}`, body) : await post(`/api/r/${resource}`, body);
      invalidateHelpers();
      if (resource === 'identity_groups' && item?.id && body.name !== item.name) toast(`Members moved to ${body.name}. Policy conditions that name ${item.name} keep the old name: edit them under Policy sets.`, 'info', 10000);
      toast(`${nameOf(body) || definition.label} saved`, 'ok');
      close();
      onSaved();
      // A new confidential application gets its secret straight away, shown once.
      if (resource === 'oidc_clients' && !item?.id && !saved.public_client) (await import('./pages/oidc-info.js')).newClientSecret(saved, onSaved);
      // A new agent's password and API token: shown once.
      if (resource === 'agents' && saved.credentials) (await import('./pages/agents-info.js')).showCredentials(saved, saved.credentials);
    } catch (error) { fail(error); }
  };
  const remove = async () => {
    if (!(await confirmAction(`Delete ${nameOf(item)}? This cannot be undone.`))) return;
    try { await del(`/api/r/${resource}/${item.id}`); invalidateHelpers(); toast(`${nameOf(item)} deleted`, 'ok'); close(); onSaved(); } catch (error) { fail(error); }
  };
  const footer = canWrite ? [
    h('button', { class: 'primary', onClick: save }, item?.id ? 'Save changes' : 'Create'),
    h('button', { onClick: () => close() }, 'Cancel'),
    h('span', { class: 'spacer' }),
    item?.id ? h('button', { class: 'danger', onClick: remove }, icon('trash'), 'Delete') : null,
  ] : [h('button', { onClick: () => close() }, 'Close')];
  const close = modal(item?.id ? nameOf(item) || `Edit ${definition.singular}` : `New ${definition.singular}`, form.element, { footer });
}

export async function showSnippet(device) {
  const show = async (reveal) => {
    try {
      const snippet = await get(`/api/devices/${device.id}/snippet${reveal ? '?reveal=1' : ''}`);
      const body = h('div', { class: 'stack' }, h('p', { class: 'muted' }, snippet.notes ?? ''),
        h('div', {}, h('h3', {}, 'RADIUS'), h('pre', { class: 'snippet' }, snippet.radius ?? '')),
        snippet.tacacs ? h('div', {}, h('h3', {}, 'TACACS+'), h('pre', { class: 'snippet' }, snippet.tacacs)) : null);
      const close = modal(`${device.name}: ${snippet.label} configuration`, body, {
        footer: [reveal ? null : h('button', { onClick: () => { close(); show(true); } }, 'Show real secrets'),
          h('span', { class: 'help' }, reveal ? 'Shown with real secrets. This was written to the audit trail.' : 'Secrets are hidden. Revealing them is audited.'),
          h('span', { class: 'spacer' }), h('button', { onClick: () => close() }, 'Close')],
      });
    } catch (error) { fail(error); }
  };
  show(false);
}

export function testLdap(source) {
  const input = h('input', { id: 'ldap-user', placeholder: 'empty = test the service account bind only' });
  const output = h('div', { class: 'help', role: 'status' });
  const run = async () => {
    output.textContent = 'Testing…';
    try {
      const result = await post(`/api/ldap/${source.id}/test`, { username: input.value });
      output.textContent = `${result.ok ? 'OK' : 'Failed'}: ${result.message}${result.groups ? `. Groups: ${result.groups.join(', ')}` : ''} (${result.ms} ms)${result.warning ? `. Warning: ${result.warning}` : ''}`;
    } catch (error) { output.textContent = `Failed: ${error.message}`; }
  };
  const close = modal(`Test ${source.name}`, h('div', {}, h('label', { for: 'ldap-user' }, 'User to look up'), input, output),
    { footer: [h('button', { class: 'primary', onClick: run }, 'Run test'), h('button', { onClick: () => close() }, 'Close')] });
}
