// Edit dialog for any resource, plus the device configuration and LDAP test dialogs.
// Save and Delete sit in the dialog footer; Delete asks for confirmation and is admin-only.
import { get, post, put, del } from './api.js';
import { h, fail, toast, modal, confirmAction } from './dom.js';
import { buildForm } from './form.js';
import { icon } from './icons.js';

export async function loadHelpers(schema) {
  const [groups, policySets, radius, shell, commands, oidc] = await Promise.all(['identity_groups', 'policy_sets', 'radius_profiles', 'shell_profiles', 'command_sets', 'oidc_profiles'].map((r) => get(`/api/r/${r}`)));
  return {
    refs: { policy_sets: policySets.items, radius_profiles: radius.items, shell_profiles: shell.items, command_sets: commands.items, oidc_profiles: oidc.items },
    suggestions: { identity_groups: groups.items.map((g) => g.name), identity_sources: schema.identitySources },
  };
}

const nameOf = (item) => item?.name ?? item?.username ?? item?.mac ?? '';

// preset: values for a new item (e.g. policy_set_id); canWrite: show Save/Delete.
export async function editItem(resource, schema, item, onSaved, { preset = {}, canWrite = true } = {}) {
  const definition = schema.resources[resource];
  const helpers = await loadHelpers(schema);
  const form = buildForm(definition, { ...preset, ...item }, schema, { ...helpers, hidden: preset.policy_set_id ? ['policy_set_id'] : [] });
  const save = async () => {
    try {
      const body = { ...form.read(), ...(preset.policy_set_id ? { policy_set_id: preset.policy_set_id } : {}) };
      const saved = item?.id ? await put(`/api/r/${resource}/${item.id}`, body) : await post(`/api/r/${resource}`, body);
      toast(`${nameOf(body) || definition.label} saved`, 'ok');
      close();
      onSaved();
      // A new confidential application gets its secret straight away, shown once.
      if (resource === 'oidc_clients' && !item?.id && !saved.public_client) (await import('./pages/oidc-info.js')).newClientSecret(saved, onSaved);
    } catch (error) { fail(error); }
  };
  const remove = async () => {
    if (!(await confirmAction(`Delete ${nameOf(item)}? This cannot be undone.`))) return;
    try { await del(`/api/r/${resource}/${item.id}`); toast(`${nameOf(item)} deleted`, 'ok'); close(); onSaved(); } catch (error) { fail(error); }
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
