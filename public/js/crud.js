// Generic list page for every resource (#/r/<resource>): columns from the server schema, a
// filter box, click a row to open it. Devices add "Last seen" and a Configuration action,
// LDAP sources a Test action, and bulk resources an Import CSV button.
import { get } from './api.js';
import { h, clear, fail, pageHead, badge, time } from './dom.js';
import { editItem, showSnippet, testLdap, loadHelpers } from './editor.js';
import { openCsvImport, CSV_RESOURCES } from './csv-import.js';
import { icon } from './icons.js';
import { oidcPanel, newClientSecret } from './pages/oidc-info.js';

export { editItem, loadHelpers };

export function cellValue(field, value) {
  if (value === null || value === undefined || value === '') return '';
  if (field?.type === 'bool') return value ? badge('Yes', 'pass') : badge('No', 'muted');
  if (field?.type === 'conditions') return value.items?.length ? value.items.map((i) => h('span', { class: 'chip' }, `${i.attr} ${i.op} ${i.value}`)) : h('span', { class: 'muted' }, 'Always');
  if (field?.type === 'attributes' || field?.type === 'command-rules') return h('span', { class: 'muted' }, `${value.length} ${field.type === 'attributes' ? 'attribute' : 'rule'}${value.length === 1 ? '' : 's'}`);
  if (Array.isArray(value)) return value.map((v) => h('span', { class: 'chip' }, v));
  if (field?.name === 'decision') return badge(value === 'accept' ? 'Accept' : 'Reject', value === 'accept' ? 'pass' : 'fail');
  return String(value);
}

function cell(column, field, item, labels = {}) {
  if (column === 'vendor' || column === 'app_type') return labels[item[column]] ?? item[column];
  if (column === 'locked_until') return item.locked_until > new Date().toISOString() ? badge('Locked', 'fail') : '';
  if (/_at$/.test(column)) return item[column] ? h('span', { class: 'mono' }, time(item[column])) : h('span', { class: 'muted' }, 'Never');
  return cellValue(field, item[column]);
}

export async function render(main, ctx, [resource]) {
  const definition = ctx.schema.resources[resource];
  if (!definition) return main.append(h('p', {}, `Unknown page ${resource}`));
  const canWrite = ['admin', 'superadmin'].includes(ctx.session.admin.role);
  const fields = Object.fromEntries(definition.fields.map((f) => [f.name, f]));
  const columns = resource === 'devices' ? [...definition.listColumns, 'last_seen_at'] : definition.listColumns;
  const label = (c) => definition.columnLabels?.[c] ?? fields[c]?.label ?? { last_seen_at: 'Last seen' }[c] ?? c;
  const filter = h('input', { type: 'search', placeholder: `Filter ${definition.label.toLowerCase()}`, 'aria-label': 'Filter', value: ctx.query?.vendor ?? ctx.query?.q ?? '' });
  const table = h('div', { class: 'panel flush table-wrap' });
  let items = [];

  const draw = () => {
    const needle = filter.value.trim().toLowerCase();
    const shown = needle ? items.filter((item) => JSON.stringify(item).toLowerCase().includes(needle)) : items;
    const open = (item) => editItem(resource, ctx.schema, item, load, { canWrite });
    const rows = shown.map((item) => h('tr', { class: 'clickable', tabindex: '0', onClick: () => open(item), onKeydown: (e) => { if (e.key === 'Enter') open(item); } },
      columns.map((c) => h('td', {}, cell(c, fields[c], item, ctx.schema.vendorLabels))),
      h('td', { class: 'actions', onClick: (e) => e.stopPropagation() },
        resource === 'devices' ? h('button', { class: 'small', onClick: () => showSnippet(item) }, 'Configuration') : null,
        resource === 'ldap_sources' && canWrite ? h('button', { class: 'small', onClick: () => testLdap(item) }, 'Test') : null,
        resource === 'oidc_clients' && canWrite && !item.public_client ? h('button', { class: 'small', onClick: () => newClientSecret(item, load) }, 'New secret') : null)));
    const empty = items.length ? 'No match for this filter.' : canWrite ? `No ${definition.label.toLowerCase()} yet. Use New to add the first one.` : `No ${definition.label.toLowerCase()} yet.`;
    clear(table).append(h('table', {}, h('thead', {}, h('tr', {}, columns.map((c) => h('th', {}, label(c))), h('th', {}, ''))),
      h('tbody', {}, rows.length ? rows : h('tr', {}, h('td', { colspan: columns.length + 1, class: 'empty' }, empty)))));
  };

  async function load() {
    try { items = (await get(`/api/r/${resource}`)).items; draw(); } catch (error) { fail(error); }
  }

  filter.addEventListener('input', draw);
  main.append(
    pageHead(definition.label, definition.help ?? null,
      canWrite && CSV_RESOURCES.includes(resource) ? h('button', { onClick: () => openCsvImport(resource, definition.label, load).catch(fail) }, icon('upload'), 'Import CSV') : null,
      canWrite ? h('button', { class: 'primary', onClick: () => editItem(resource, ctx.schema, null, load) }, icon('plus'), 'New') : null),
    ...(resource === 'oidc_clients' ? [await oidcPanel()] : []),
    h('div', { class: 'toolbar' }, filter), table);
  await load();
}
