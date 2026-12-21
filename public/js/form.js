// Renders a resource form from the server's field definitions (GET /api/schema) and reads it
// back into the JSON the API expects. Composite editors (conditions, attributes, command rules,
// lists) live in editors.js.
import { h } from './dom.js';
import { conditionsEditor, attributesEditor, commandRulesEditor, listEditor } from './editors.js';

export function buildForm(definition, item, schema, options = {}) {
  const readers = {};
  const wide = new Set(['textarea', 'conditions', 'attributes', 'command-rules', 'list', 'urls', 'sources']);
  const cells = definition.fields.filter((field) => !(options.hidden ?? []).includes(field.name)).map((field) => {
    const id = `f-${field.name}`;
    const value = item?.[field.name] ?? field.default;
    const label = h('label', { for: id }, field.label, field.required ? ' *' : '');
    const help = field.help ? h('div', { class: 'help' }, field.help) : null;
    let input;
    switch (field.type) {
      case 'textarea': input = h('textarea', { id, value: value ?? '', maxlength: field.max }); readers[field.name] = () => input.value; break;
      case 'int': input = h('input', { id, type: 'number', min: field.min, max: field.max, value: value ?? '' }); readers[field.name] = () => Number(input.value); break;
      case 'secret-status': {
        if (!item?.id) return null; // generated after the application is created
        return h('div', {}, label, h('input', { id, value: item[`${field.name}_set`] ? 'Set (stored as a hash)' : 'Not set: use "New secret" on the list', readonly: true }), help);
      }
      case 'urls': case 'sources': { const editor = listEditor(value ?? [], []); input = editor.element; readers[field.name] = editor.read; break; }
      case 'readonly': {
        if (!item?.id) return null; // nothing to show before the server has created it
        return h('div', {}, label, h('input', { id, value: value ?? '', readonly: true }), help);
      }
      case 'unlock': {
        if (!item?.locked_until || item.locked_until < new Date().toISOString()) return null;
        input = h('input', { id, type: 'checkbox' });
        readers[field.name] = () => input.checked;
        return h('div', {}, h('label', { class: 'check', for: id }, input, `${field.label}: locked until ${new Date(item.locked_until).toLocaleString()}`));
      }
      case 'bool': {
        input = h('input', { id, type: 'checkbox', checked: Boolean(value) });
        readers[field.name] = () => input.checked;
        return h('div', {}, h('label', { class: 'check', for: id }, input, field.label), help);
      }
      case 'enum': {
        // Device and application types read best alphabetically by their label; short value
        // lists (accept/reject, udp/tcp) keep the order they are defined in.
        const label = (o) => schema.vendorLabels?.[o] ?? o;
        const byLabel = field.options.some((o) => schema.vendorLabels?.[o]);
        const options = byLabel ? [...field.options].sort((a, b) => label(a).localeCompare(label(b), undefined, { sensitivity: 'base' })) : field.options;
        input = h('select', { id }, options.map((o) => h('option', { value: o, selected: o === value }, label(o))));
        readers[field.name] = () => input.value;
        break;
      }
      case 'secret': case 'password': {
        const isSet = item?.[`${field.name}_set`];
        input = h('input', { id, type: 'password', autocomplete: 'new-password', placeholder: isSet ? '•••••••• (set; leave empty to keep)' : item?.id && field.type === 'password' ? 'leave empty to keep' : '' });
        readers[field.name] = () => input.value;
        break;
      }
      case 'ref': {
        const choices = options.refs?.[field.ref] ?? [];
        input = h('select', { id }, field.required ? null : h('option', { value: '' }, '(none)'), choices.map((c) => h('option', { value: c.id, selected: c.id === value }, c.name)));
        readers[field.name] = () => (input.value === '' ? null : Number(input.value));
        break;
      }
      case 'conditions': { const editor = conditionsEditor(value, schema); input = editor.element; readers[field.name] = editor.read; break; }
      case 'attributes': { const editor = attributesEditor(value, schema, field.optionalFlag); input = editor.element; readers[field.name] = editor.read; break; }
      case 'command-rules': { const editor = commandRulesEditor(value); input = editor.element; readers[field.name] = editor.read; break; }
      case 'list': { const editor = listEditor(value ?? [], options.suggestions?.[field.optionsFrom] ?? []); input = editor.element; readers[field.name] = editor.read; break; }
      default: {
        input = h('input', { id, value: value ?? '', maxlength: field.max, list: field.optionsFrom ? `dl-${field.name}` : null });
        readers[field.name] = () => input.value;
        if (field.optionsFrom) {
          const datalist = h('datalist', { id: `dl-${field.name}` }, (options.suggestions?.[field.optionsFrom] ?? []).map((s) => h('option', { value: s })));
          return h('div', {}, label, input, datalist, help);
        }
      }
    }
    return h('div', { class: wide.has(field.type) ? 'wide' : '' }, label, input, help);
  });
  return { element: h('div', { class: 'form-grid' }, cells), read: () => Object.fromEntries(Object.entries(readers).map(([name, read]) => [name, read()])) };
}
