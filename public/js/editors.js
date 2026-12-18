// Composite form editors: condition blocks (attr / operator / value rows with all|any), reply
// attribute rows with dictionary suggestions, TACACS+ command rules and simple name lists.
import { h } from './dom.js';
import { icon } from './icons.js';

function rowsEditor(initial, makeRow, addLabel) {
  const body = h('div', {});
  const rows = [];
  const add = (data = {}) => {
    const row = makeRow(data);
    const line = h('div', { class: `row-line ${row.layout ?? ''}` }, row.cells, h('button', { type: 'button', class: 'ghost', 'aria-label': 'Remove row', title: 'Remove', onClick: () => { line.remove(); rows.splice(rows.indexOf(row), 1); } }, icon('trash')));
    rows.push(row);
    body.append(line);
  };
  (initial ?? []).forEach(add);
  // A row added by the button gets the focus, so typing goes straight into it.
  const addByButton = () => { add(); body.lastElementChild?.querySelector('input, select')?.focus(); };
  const element = h('div', { class: 'rows-editor' }, body, h('button', { type: 'button', class: 'small', onClick: addByButton }, icon('plus'), addLabel.replace(/^\+ /, '')));
  return { element, read: () => rows.map((row) => row.read()) };
}

export function conditionsEditor(value, schema) {
  const block = value ?? { match: 'all', items: [] };
  const match = h('select', { 'aria-label': 'Match' }, h('option', { value: 'all', selected: block.match !== 'any' }, 'ALL of these (AND)'), h('option', { value: 'any', selected: block.match === 'any' }, 'ANY of these (OR)'));
  const attrList = h('datalist', { id: `attrs-${Math.random().toString(36).slice(2)}` }, schema.conditionAttributes.map((a) => h('option', { value: a.attr }, a.help)));
  const rows = rowsEditor(block.items, (item) => {
    const attr = h('input', { value: item.attr ?? '', placeholder: 'identity.groups', list: attrList.id, 'aria-label': 'Attribute' });
    const op = h('select', { 'aria-label': 'Operator' }, schema.operators.map((o) => h('option', { value: o, selected: o === (item.op ?? 'equals') }, o)));
    const val = h('input', { value: item.value ?? '', placeholder: 'value', 'aria-label': 'Value' });
    return { layout: 'three', cells: [attr, op, val], read: () => ({ attr: attr.value.trim(), op: op.value, value: val.value }) };
  }, '+ condition');
  const element = h('div', {}, h('div', { class: 'row' }, match, h('span', { class: 'help' }, 'No conditions = always matches')), attrList, rows.element);
  return { element, read: () => ({ match: match.value, items: rows.read().filter((i) => i.attr) }) };
}

export function attributesEditor(value, schema, optionalFlag) {
  const names = h('datalist', { id: `radattr-${Math.random().toString(36).slice(2)}` }, (schema.radiusAttributes ?? []).map((a) => h('option', { value: a.name }, a.vendor || 'IETF')));
  const rows = rowsEditor(value, (item) => {
    const name = h('input', { value: item.name ?? '', placeholder: optionalFlag ? 'priv-lvl' : 'F5-LTM-User-Role', list: optionalFlag ? null : names.id, 'aria-label': 'Attribute name' });
    const val = h('input', { value: item.value ?? '', placeholder: 'value', 'aria-label': 'Attribute value' });
    const optional = h('input', { type: 'checkbox', checked: Boolean(item.optional), 'aria-label': 'Optional AV pair' });
    const cells = optionalFlag ? [name, val, h('label', { class: 'check' }, optional, 'optional')] : [name, val];
    return { layout: optionalFlag ? '' : 'two', cells, read: () => ({ name: name.value.trim(), value: val.value, ...(optionalFlag ? { optional: optional.checked } : {}) }) };
  }, '+ attribute');
  return { element: h('div', {}, names, rows.element), read: () => rows.read().filter((r) => r.name) };
}

export function commandRulesEditor(value) {
  const rows = rowsEditor(value, (rule) => {
    const action = h('select', { 'aria-label': 'Action' }, ['permit', 'deny'].map((a) => h('option', { value: a, selected: a === (rule.action ?? 'permit') }, a)));
    const command = h('input', { value: rule.command ?? '', placeholder: 'show|ping (regex on the command word)', 'aria-label': 'Command' });
    const args = h('input', { value: rule.arguments ?? '', placeholder: 'arguments regex (optional)', 'aria-label': 'Arguments' });
    return { layout: 'three', cells: [action, command, args], read: () => ({ action: action.value, command: command.value.trim(), arguments: args.value }) };
  }, '+ rule');
  return { element: rows.element, read: () => rows.read().filter((r) => r.command) };
}

// One shared datalist for all rows (the browser filters it as you type, which stays fast with
// thousands of names); names already picked in another row are left out of it.
export function listEditor(values, suggestions) {
  const list = h('datalist', { id: `list-${Math.random().toString(36).slice(2)}` });
  let rows;
  const refresh = () => {
    const taken = new Set((rows?.read() ?? values).map((value) => String(value).trim().toLowerCase()).filter(Boolean));
    list.replaceChildren(...suggestions.filter((s) => !taken.has(s.toLowerCase())).map((s) => h('option', { value: s })));
  };
  rows = rowsEditor(values.map((v) => ({ v })), (item) => {
    const input = h('input', { value: item.v ?? '', list: list.id, 'aria-label': 'Name', onFocus: refresh, onChange: refresh });
    return { layout: 'two', cells: [input, h('span', {})], read: () => input.value.trim() };
  }, '+ add');
  refresh();
  return { element: h('div', {}, list, rows.element), read: () => rows.read().filter(Boolean) };
}
