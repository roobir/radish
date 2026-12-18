// Device types › Policy: which policy sets already apply to this platform (with their rules and
// the profiles they return), and the platform's suggested set (src/templates/policies.js) that an
// admin can create in one step, renaming the groups first (for example to AD group names).
import { post } from '../api.js';
import { h, fail, toast, badge } from '../dom.js';
import { cellValue } from '../crud.js';
import { icon } from '../icons.js';

const conditionsCell = (conditions) => cellValue({ type: 'conditions' }, conditions);
const results = (rule) => [rule.radius, rule.shell && `TACACS+: ${rule.shell}`, rule.commands && `commands: ${rule.commands}`, rule.oidc && `OIDC: ${rule.oidc}`].filter(Boolean).join(' · ') || 'None';

function existingSets(sets) {
  if (!sets.length) {
    return h('div', { class: 'panel' }, h('p', { style: 'margin:0' }, badge('Not covered', 'fail'), ' No policy set applies to this device type yet, so its requests only match broader sets or end at Default (deny).'));
  }
  return h('div', { class: 'stack' }, sets.map((set) => h('div', { class: 'panel flush table-wrap' },
    h('div', { class: 'row', style: 'padding:12px 14px' }, h('b', {}, set.name), set.enabled ? null : badge('Disabled', 'muted'),
      h('span', { class: 'spacer' }), conditionsCell(set.conditions), h('a', { href: '#/policy' }, 'Open in Policy sets')),
    h('table', {}, h('thead', {}, h('tr', {}, ['Rule', 'When', 'Returns', 'Hits'].map((c) => h('th', {}, c)))),
      h('tbody', {}, set.rules.map((rule) => h('tr', { class: rule.enabled ? '' : 'disabled' },
        h('td', {}, h('b', {}, rule.name)), h('td', {}, conditionsCell(rule.conditions)), h('td', { class: 'muted' }, results(rule)), h('td', { class: 'num' }, rule.hits))))))));
}

function suggestion(type, key, reload, canWrite) {
  const { suggested, suggestedExists } = type.policy;
  if (!suggested) return h('p', { class: 'muted' }, 'No suggested policy for this device type: build one under Policy › Policy sets.');
  const nameInput = h('input', { id: 'pol-name', value: suggestedExists ? `${suggested.name} (2)` : suggested.name, disabled: !canWrite });
  const groups = [...new Set(suggested.rules.map((r) => r.group).filter(Boolean))];
  const groupInputs = Object.fromEntries(groups.map((g) => [g, h('input', { value: g, disabled: !canWrite, 'aria-label': `Group for ${g}` })]));
  const create = async () => {
    const renamed = Object.fromEntries(groups.map((g) => [g, groupInputs[g].value.trim()]));
    try {
      const r = await post(`/api/templates/${key}/policy`, { name: nameInput.value.trim(), groups: renamed });
      toast(`Created "${r.name}" (${r.groups} new group(s), ${r.profiles} new profile(s))`, 'ok');
      reload();
    } catch (error) { fail(error); }
  };
  const covered = type.policy.sets.length ? h('p', { style: 'margin:0' }, badge('Already covered', 'pass'), ' A set above already applies to this device type; create another only if you need a separate one.') : null;
  return h('div', { class: 'stack' }, covered,
    h('p', { class: 'muted', style: 'margin:0' }, type.isApp ? 'Matches sign-ins to applications of this type (request.protocol = oidc). ' : '', 'One rule per group, returning this platform\'s profiles; anything else falls to a Default rule that denies. Missing groups and profiles are added, existing ones are used as they are. The set uses internal users: edit it afterwards to add AD / LDAP.'),
    h('div', {}, h('label', { for: 'pol-name' }, 'Policy set name'), nameInput),
    h('div', { class: 'panel flush table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Rule', 'Group (rename to match yours)', 'Returns'].map((c) => h('th', {}, c)))),
      h('tbody', {}, [...suggested.rules.map((rule) => h('tr', {}, h('td', {}, h('b', {}, rule.name)),
        h('td', {}, rule.group ? groupInputs[rule.group] : conditionsCell({ items: rule.when.map(([attr, op, value]) => ({ attr, op, value })) })),
        h('td', { class: 'muted' }, results(rule)))),
      h('tr', {}, h('td', {}, h('b', {}, 'Default')), h('td', { class: 'muted' }, 'Everyone else'), h('td', { class: 'muted' }, type.isApp ? 'DenyAccess (OIDC)' : 'DenyAccess'))]))),
    canWrite ? h('div', { class: 'row' }, h('button', { class: 'accent', onClick: create }, icon('plus'), 'Create policy set')) : null);
}

export function policyView(type, key, reload, canWrite) {
  return h('div', { class: 'stack' },
    h('h3', { style: 'margin:0' }, 'In Radish now'), existingSets(type.policy.sets),
    h('h3', { style: 'margin:8px 0 0' }, 'Suggested policy'), suggestion(type, key, reload, canWrite));
}
