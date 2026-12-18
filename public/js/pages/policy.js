// Policy sets: each set shows when it applies and which identity sources it uses, then its
// authorization rules top-down with results and hit counts. Admins can reorder sets and rules,
// switch a rule on or off, and click a rule or set to edit it.
import { get, put } from '../api.js';
import { h, clear, pageHead, badge, fail, toast } from '../dom.js';
import { editItem, cellValue } from '../crud.js';
import { icon } from '../icons.js';

// Swap the order of two items (positions are plain numbers; equal ones get spread apart).
async function swap(resource, a, b) {
  const [first, second] = a.position === b.position ? [a.position, a.position + 1] : [b.position, a.position];
  await put(`/api/r/${resource}/${a.id}`, { position: first });
  await put(`/api/r/${resource}/${b.id}`, { position: second });
}

export async function render(main, ctx) {
  const canWrite = ['admin', 'superadmin'].includes(ctx.session.admin.role);
  const list = h('div', { class: 'stack' });
  const fields = (resource) => Object.fromEntries(ctx.schema.resources[resource].fields.map((f) => [f.name, f]));
  const setFields = fields('policy_sets');
  const ruleFields = fields('policy_rules');
  const act = (fn) => async (event) => { event.stopPropagation(); try { await fn(); await load(); } catch (error) { fail(error); } };
  const move = (resource, items, index, delta) => (items[index + delta] ? act(() => swap(resource, items[index], items[index + delta])) : null);
  const arrows = (resource, items, index) => (canWrite ? [
    h('button', { class: 'ghost', 'aria-label': 'Move up', disabled: index === 0, onClick: move(resource, items, index, -1) }, icon('up')),
    h('button', { class: 'ghost', 'aria-label': 'Move down', disabled: index === items.length - 1, onClick: move(resource, items, index, 1) }, icon('down'))] : null);

  function ruleRow(set, rules, rule, index, names) {
    const open = () => editItem('policy_rules', ctx.schema, rule, load, { preset: { policy_set_id: set.id }, canWrite });
    const toggle = h('input', { type: 'checkbox', checked: rule.enabled, disabled: !canWrite, 'aria-label': `Rule ${rule.name} enabled`, onClick: (e) => e.stopPropagation(),
      onChange: act(async () => { await put(`/api/r/policy_rules/${rule.id}`, { enabled: !rule.enabled }); toast(`${rule.name} ${rule.enabled ? 'disabled' : 'enabled'}`, 'ok'); }) });
    return h('tr', { class: `clickable${rule.enabled ? '' : ' disabled'}`, tabindex: '0', onClick: open, onKeydown: (e) => { if (e.key === 'Enter') open(); } },
      h('td', {}, index + 1), h('td', {}, toggle), h('td', {}, h('b', {}, rule.name)),
      h('td', {}, cellValue(ruleFields.conditions, rule.conditions)),
      h('td', {}, names.radius(rule.radius_profile_id) || h('span', { class: 'muted' }, 'None')),
      h('td', {}, names.shell(rule.shell_profile_id) || h('span', { class: 'muted' }, 'None'),
        rule.command_set_id ? h('div', { class: 'help' }, `Commands: ${names.commands(rule.command_set_id)}`) : null),
      h('td', {}, names.oidc(rule.oidc_profile_id) || h('span', { class: 'muted' }, 'None')),
      h('td', { class: 'num' }, rule.hits),
      h('td', { class: 'actions', onClick: (e) => e.stopPropagation() }, arrows('policy_rules', rules, index)));
  }

  async function load() {
    try {
      const [{ items: sets }, radius, shell, commands, oidc] = await Promise.all(['policy_sets', 'radius_profiles', 'shell_profiles', 'command_sets', 'oidc_profiles'].map((r) => get(`/api/r/${r}`)));
      const lookup = (items) => (id) => items.items.find((i) => i.id === id)?.name ?? '';
      const names = { radius: lookup(radius), shell: lookup(shell), commands: lookup(commands), oidc: lookup(oidc) };
      const panels = await Promise.all(sets.map(async (set, index) => {
        const { items: rules } = await get(`/api/r/policy_rules?policy_set_id=${set.id}`);
        const networkAccess = !set.conditions.items.length || set.conditions.items.some((i) => String(i.value).includes('network-access'));
        const nextPosition = (rules.filter((r) => r.position < 1000).at(-1)?.position ?? 0) + 10;
        return h('section', { class: 'panel flush' },
          h('div', { class: 'panel-head' },
            h('h2', {}, set.name), set.enabled ? null : badge('Disabled', 'muted'),
            canWrite ? [...arrows('policy_sets', sets, index),
              h('button', { class: 'small', onClick: () => editItem('policy_sets', ctx.schema, set, load) }, 'Edit set'),
              h('button', { class: 'small', onClick: () => editItem('policy_rules', ctx.schema, null, load, { preset: { policy_set_id: set.id, position: nextPosition } }) }, icon('plus'), 'Rule')] : null),
          h('div', { style: 'padding: 0 16px 12px' },
            set.description ? h('p', { class: 'muted', style: 'margin: 0 0 10px' }, set.description) : null,
            h('dl', { class: 'kv' },
              h('dt', {}, 'Applies when'), h('dd', {}, cellValue(setFields.conditions, set.conditions)),
              h('dt', {}, 'Identity sources'), h('dd', {}, cellValue(setFields.identity_sources, set.identity_sources)),
              networkAccess ? [h('dt', {}, 'Unknown MAB endpoint'), h('dd', {}, set.unknown_endpoint === 'continue' ? 'Continue to rules' : 'Reject')] : null)),
          h('div', { class: 'table-wrap' }, h('table', { class: 'rule-list' },
            h('thead', {}, h('tr', {}, ['#', 'On', 'Rule', 'Conditions', 'RADIUS result', 'TACACS+ result', 'App result (OIDC)', 'Hits', ''].map((c) => h('th', {}, c)))),
            h('tbody', {}, rules.length ? rules.map((rule, i) => ruleRow(set, rules, rule, i, names))
              : h('tr', {}, h('td', { colspan: 9, class: 'empty' }, 'No rules yet, so every request that reaches this set is rejected.'))))));
      }));
      clear(list).append(...(panels.length ? panels : [h('div', { class: 'panel empty' }, 'No policy sets yet. Create one to start authorizing requests.')]));
    } catch (error) { fail(error); }
  }

  main.append(pageHead('Policy sets', 'A request uses the first set whose conditions match, top to bottom. Inside a set the first matching rule decides.',
    canWrite ? h('button', { class: 'primary', onClick: () => editItem('policy_sets', ctx.schema, null, load) }, icon('plus'), 'Policy set') : null), list);
  await load();
}
