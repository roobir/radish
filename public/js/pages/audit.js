// Audit trail: every administrator action (sign-ins, changes, exports, CoA, secret reveals).
import { get } from '../api.js';
import { h, pageHead, time, fail } from '../dom.js';

export async function render(main) {
  try {
    const { items } = await get('/api/audit?limit=500');
    main.append(pageHead('Audit trail', 'Who changed what, newest first. Secrets are never recorded.'),
      h('div', { class: 'panel flush table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Time', 'Administrator', 'Action', 'Object', 'Detail'].map((c) => h('th', {}, c)))),
        h('tbody', {}, items.map((a) => h('tr', {}, h('td', { class: 'mono' }, time(a.ts)), h('td', {}, a.admin), h('td', {}, a.action),
          h('td', {}, [a.object_type, a.object_name].filter(Boolean).join(': ')), h('td', { class: 'muted mono' }, a.detail ?? '')))))));
  } catch (error) {
    fail(error);
  }
}
