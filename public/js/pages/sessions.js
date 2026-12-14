// Live sessions from RADIUS accounting, with Change of Authorization (re-authenticate or
// disconnect) sent to the device. Operators and above can send CoA.
import { get, post } from '../api.js';
import { h, clear, pageHead, badge, time, fail, toast, confirmAction } from '../dom.js';

export async function render(main, ctx) {
  const canCoa = ['operator', 'admin', 'superadmin'].includes(ctx.session.admin.role);
  const showAll = h('input', { type: 'checkbox', id: 'all-sessions' });
  const body = h('tbody', {});

  async function coa(session, action) {
    if (!(await confirmAction(`Send CoA ${action} for ${session.username || session.endpoint} on ${session.device}?`))) return;
    try {
      const result = await post('/api/sessions/coa', { sessionId: session.session_id, action });
      toast(result.message, result.ok ? 'ok' : 'error');
    } catch (error) { fail(error); }
  }

  async function load() {
    try {
      const { items } = await get(`/api/sessions${showAll.checked ? '?all=1' : ''}`);
      clear(body).append(...(items.length ? items.map((s) => h('tr', {},
        h('td', {}, badge(s.status === 'active' ? 'Active' : 'Stopped', s.status === 'active' ? 'pass' : 'muted')), h('td', {}, s.username), h('td', { class: 'mono' }, s.endpoint),
        h('td', { class: 'mono' }, s.framed_ip), h('td', { class: 'nowrap', title: s.device_ip }, s.device), h('td', { class: 'mono' }, s.nas_port),
        h('td', { class: 'mono nowrap' }, time(s.started_at)), h('td', { class: 'mono nowrap' }, time(s.updated_at)),
        h('td', { class: 'actions' }, canCoa && s.status === 'active' ? [
          h('button', { class: 'small', onClick: () => coa(s, 'reauthenticate') }, 'Re-auth'),
          h('button', { class: 'small danger', onClick: () => coa(s, 'disconnect') }, 'Disconnect')] : null)))
        : [h('tr', {}, h('td', { colspan: 9, class: 'empty' }, 'No active sessions. Sessions appear when switches and WLCs send RADIUS accounting to Radish.'))]));
    } catch (error) { fail(error); }
  }

  showAll.addEventListener('change', load);
  main.append(pageHead('Live sessions', 'Built from RADIUS accounting (Start / Interim-Update / Stop).',
    h('label', { class: 'check', for: 'all-sessions' }, showAll, 'include stopped'), h('button', { onClick: load }, 'Refresh')),
  h('div', { class: 'panel flush table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Status', 'User', 'MAC', 'IP', 'Device', 'Port', 'Started', 'Updated', ''].map((c) => h('th', {}, c)))), body)));
  await load();
  const timer = setInterval(load, 15_000);
  return () => clearInterval(timer);
}
