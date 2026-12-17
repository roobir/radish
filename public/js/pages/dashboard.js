// Dashboard: one status line (services, sessions, inventory, 24 h pass rate), authentications per
// hour, the top failure reasons and the most recent failures. Everything links to Live logs.
import { get } from '../api.js';
import { h, pageHead, time, kindLabel } from '../dom.js';

const go = (query) => { location.hash = `#/logs${query ? `?${new URLSearchParams(query)}` : ''}`; };

function chart(hourly) {
  const hours = [];
  for (let i = 23; i >= 0; i--) hours.push(new Date(Date.now() - i * 3_600_000).toISOString().slice(0, 13));
  const count = (hour, outcome) => hourly.find((row) => row.hour === hour && row.outcome === outcome)?.count ?? 0;
  const max = Math.max(1, ...hours.map((hour) => count(hour, 'pass') + count(hour, 'fail')));
  const label = (hour) => new Date(`${hour}:00:00Z`).getHours().toString().padStart(2, '0');
  return h('div', {},
    h('div', { class: 'chart', role: 'img', 'aria-label': 'Authentications per hour over the last 24 hours, passed and failed' },
      hours.map((hour) => {
        const pass = count(hour, 'pass');
        const failed = count(hour, 'fail');
        return h('div', { class: 'col', title: `${label(hour)}:00  ${pass} passed, ${failed} failed` },
          h('div', { class: 'ok', style: `height:${(pass / max) * 100}%` }), h('div', { class: 'bad', style: `height:${(failed / max) * 100}%` }));
      })),
    h('div', { class: 'chart-axis', 'aria-hidden': 'true' }, hours.map((hour, i) => h('span', {}, i % 6 === 0 || i === 23 ? label(hour) : ''))));
}

export async function render(main) {
  const [data, failures] = await Promise.all([get('/api/dashboard'), get('/api/logs?outcome=fail&limit=8')]);
  const totals = data.summary.totals;
  const sum = (outcome) => totals.filter((t) => !outcome || t.outcome === outcome).reduce((n, t) => n + t.count, 0);
  const all = sum();
  const passRate = all ? Math.round((sum('pass') / all) * 100) : null;
  const radius = data.services.radius;
  const reasons = data.summary.topFailures;
  const maxReason = Math.max(1, ...reasons.map((r) => r.count));

  const meter = (label, value, href, tone = '') => h('a', { class: `meter ${tone}`, href }, h('b', { class: 'kpi' }, value), h('span', {}, label));
  const status = h('div', { class: 'panel meters' },
    meter('Authentications, 24 h', all, '#/logs'), meter('Passed', sum('pass'), '#/logs?outcome=pass', 'ok'),
    meter('Failed', sum('fail'), '#/logs?outcome=fail', sum('fail') ? 'bad' : ''), meter('Pass rate', passRate === null ? 'n/a' : `${passRate}%`, '#/logs'),
    meter('Active sessions', data.counts.activeSessions, '#/sessions'), meter('Network devices', data.counts.devices, '#/r/devices'),
    meter(radius.running ? 'FreeRADIUS running' : 'FreeRADIUS stopped', radius.running ? 'UP' : 'DOWN', '#/settings', radius.running ? 'ok' : 'bad'));

  const traffic = h('section', { class: 'panel' },
    h('div', { class: 'panel-head' }, h('h2', {}, 'Authentications per hour'),
      h('div', { class: 'legend' }, h('span', {}, h('i', { style: 'background:var(--ok)' }), `Passed ${sum('pass')}`), h('span', {}, h('i', { style: 'background:var(--fail)' }), `Failed ${sum('fail')}`))),
    chart(data.summary.hourly));

  const reasonList = h('section', { class: 'panel' }, h('div', { class: 'panel-head' }, h('h2', {}, 'Failure reasons')),
    reasons.length ? h('ul', { class: 'bar-list' }, reasons.map((r) => h('li', {},
      h('a', { href: '#/logs?outcome=fail', onClick: (e) => { e.preventDefault(); go({ outcome: 'fail', search: r.reason.slice(0, 40) }); } }, r.reason || 'Unknown'),
      h('span', { class: 'num muted' }, r.count), h('div', { class: 'bar' }, h('span', { style: `width:${(r.count / maxReason) * 100}%` })))))
      : h('p', { class: 'muted' }, 'No failed requests in the last 24 hours.'));

  const recent = h('section', { class: 'panel flush' },
    h('div', { class: 'panel-head' }, h('h2', {}, 'Recent failures'), h('a', { href: '#/logs?outcome=fail' }, 'All failures')),
    failures.items.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, ['Time', 'User / endpoint', 'Device', 'Protocol', 'Reason'].map((c) => h('th', {}, c)))),
      h('tbody', {}, failures.items.map((f) => h('tr', { class: 'clickable', tabindex: '0', onClick: () => go({ outcome: 'fail', search: f.username || f.endpoint }) },
        h('td', { class: 'mono' }, time(f.ts)), h('td', {}, f.username || f.endpoint || h('span', { class: 'muted' }, 'n/a')), h('td', {}, f.device),
        h('td', { class: 'nowrap' }, kindLabel(f.protocol, f.kind)), h('td', { class: 'muted' }, f.reason))))))
      : h('p', { class: 'empty' }, 'No failures. Every recent request passed.'));

  // Configuration that works but is not safe (e.g. ldap:// without TLS); shown only when present.
  const warnings = (data.warnings ?? []).length ? h('section', { class: 'panel', role: 'alert' },
    h('div', { class: 'panel-head' }, h('h2', {}, 'Security warnings')), h('ul', {}, data.warnings.map((text) => h('li', {}, text)))) : null;
  main.append(pageHead('Dashboard', 'Last 24 hours'), h('div', { class: 'stack' }, status, warnings, h('div', { class: 'grid cols-3' }, traffic, reasonList), recent));
}
