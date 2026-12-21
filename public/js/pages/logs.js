// Live logs: every RADIUS, TACACS+ and OIDC decision as it happens (server-sent events), with filters,
// pause, CSV export and a detail drawer showing each policy step and the attributes exchanged.
import { get } from '../api.js';
import { h, clear, pageHead, outcomeBadge, time, fail, download, kindLabel } from '../dom.js';

const MAX_ROWS = 500;

function drawer(entry, onClose) {
  const detail = entry.detail ?? {};
  const kv = (pairs) => h('dl', { class: 'kv' }, pairs.filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => [h('dt', {}, k), h('dd', {}, String(v))]));
  const attributes = (object) => Object.entries(object ?? {}).map(([k, v]) => [k, Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : v]);
  const close = () => { box.remove(); onClose(); };
  const box = h('aside', { class: 'drawer', role: 'dialog', 'aria-label': 'Log details' },
    h('div', { class: 'row' }, outcomeBadge(entry.outcome), h('h2', { style: 'margin:0' }, `${entry.protocol.toUpperCase()} ${entry.kind}`), h('span', { class: 'spacer' }), h('button', { class: 'small', onClick: close }, 'Close')),
    h('h3', { style: 'margin-top:16px' }, 'Overview'),
    kv([['Time', time(entry.ts)], ['User', entry.username], [entry.protocol === 'oidc' ? 'Application' : 'Device', entry.device_ip ? `${entry.device} (${entry.device_ip})` : entry.device], ['Endpoint / client', entry.endpoint],
      ['Method', detail.method], ['Service', detail.service], ['Policy set', entry.policy_set], ['Rule', entry.rule], ['Result', entry.profile],
      ['Identity source', entry.identity_source], ['Reason', entry.reason], ['Duration', `${entry.duration_ms} ms`]]),
    detail.steps?.length ? [h('h3', { style: 'margin-top:16px' }, 'Steps'), h('ol', { class: 'steps' }, detail.steps.map((s) => h('li', {}, s)))] : null,
    detail.request ? [h('h3', { style: 'margin-top:16px' }, 'Request'), kv(attributes(detail.request))] : null,
    detail.response && Object.keys(detail.response).length ? [h('h3', { style: 'margin-top:16px' }, 'Response'), kv(attributes(detail.response))] : null);
  document.body.append(box);
  box.querySelector('button').focus();
  return close;
}

export async function render(main, ctx) {
  const [{ items: deviceList }, { items: apps }] = await Promise.all([get('/api/r/devices'), get('/api/r/oidc_clients')]);
  const filters = { protocol: h('select', { 'aria-label': 'Protocol' }, [['', 'All protocols'], ['radius', 'RADIUS'], ['tacacs', 'TACACS+'], ['oidc', 'OIDC'], ['agent', 'Agent API']].map(([v, text]) => h('option', { value: v }, text))),
    outcome: h('select', { 'aria-label': 'Outcome' }, ['', 'pass', 'fail', 'info'].map((v) => h('option', { value: v }, v || 'All outcomes'))),
    kind: h('select', { 'aria-label': 'Kind' }, ['', 'authentication', 'authorization', 'command', 'accounting', 'coa', 'connection', 'sso', 'token', 'refresh', 'logout', 'client_credentials', 'whoami', 'briefing', 'check'].map((v) => h('option', { value: v }, v || 'All kinds'))),
    device: h('select', { 'aria-label': 'Device' }, h('option', { value: '' }, 'All devices and apps'), [...deviceList, ...apps].map((d) => d.name).sort((a, b) => a.localeCompare(b, undefined, { sensitivity: 'base', numeric: true })).map((name) => h('option', { value: name }, name))),
    since: h('select', { 'aria-label': 'Time range' }, [['', 'Any time'], ['15', 'Last 15 minutes'], ['60', 'Last hour'], ['1440', 'Last 24 hours'], ['10080', 'Last 7 days']].map(([v, t]) => h('option', { value: v }, t))),
    search: h('input', { type: 'search', placeholder: 'Search user, MAC, device, reason', 'aria-label': 'Search' }) };
  for (const [key, el] of Object.entries(filters)) if (ctx.query?.[key]) el.value = ctx.query[key];
  const status = h('span', { class: 'row muted' }, h('i', { class: 'status-dot' }), h('span', {}, 'Live'));
  const pause = h('button', {}, 'Pause');
  const body = h('tbody', {});
  let paused = false;
  let closeDrawer = null;

  const query = () => new URLSearchParams(Object.fromEntries(Object.entries(filters).map(([k, el]) => [k, k === 'since' && el.value ? new Date(Date.now() - Number(el.value) * 60_000).toISOString() : el.value]).filter(([, v]) => v))).toString();
  const matches = (entry) => Object.entries(filters).every(([k, el]) => !el.value || k === 'since' || (k === 'search'
    ? [entry.username, entry.endpoint, entry.device, entry.reason, entry.profile].join(' ').toLowerCase().includes(el.value.toLowerCase())
    : entry[k] === el.value));
  const row = (entry, flash) => h('tr', { class: `clickable${flash ? ' fresh' : ''}`, tabindex: '0', onClick: () => { closeDrawer?.(); closeDrawer = drawer(entry, () => { closeDrawer = null; }); }, onKeydown: (e) => { if (e.key === 'Enter') e.currentTarget.click(); } },
    h('td', { class: 'mono nowrap', title: new Date(entry.ts).toString() }, time(entry.ts)), h('td', {}, outcomeBadge(entry.outcome)), h('td', { class: 'nowrap' }, kindLabel(entry.protocol, entry.kind)),
    h('td', { class: 'nowrap' }, entry.username), h('td', { class: 'nowrap' }, entry.device), h('td', { class: 'mono nowrap' }, entry.endpoint), h('td', {}, [entry.policy_set, entry.rule].filter(Boolean).join(' › ')),
    h('td', {}, entry.profile), h('td', { class: 'muted' }, entry.reason));

  async function reload() {
    try {
      const { items } = await get(`/api/logs?${query()}&limit=200`);
      clear(body).append(...items.map((entry) => row(entry, false)));
    } catch (error) { fail(error); }
  }

  const stream = new EventSource('/api/logs/stream');
  stream.onopen = () => { status.firstChild.className = 'status-dot'; };
  stream.onerror = () => { status.firstChild.className = 'status-dot off'; };
  stream.onmessage = (event) => {
    if (paused) return;
    const entry = JSON.parse(event.data);
    if (!matches(entry)) return;
    body.prepend(row(entry, true));
    while (body.children.length > MAX_ROWS) body.lastChild.remove();
  };
  pause.addEventListener('click', () => { paused = !paused; pause.textContent = paused ? 'Resume' : 'Pause'; status.lastChild.textContent = paused ? 'Paused' : 'Live'; });
  Object.values(filters).forEach((el) => el.addEventListener('change', reload));
  filters.search.addEventListener('keydown', (e) => { if (e.key === 'Enter') reload(); });

  main.append(pageHead('Live logs', 'RADIUS, TACACS+ and OIDC decisions, commands and accounting. Click a row for the full trace.', status, pause,
    h('button', { onClick: () => download(`/api/logs/export.csv?${query()}`) }, 'Export CSV')),
  h('div', { class: 'toolbar' }, Object.values(filters)),
  h('div', { class: 'panel flush table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'Result', 'Type', 'User', 'Device', 'Endpoint / client', 'Policy', 'Profile', 'Reason'].map((c) => h('th', {}, c)))), body)));
  await reload();
  return () => { stream.close(); closeDrawer?.(); };
}
