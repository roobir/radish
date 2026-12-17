// Settings & backup: the address devices use to reach Radish (for config snippets), log
// retention, syslog/SIEM forwarding, FreeRADIUS status, and configuration export/import.
import { get, put, post } from '../api.js';
import { h, pageHead, fail, toast, download, badge, confirmAction } from '../dom.js';

export async function render(main, ctx) {
  const isSuper = ctx.session.admin.role === 'superadmin';
  const settings = await get('/api/settings');
  const radiusd = await get('/api/status/radiusd');
  const input = (id, label, value, attributes = {}) => [h('label', { for: id }, label), h('input', { id, value: value ?? '', disabled: !isSuper, ...attributes })];
  const form = h('div', { class: 'form-grid' },
    h('div', {}, input('s-addr', 'Radish address for devices (VIP or DNS name)', settings.serverAddress, { placeholder: '192.0.2.10 or radish.example.com' })),
    h('div', {}, input('s-ret', 'Keep auth logs (days)', settings.logRetentionDays, { type: 'number', min: 1, max: 3650 })),
    h('div', {}, input('s-lock', 'Lock internal users after N wrong passwords (0 = off)', settings.lockout.attempts, { type: 'number', min: 0, max: 100 })),
    h('div', {}, input('s-lockmin', 'Lockout duration (minutes)', settings.lockout.minutes, { type: 'number', min: 1, max: 1440 })),
    h('div', {}, input('s-tz', 'Time zone for time.hour / time.weekday rules', settings.timeZone, { placeholder: 'Asia/Dubai (empty = server clock)' })),
    h('div', { class: 'wide' }, h('label', { class: 'check', for: 's-sys' }, h('input', { id: 's-sys', type: 'checkbox', checked: settings.syslog.enabled, disabled: !isSuper }), 'Forward every log entry and admin change to syslog / SIEM')),
    h('div', {}, input('s-host', 'Syslog host', settings.syslog.host)),
    h('div', {}, input('s-port', 'Syslog port', settings.syslog.port, { type: 'number', min: 1, max: 65535 })),
    h('div', {}, h('label', { for: 's-proto' }, 'Transport'), h('select', { id: 's-proto', disabled: !isSuper }, ['udp', 'tcp', 'tls'].map((p) => h('option', { value: p, selected: p === settings.syslog.protocol }, p)))),
    h('div', {}, h('label', { for: 's-fmt' }, 'Format'), h('select', { id: 's-fmt', disabled: !isSuper }, ['rfc5424', 'json'].map((p) => h('option', { value: p, selected: p === settings.syslog.format }, p)))),
    h('div', { class: 'wide' }, h('label', { for: 's-ca' }, 'CA certificate for TLS (PEM, optional: replaces the public CAs)'),
      h('textarea', { id: 's-ca', rows: 3, value: settings.syslog.caPem ?? '', disabled: !isSuper, placeholder: '-----BEGIN CERTIFICATE-----' })));
  const value = (id) => form.querySelector(`#${id}`);
  const save = async () => {
    try {
      await put('/api/settings', { serverAddress: value('s-addr').value, timeZone: value('s-tz').value, logRetentionDays: Number(value('s-ret').value),
        lockout: { attempts: Number(value('s-lock').value), minutes: Number(value('s-lockmin').value) },
        syslog: { enabled: value('s-sys').checked, host: value('s-host').value, port: Number(value('s-port').value), protocol: value('s-proto').value, format: value('s-fmt').value, caPem: value('s-ca').value } });
      toast('Settings saved', 'ok');
    } catch (error) { fail(error); }
  };

  const file = h('input', { type: 'file', accept: 'application/json', id: 'import-file' });
  const doImport = async () => {
    const chosen = file.files[0];
    if (!chosen) return fail(new Error('choose a radish-config.json first'));
    if (!(await confirmAction('Import merges by name: matching objects are overwritten and the rules of imported policy sets are replaced. Continue?'))) return;
    try {
      const result = await post('/api/import', JSON.parse(await chosen.text()));
      toast(`Imported: ${Object.entries(result.counts).map(([k, v]) => `${v} ${k}`).join(', ')}. ${result.note}`, 'ok', 12000);
    } catch (error) { fail(error); }
  };

  main.append(pageHead('Settings & backup'),
    h('div', { class: 'panel' }, h('h3', {}, 'General and SIEM'), form, isSuper ? h('p', {}, h('button', { class: 'primary', onClick: save }, 'Save settings')) : null),
    h('div', { class: 'panel' }, h('h3', {}, 'FreeRADIUS'), h('p', {}, radiusd.running ? badge(`running, pid ${radiusd.pid}`, 'pass') : badge('stopped', 'fail'), ` restarts: ${radiusd.restarts}`),
      h('pre', { class: 'snippet' }, (radiusd.lines ?? []).slice(-15).join('\n') || 'no output yet'),
      ['admin', 'superadmin'].includes(ctx.session.admin.role) ? h('button', { onClick: async () => { try { await post('/api/status/radiusd/restart'); toast('FreeRADIUS restarted', 'ok'); } catch (error) { fail(error); } } }, 'Restart FreeRADIUS') : null),
    isSuper ? h('div', { class: 'panel' }, h('h3', {}, 'Sample policy'),
      h('p', { class: 'muted' }, 'Adds the groups, role profiles and policy sets of a sample that are missing here (matched by name). Nothing you already have is changed.'),
      h('div', { class: 'row' }, h('select', { id: 's-plan', style: 'width:auto' }, [['enterprise', 'Enterprise: F5 WAF, Palo Alto, Panorama, Check Point, RHEL, Proxmox'], ['lab', 'Home lab: every device type'], ['f5-waf', 'F5 WAF administrators only']].map(([v, t]) => h('option', { value: v }, t))),
        h('button', { onClick: async () => { try { const r = await post(`/api/samples/${document.getElementById('s-plan').value}`); toast(`Added ${r.sets} policy sets, ${r.profiles} profiles, ${r.groups} groups`, 'ok', 8000); } catch (error) { fail(error); } } }, 'Add sample policy'))) : null,
    h('div', { class: 'panel' }, h('h3', {}, 'Configuration backup'),
      h('p', { class: 'muted' }, 'The export holds devices, identities, results and policy. It never holds secrets or password hashes, so it is safe to keep in git.'),
      h('div', { class: 'row' }, h('button', { onClick: () => download('/api/export') }, 'Export configuration'),
        isSuper ? [file, h('button', { class: 'danger', onClick: doImport }, 'Import')] : null)));
}
