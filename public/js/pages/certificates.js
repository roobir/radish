// EAP certificates: the server certificate FreeRADIUS presents for PEAP/TTLS/TLS and the CA
// that supplicants must trust. Re-issue from the built-in CA or upload your own PKI's certificate.
import { get, post } from '../api.js';
import { h, clear, pageHead, fail, toast, download } from '../dom.js';

export async function render(main, ctx) {
  const isSuper = ctx.session.admin.role === 'superadmin';
  const view = h('div', {});
  const describe = (title, cert) => h('div', { class: 'panel' }, h('h3', {}, title), cert ? h('dl', { class: 'kv' },
    [['Subject', cert.subject], ['Issuer', cert.issuer], ['Valid from', cert.validFrom], ['Valid to', cert.validTo], ['SHA-256', cert.fingerprint256], ['SAN', cert.subjectAltName]]
      .map(([k, v]) => [h('dt', {}, k), h('dd', { class: 'mono' }, String(v ?? '').replaceAll('\n', ', '))])) : h('p', { class: 'muted' }, 'none'));

  async function load() {
    try {
      const info = await get('/api/certificates');
      clear(view).append(h('div', { class: 'grid cols-2' }, describe('EAP server certificate', info.server), describe(info.builtInCa ? 'Built-in CA' : 'Uploaded CA', info.ca)));
    } catch (error) { fail(error); }
  }

  const upload = h('div', { class: 'panel' }, h('h3', {}, 'Use your own certificate (PEM)'),
    h('label', { for: 'c-cert' }, 'Server certificate'), h('textarea', { id: 'c-cert' }),
    h('label', { for: 'c-key' }, 'Private key (unencrypted)'), h('textarea', { id: 'c-key' }),
    h('label', { for: 'c-ca' }, 'Issuing CA certificate'), h('textarea', { id: 'c-ca' }),
    h('p', {}, h('button', { class: 'primary', onClick: async () => {
      const value = (id) => upload.querySelector(`#${id}`).value;
      try { await post('/api/certificates/server', { certPem: value('c-cert'), keyPem: value('c-key'), caPem: value('c-ca') }); toast('Certificate installed, FreeRADIUS restarted', 'ok'); load(); } catch (error) { fail(error); }
    } }, 'Install and restart FreeRADIUS')));

  const reissue = h('div', { class: 'row' }, h('input', { id: 'c-cn', placeholder: 'server name, e.g. radish.example.com', style: 'max-width:340px' }),
    h('button', { onClick: async () => {
      try { await post('/api/certificates/server', { commonName: reissue.querySelector('#c-cn').value || 'radish' }); toast('New server certificate issued', 'ok'); load(); } catch (error) { fail(error); }
    } }, 'Re-issue from built-in CA'));

  main.append(pageHead('EAP certificates', 'Supplicants (laptops, phones) must trust the CA below to validate PEAP/TTLS.',
    h('button', { onClick: () => download('/api/certificates/ca.pem') }, 'Download CA (PEM)')), view,
  isSuper ? [h('div', { class: 'panel' }, h('h3', {}, 'Re-issue'), reissue), upload] : null);
  await load();
}
