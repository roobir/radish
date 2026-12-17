// My account: change your password and enrol a TOTP authenticator (shown as a key to type into
// the app, so no QR library is needed).
import { post } from '../api.js';
import { h, pageHead, fail, toast } from '../dom.js';

export async function render(main, ctx) {
  const pass = h('div', {}, h('label', { for: 'm-cur' }, 'Current password'), h('input', { id: 'm-cur', type: 'password', autocomplete: 'current-password' }),
    h('label', { for: 'm-new' }, 'New password (12+)'), h('input', { id: 'm-new', type: 'password', autocomplete: 'new-password' }),
    h('p', {}, h('button', { class: 'primary', onClick: async () => {
      try { await post('/api/me/password', { current: pass.querySelector('#m-cur').value, password: pass.querySelector('#m-new').value }); toast('Password changed; other sessions signed out', 'ok'); } catch (error) { fail(error); }
    } }, 'Change password')));

  const totp = h('div', {});
  const startTotp = async () => {
    try {
      const { secret, uri } = await post('/api/me/totp/start', { password: totp.querySelector('#m-totp-pass').value });
      totp.replaceChildren(h('p', {}, 'Add this key to your authenticator app (time-based, 6 digits):'), h('pre', { class: 'snippet' }, secret.match(/.{1,4}/g).join(' ')),
        h('p', { class: 'help' }, uri), h('label', { for: 'm-code' }, 'Code from the app'), h('input', { id: 'm-code', inputmode: 'numeric', autocomplete: 'one-time-code' }),
        h('p', {}, h('button', { class: 'primary', onClick: async () => {
          try { await post('/api/me/totp/confirm', { code: totp.querySelector('#m-code').value }); toast('Two-factor sign-in is on', 'ok'); totp.replaceChildren(h('p', {}, 'TOTP is enabled.')); } catch (error) { fail(error); }
        } }, 'Confirm')));
    } catch (error) { fail(error); }
  };
  totp.append(...(ctx.session.admin.totp ? [h('p', {}, 'TOTP is enabled. A superadmin can reset it if you lose your device.')]
    : [h('label', { for: 'm-totp-pass' }, 'Current password'), h('input', { id: 'm-totp-pass', type: 'password', autocomplete: 'current-password' }),
      h('p', {}, h('button', { onClick: startTotp }, 'Enable TOTP'))]));

  main.append(pageHead('My account', `${ctx.session.admin.username} (${ctx.session.admin.role})`),
    h('div', { class: 'grid cols-2' }, h('div', { class: 'panel' }, h('h3', {}, 'Password'), pass), h('div', { class: 'panel' }, h('h3', {}, 'Two-factor sign-in'), totp)));
}
