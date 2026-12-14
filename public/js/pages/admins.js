// Administrators (superadmin only): onboard people with a temporary password and a role,
// change roles, disable, reset passwords or TOTP, delete. Same pattern as every other list:
// click a row to edit, actions in the dialog footer.
// Roles: readonly < operator < admin < superadmin.
import { get, post, put, del } from '../api.js';
import { h, clear, pageHead, badge, time, fail, toast, modal, confirmAction } from '../dom.js';
import { icon } from '../icons.js';

const ROLE_HELP = {
  readonly: 'view logs, sessions and configuration',
  operator: 'readonly + policy simulator and CoA',
  admin: 'operator + change devices, identities and policy',
  superadmin: 'admin + administrators, certificates, settings, import',
};

export async function render(main, ctx) {
  if (ctx.session.admin.role !== 'superadmin') return main.append(pageHead('Administrators', 'Only a superadmin can manage administrators.'));
  const body = h('tbody', {});
  const roleSelect = (id, value) => h('select', { id }, Object.entries(ROLE_HELP).map(([role, help]) => h('option', { value: role, selected: role === value }, `${role}: ${help}`)));
  const field = (id, label, input, help) => h('div', {}, h('label', { for: id }, label), input, help ? h('div', { class: 'help' }, help) : null);

  function onboard() {
    const user = h('input', { id: 'a-user', autocomplete: 'off', placeholder: 'e.g. nico or nico@corp.example' });
    const role = roleSelect('a-role', 'readonly');
    const pass = h('input', { id: 'a-pass', type: 'password', autocomplete: 'new-password' });
    const create = async () => {
      try {
        draw((await post('/api/admins', { username: user.value, role: role.value, password: pass.value })).items);
        toast(`${user.value} created. Share the temporary password out of band.`, 'ok', 7000);
        close();
      } catch (error) { fail(error); }
    };
    const close = modal('Onboard an administrator', h('div', {},
      field('a-user', 'User name', user), field('a-role', 'Role', role),
      field('a-pass', 'Temporary password', pass, '12+ characters. They must choose their own password at first sign-in.')),
    { footer: [h('button', { class: 'primary', onClick: create }, 'Create administrator'), h('button', { onClick: () => close() }, 'Cancel')] });
  }

  function edit(admin) {
    const role = roleSelect('e-role', admin.role);
    const disabled = h('input', { id: 'e-disabled', type: 'checkbox', checked: admin.disabled });
    const pass = h('input', { id: 'e-pass', type: 'password', autocomplete: 'new-password' });
    const totp = h('input', { id: 'e-totp', type: 'checkbox' });
    const self = admin.username === ctx.session.admin.username;
    const save = async () => {
      try {
        draw((await put(`/api/admins/${admin.id}`, { role: role.value, disabled: disabled.checked, password: pass.value || undefined, resetTotp: totp.checked })).items);
        toast(`${admin.username} saved`, 'ok');
        close();
      } catch (error) { fail(error); }
    };
    const remove = async () => {
      if (!(await confirmAction(`Delete administrator ${admin.username}? They can no longer sign in.`))) return;
      try { draw((await del(`/api/admins/${admin.id}`)).items); toast(`${admin.username} deleted`, 'ok'); close(); } catch (error) { fail(error); }
    };
    const close = modal(admin.username, h('div', {},
      field('e-role', 'Role', role),
      h('label', { class: 'check', for: 'e-disabled' }, disabled, 'Disabled (signs them out everywhere)'),
      field('e-pass', 'Reset password (optional)', pass, 'They must change it at their next sign-in.'),
      admin.totp ? h('label', { class: 'check', for: 'e-totp' }, totp, 'Reset two-factor sign-in (they can enrol again)') : null),
    { footer: [h('button', { class: 'primary', onClick: save }, 'Save changes'), h('button', { onClick: () => close() }, 'Cancel'), h('span', { class: 'spacer' }),
      self ? null : h('button', { class: 'danger', onClick: remove }, icon('trash'), 'Delete')] });
  }

  function draw(items) {
    clear(body).append(...items.map((a) => h('tr', { class: 'clickable', tabindex: '0', onClick: () => edit(a), onKeydown: (e) => { if (e.key === 'Enter') edit(a); } },
      h('td', {}, h('b', {}, a.username), a.username === ctx.session.admin.username ? h('span', { class: 'muted' }, ' (you)') : null),
      h('td', {}, badge(a.role, a.role === 'superadmin' ? 'radish' : 'info')),
      h('td', {}, a.disabled ? badge('Disabled', 'fail') : a.must_change_password ? badge('Must change password', 'warn') : badge('Active', 'pass')),
      h('td', {}, a.totp ? badge('On', 'pass') : h('span', { class: 'muted' }, 'Off')),
      h('td', { class: 'mono nowrap' }, a.last_login_at ? time(a.last_login_at) : h('span', { class: 'muted' }, 'Never')))));
  }

  main.append(pageHead('Administrators', 'People who sign in to the Radish console. Everything they change is in the audit trail.',
    h('button', { class: 'primary', onClick: onboard }, icon('plus'), 'Onboard administrator')),
  h('div', { class: 'panel flush table-wrap' }, h('table', {}, h('thead', {}, h('tr', {}, ['User', 'Role', 'State', 'Two-factor', 'Last sign-in'].map((c) => h('th', {}, c)))), body)));
  draw((await get('/api/admins')).items);
}
