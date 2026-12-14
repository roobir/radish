// Sign-in screens: first-run setup (needs the setup token from the server log), login with an
// optional one-time code, and the forced password change for newly onboarded admins.
import { post, setCsrf } from '../api.js';
import { h, clear, fail, toast } from '../dom.js';

const card = (title, subtitle, form) => h('div', { class: 'auth-card panel' },
  h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), h('div', {}, h('strong', {}, 'RADISH'), h('small', {}, 'AAA policy server'))),
  h('h2', {}, title), subtitle ? h('p', { class: 'muted' }, subtitle) : null, form);

const field = (label, attributes) => [h('label', { for: attributes.id }, label), h('input', attributes)];

export function renderAuth(app, session, done) {
  clear(app).className = '';
  if (session.needsSetup) return app.append(setupForm(done));
  if (session.admin?.mustChange) return app.append(changeForm(done));
  return app.append(loginForm(done));
}

function setupForm(done) {
  const form = h('form', {},
    field('Setup token (printed in the Radish log)', { id: 'token', autocomplete: 'off', required: true }),
    field('Administrator user name', { id: 'username', autocomplete: 'username', required: true, minlength: 3 }),
    field('Password (12+ characters)', { id: 'password', type: 'password', autocomplete: 'new-password', required: true, minlength: 12 }),
    field('Repeat password', { id: 'repeat', type: 'password', autocomplete: 'new-password', required: true }),
    h('p', {}, h('button', { class: 'primary', type: 'submit' }, 'Create superadmin')));
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const value = (id) => form.querySelector(`#${id}`).value;
    if (value('password') !== value('repeat')) return fail(new Error('the passwords do not match'));
    try {
      const result = await post('/api/setup', { token: value('token'), username: value('username'), password: value('password') });
      setCsrf(result.csrf);
      toast('Welcome to Radish', 'ok');
      done();
    } catch (error) { fail(error); }
  });
  return card('First-time setup', 'Create the first superadmin. More administrators are onboarded from Administration.', form);
}

function loginForm(done) {
  const codeRow = h('div', { hidden: true }, field('One-time code', { id: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '\\d{6}' }));
  const form = h('form', {},
    field('User name', { id: 'username', autocomplete: 'username', required: true }),
    field('Password', { id: 'password', type: 'password', autocomplete: 'current-password', required: true }),
    codeRow,
    h('p', {}, h('button', { class: 'primary', type: 'submit' }, 'Sign in')));
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const value = (id) => form.querySelector(`#${id}`).value;
    try {
      const result = await post('/api/login', { username: value('username'), password: value('password'), code: value('code') });
      setCsrf(result.csrf);
      done();
    } catch (error) {
      if (error.data?.details?.totp) { codeRow.hidden = false; form.querySelector('#code').focus(); return; }
      fail(error);
    }
  });
  return card('Sign in', null, form);
}

function changeForm(done) {
  const form = h('form', {},
    field('Current (temporary) password', { id: 'current', type: 'password', autocomplete: 'current-password', required: true }),
    field('New password (12+ characters)', { id: 'password', type: 'password', autocomplete: 'new-password', required: true, minlength: 12 }),
    field('Repeat new password', { id: 'repeat', type: 'password', autocomplete: 'new-password', required: true }),
    h('p', {}, h('button', { class: 'primary', type: 'submit' }, 'Set password')));
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const value = (id) => form.querySelector(`#${id}`).value;
    if (value('password') !== value('repeat')) return fail(new Error('the passwords do not match'));
    try {
      await post('/api/me/password', { current: value('current'), password: value('password') });
      toast('Password changed', 'ok');
      done();
    } catch (error) { fail(error); }
  });
  return card('Choose your password', 'Your account was created with a temporary password.', form);
}
