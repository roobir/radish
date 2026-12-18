// The Radish single sign-on page. It posts the credentials as JSON and then navigates to the
// address Radish returns, so the strict CSP (form-action 'self') never blocks the hop back to
// the application. Every message is set as text, never as HTML.
const $ = (id) => document.getElementById(id);
const query = new URLSearchParams(location.search);
const request = query.get('request');

function show(text, kind = 'error') {
  const box = $('message');
  box.textContent = text;
  box.className = kind;
  box.hidden = false;
}

function finish(title, text, kind) {
  $('title').textContent = title;
  $('subtitle').hidden = true;
  $('form').hidden = true;
  if (text) show(text, kind);
}

async function start() {
  if (query.get('signedout')) return finish('Signed out', 'You are signed out of Radish. Close this tab, or go back to an application to sign in again.', 'info');
  if (!request) return finish('Nothing to sign in to', 'Open the application you want to use; it sends you here when it needs you to sign in.', 'info');
  const info = await fetch(`/oidc/login/info?request=${encodeURIComponent(request)}`).then((r) => r.json()).catch(() => ({ expired: true }));
  if (info.expired) return finish('Sign-in expired', 'This sign-in page has expired. Go back to the application and sign in again.');
  $('title').textContent = `Sign in to ${info.application}`;
  $('form').hidden = false;
  $('username').focus();
}

$('form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('submit').disabled = true;
  $('message').hidden = true;
  try {
    const response = await fetch('/oidc/login', {
      method: 'POST', headers: { 'content-type': 'application/json' }, credentials: 'same-origin',
      body: JSON.stringify({ request, username: $('username').value, password: $('password').value }),
    });
    const data = await response.json().catch(() => ({}));
    if (data.redirect) { location.assign(data.redirect); return; }
    $('password').value = '';
    if (data.denied) {
      finish('No access', data.message);
      $('back-link').href = data.back;
      $('back').hidden = false;
      return;
    }
    show(data.error ?? 'Sign-in failed. Try again.');
  } catch {
    show('Radish could not be reached. Check your connection and try again.');
  } finally {
    $('submit').disabled = false;
  }
});

start();
