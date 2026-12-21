// DOM helpers. h() builds elements; text is always set as text nodes (never innerHTML), so data
// from logs, devices or LDAP can never inject markup. Also: toasts, modals, confirm, badges.
import { icon } from './icons.js';

export function h(tag, attributes = {}, ...children) {
  const element = document.createElement(tag);
  for (const [key, value] of Object.entries(attributes ?? {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith('on') && typeof value === 'function') element.addEventListener(key.slice(2).toLowerCase(), value);
    else if (key === 'class') element.className = value;
    else if (key === 'style') element.style.cssText = value; // CSSOM: allowed under the strict CSP, unlike style=""
    else if (key === 'value') element.value = value;
    else if (key === 'checked') element.checked = Boolean(value);
    else element.setAttribute(key, value === true ? '' : String(value));
  }
  append(element, children);
  return element;
}

export function append(element, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    element.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return element;
}

export const clear = (element) => { element.replaceChildren(); return element; };

export function toast(message, kind = 'info', ms = 4500) {
  const box = h('div', { class: `toast ${kind}`, role: kind === 'error' ? 'alert' : 'status' }, message);
  document.getElementById('toasts').append(box);
  setTimeout(() => box.remove(), ms);
}

export const fail = (error) => toast(error.message ?? String(error), 'error', 7000);

// Dialog on the native <dialog> element (focus trap, Escape, backdrop, top layer for free).
// footer: buttons pinned at the bottom; the first primary action belongs first.
export function modal(title, content, { onClose, footer = [] } = {}) {
  const dialog = h('dialog', { class: 'modal', 'aria-label': title });
  const close = () => { if (dialog.open) dialog.close(); };
  dialog.addEventListener('close', () => { dialog.remove(); onClose?.(); });
  dialog.addEventListener('mousedown', (event) => { if (event.target === dialog) close(); });
  // append() through h(): a missing footer adds nothing (DOM append would print "null").
  append(dialog, [
    h('div', { class: 'modal-head' }, h('h2', {}, title), h('button', { class: 'ghost', onClick: close, 'aria-label': 'Close dialog' }, icon('close'))),
    h('div', { class: 'modal-body' }, content),
    footer.length ? h('div', { class: 'modal-foot' }, footer) : null]);
  document.body.append(dialog);
  dialog.showModal();
  dialog.querySelector('.modal-body input, .modal-body select, .modal-body textarea')?.focus();
  return close;
}

export function confirmAction(message, { action = 'Delete', danger = true } = {}) {
  return new Promise((resolve) => {
    let answer = false;
    const close = modal('Confirm', h('p', {}, message), {
      onClose: () => resolve(answer),
      footer: [h('button', { class: danger ? 'danger' : 'primary', onClick: () => { answer = true; close(); } }, action), h('button', { onClick: () => close() }, 'Cancel')],
    });
  });
}

export const badge = (text, kind = 'muted') => h('span', { class: `badge ${kind}` }, text);
export const outcomeBadge = (outcome) => badge({ pass: 'Pass', fail: 'Fail', info: 'Info' }[outcome] ?? outcome, outcome === 'pass' ? 'pass' : outcome === 'fail' ? 'fail' : 'info');

// Compact 24-hour timestamps: time only for today, otherwise short date + time. Full value on hover.
export function time(iso) {
  if (!iso) return '';
  const date = new Date(iso);
  const clock = date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  if (date.toDateString() === new Date().toDateString()) return clock;
  return `${date.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${clock}`;
}

export const KIND_LABELS = { authentication: 'auth', authorization: 'authz', command: 'command', accounting: 'accounting', coa: 'CoA', connection: 'connection', sso: 'single sign-on', whoami: 'whoami', briefing: 'briefing', check: 'can-i check', client_credentials: 'agent token' };
const PROTOCOL_LABELS = { tacacs: 'TACACS+', radius: 'RADIUS', oidc: 'OIDC', agent: 'Agent' };
export const kindLabel = (protocol, kind) => `${PROTOCOL_LABELS[protocol] ?? protocol} ${KIND_LABELS[kind] ?? kind}`;

export function pageHead(title, subtitle, ...actions) {
  return h('div', { class: 'page-head' }, h('div', {}, h('h1', {}, title), subtitle ? h('p', {}, subtitle) : null), h('div', { class: 'row' }, actions));
}

export function download(path) {
  const link = h('a', { href: path, download: '' });
  document.body.append(link);
  link.click();
  link.remove();
}
