// Device types › Guide: "Fill in the guide". The Radish address, the RADIUS shared secret and
// the TACACS+ key typed here (or, for applications, the issuer, client ID, client secret and
// the app's URL) go straight into every paste block on the page, so a block can be copied and
// pasted as it stands. Ports are Radish's defaults (1812, 1813, 49).
// The values live only in this browser tab (module memory, so they carry from one device type
// to the next); nothing is sent to Radish or saved.
import { h, toast } from '../dom.js';
import { icon } from '../icons.js';

const PORTS = { authPort: '1812', acctPort: '1813', tacacsPort: '49' };
const PLACEHOLDER = { server: '<radish-address>', secret: '<radius-shared-secret>', tacacsKey: '<tacacs-key>', issuer: '<issuer-url>', clientId: '<client-id>', clientSecret: '<client-secret>', appUrl: '<app-url>', role: '<role>' };
const typed = { server: '', secret: '', tacacsKey: '', issuer: '', clientId: '', clientSecret: '', appUrl: '', role: '' };
// URLs are pasted without a trailing slash: the blocks add their own paths.
const trimSlash = (key, value) => (['issuer', 'appUrl'].includes(key) ? value.replace(/\/+$/, '') : value);

// A function replacement, so a secret holding "$&" or "$1" is pasted as typed.
export const fillGuide = (text, settings) => String(text).replace(/\{\{(server|authPort|acctPort|tacacsPort|secret|tacacsKey|issuer|clientId|clientSecret|appUrl|role)\}\}/g, (_, key) => {
  if (PORTS[key]) return PORTS[key];
  if (typed[key]) return typed[key];
  if (key === 'server' && settings.serverAddress) return settings.serverAddress;
  if (key === 'issuer' && settings.oidcIssuer) return settings.oidcIssuer;
  return PLACEHOLDER[key];
});

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // navigator.clipboard needs HTTPS (or localhost); a lab on plain http falls back to a hidden textarea.
    const area = h('textarea', { style: 'position:fixed;opacity:0' });
    area.value = text;
    document.body.append(area);
    area.select();
    const copied = document.execCommand('copy');
    area.remove();
    if (!copied) throw new Error('The browser refused to copy: select the block and copy it by hand');
  }
}

// A paste block with a Copy button; `text` is already filled.
export const snippetBlock = (text) => h('div', { class: 'snippet-wrap' },
  h('button', { class: 'snippet-copy', title: 'Copy to the clipboard', onClick: () => copyText(text).then(() => toast('Copied', 'ok'), (error) => toast(error.message, 'error')) }, icon('copy'), 'Copy'),
  h('pre', { class: 'snippet' }, text));

// One labelled box whose value fills {{key}}; onChange re-renders the blocks as the person types.
export function guideField(key, label, placeholder, onChange, attributes = {}) {
  const input = h('input', { id: `gf-${key}`, value: typed[key], placeholder, autocomplete: 'off', spellcheck: 'false', ...attributes });
  input.addEventListener('input', () => { typed[key] = trimSlash(key, input.value.trim()); onChange(); });
  return h('div', {}, h('label', { for: `gf-${key}` }, label), input);
}

// The form above the steps.
export function guideForm(settings, { tacacs, app, onChange }) {
  const field = (key, label, placeholder, attributes) => guideField(key, label, placeholder, onChange, attributes);
  if (app) {
    return h('div', { class: 'panel guide-fill' }, h('h3', {}, 'Fill in the guide'),
      h('div', { class: 'guide-fill-grid' },
        field('issuer', 'Radish issuer URL', settings.oidcIssuer || 'https://sso.example.com'),
        field('appUrl', 'Application URL', 'https://jenkins.example.com'),
        field('clientId', 'Client ID', 'as registered in Applications (OIDC)'),
        field('clientSecret', 'Client secret', 'shown once when Radish created it', { type: 'password' })),
      h('p', { class: 'muted', style: 'margin:8px 0 0' }, 'Values stay in this browser tab and are never saved. An empty box leaves its <placeholder> in the block.'));
  }
  return h('div', { class: 'panel guide-fill' },
    h('h3', {}, 'Fill in the guide'),
    h('div', { class: 'guide-fill-grid' },
      field('server', 'Radish address (as the device reaches it)', settings.serverAddress || '192.0.2.10 or radish.example.com'),
      field('secret', 'RADIUS shared secret', 'the secret on this device in Radish', { type: 'password' }),
      tacacs ? field('tacacsKey', 'TACACS+ key', 'the key on this device in Radish', { type: 'password' }) : null),
    h('p', { class: 'muted', style: 'margin:8px 0 0' },
      `Ports: ${PORTS.authPort} (RADIUS), ${PORTS.acctPort} (accounting)${tacacs ? `, ${PORTS.tacacsPort} (TACACS+)` : ''}. Values stay in this browser tab and are never saved. An empty box leaves its <placeholder> in the block.`));
}
