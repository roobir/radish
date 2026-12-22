// Radish console entry: checks the session, shows setup/login when needed, draws the header
// (sections), the section's sub-tabs and routes #/page hashes to page modules.
// Pages export render(container, ctx, pathParts); ctx.query holds ?key=value from the hash.
import { get, post, setCsrf } from './api.js';
import { h, clear, fail } from './dom.js';
import { renderAuth } from './pages/login.js';
import { icon } from './icons.js';

export const SECTIONS = [
  { label: 'Dashboard', pages: [['dashboard', 'Summary']] },
  { label: 'Operations', pages: [['logs', 'Live logs'], ['sessions', 'Live sessions'], ['simulate', 'Policy simulator'], ['audit', 'Audit trail']] },
  { label: 'Policy', pages: [['policy', 'Policy sets'], ['r/radius_profiles', 'Authorization profiles'], ['r/shell_profiles', 'Shell profiles'], ['r/command_sets', 'Command sets'], ['r/oidc_profiles', 'App profiles (OIDC)']] },
  { label: 'Work Centers', pages: [['devicetypes', 'Device types'], ['r/devices', 'Network devices'], ['r/oidc_clients', 'Applications (OIDC)']] },
  { label: 'Identities', pages: [['r/users', 'Internal users'], ['r/agents', 'Internal agents'], ['r/identity_groups', 'Identity groups'], ['r/endpoints', 'Endpoints'], ['r/ldap_sources', 'AD / LDAP']] },
  { label: 'Administration', pages: [['admins', 'Administrators'], ['certificates', 'EAP certificates'], ['settings', 'Settings & backup'], ['account', 'My account'], ['about', 'About']] },
];

const PAGES = {
  dashboard: () => import('./pages/dashboard.js'), logs: () => import('./pages/logs.js'), sessions: () => import('./pages/sessions.js'),
  simulate: () => import('./pages/simulate.js'), policy: () => import('./pages/policy.js'), devicetypes: () => import('./pages/devicetypes.js'),
  r: () => import('./crud.js'), admins: () => import('./pages/admins.js'), certificates: () => import('./pages/certificates.js'),
  settings: () => import('./pages/settings.js'), audit: () => import('./pages/audit.js'), account: () => import('./pages/account.js'),
  about: () => import('./pages/about.js'),
};

const app = document.getElementById('app');
const ctx = { session: null, schema: null, cleanup: null, query: {} };

async function boot() {
  const session = await get('/api/session');
  ctx.session = session;
  setCsrf(session.csrf);
  if (!session.authenticated || session.admin?.mustChange) return renderAuth(app, session, boot);
  ctx.schema = await get('/api/schema');
  renderShell();
  route();
}

function renderShell() {
  const brand = h('a', { class: 'brand', href: '#/dashboard' }, h('img', { src: '/icon.svg', alt: '' }), h('div', {}, h('strong', {}, 'RADISH'), h('small', {}, 'AAA policy server')));
  const sections = h('nav', { class: 'sections', 'aria-label': 'Sections' }, SECTIONS.map((s) => h('a', { href: `#/${s.pages[0][0]}`, 'data-section': s.label }, s.label)));
  const health = h('div', { class: 'health', id: 'health' });
  const user = h('div', { class: 'user-menu' },
    h('a', { href: '#/account', title: 'My account' }, `${ctx.session.admin.username}`),
    h('a', { class: 'ghost icon-link', href: '#/about', 'aria-label': 'About Radish', title: 'About Radish' }, icon('info')),
    h('button', { class: 'ghost', 'aria-label': 'Sign out', title: 'Sign out', onClick: () => post('/api/logout').finally(() => boot()) }, icon('logout')));
  clear(app).className = 'console';
  // Both menu rows stay in view while the page scrolls.
  app.append(h('div', { class: 'masthead' }, h('header', { class: 'topbar' }, brand, sections, h('span', { class: 'spacer' }), health, user),
    h('nav', { class: 'subnav', id: 'subnav', 'aria-label': 'Pages' })), h('main', { id: 'main', tabindex: '-1' }));
  refreshHealth();
}

// Redraws only when RADIUS / TACACS+ state changes: replacing the dots every 30 s restarted
// their pulse (a visible blink), and emptying the box on a failed check made both vanish.
let shownHealth = '';
async function refreshHealth() {
  const box = document.getElementById('health');
  if (!box) return;
  let status;
  try { status = await get('/api/health/summary'); } catch { return; } // keep what is shown; the next check retries
  const state = `${status.radius}/${status.tacacs}`;
  if (state === shownHealth && box.childElementCount) return;
  shownHealth = state;
  const item = (label, ok) => h('span', {}, h('i', { class: `status-dot${ok ? ' live' : ' bad'}` }), label);
  box.replaceChildren(item('RADIUS', status.radius), item('TACACS+', status.tacacs));
}

let shownPage = '';
async function route() {
  if (!ctx.session?.authenticated) return;
  const [hash, query = ''] = (location.hash.replace(/^#\/?/, '') || 'dashboard').split('?');
  const [page, ...rest] = hash.split('/');
  ctx.query = Object.fromEntries(new URLSearchParams(query));
  const key = page === 'r' ? `r/${rest[0]}` : page;
  const section = SECTIONS.find((s) => s.pages.some(([target]) => target === key)) ?? SECTIONS[0];
  for (const link of app.querySelectorAll('.sections a')) link.classList.toggle('active', link.dataset.section === section.label);
  const subnav = document.getElementById('subnav');
  subnav?.replaceChildren(...section.pages.map(([target, label]) => h('a', { href: `#/${target}`, class: target === key ? 'active' : '' }, label)));
  const main = document.getElementById('main');
  if (!main) return;
  // The menu can be used from far down a page: the next page starts at its top.
  if (hash !== shownPage) window.scrollTo(0, 0);
  shownPage = hash;
  ctx.cleanup?.();
  ctx.cleanup = null;
  clear(main);
  try {
    const module = await (PAGES[page] ?? PAGES.dashboard)();
    ctx.cleanup = (await module.render(main, ctx, rest)) ?? null;
  } catch (error) {
    fail(error);
  }
}

window.addEventListener('hashchange', route);
window.addEventListener('radish:signed-out', () => boot());
setInterval(refreshHealth, 30_000);
boot().catch((error) => { clear(app).append(h('p', { class: 'boot' }, `Radish could not start: ${error.message}`)); });
