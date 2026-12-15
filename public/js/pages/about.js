// Administration › About: what Radish is, who built it, where the source lives and the licence,
// plus the running version (GET /api/about). Same content as labber-pve's Settings › About.
import { get } from '../api.js';
import { h, pageHead } from '../dom.js';

const SOURCE = 'https://github.com/roobir/radish';

export async function render(main) {
  const about = await get('/api/about').catch(() => ({}));
  const started = about.startedAt ? new Date(about.startedAt).toLocaleString() : 'unknown';
  main.append(pageHead('About', 'Radish AAA policy server'),
    h('div', { class: 'grid cols-2' },
      h('div', { class: 'panel' },
        h('h3', {}, 'Radish'),
        h('p', {}, 'AAA policy server: RADIUS (FreeRADIUS 3.2) and TACACS+ for device administration and network access, with live authentication logs.'),
        h('p', {}, 'Built by Nico Fouché.'),
        h('p', {}, 'Source: ', h('a', { href: SOURCE, target: '_blank', rel: 'noopener noreferrer' }, 'github.com/roobir/radish')),
        h('p', { class: 'help' }, 'Released under the MIT License.')),
      h('div', { class: 'panel' },
        h('h3', {}, 'This server'),
        h('p', {}, 'Version: ', h('strong', {}, about.version ?? 'unknown')),
        h('p', {}, `Running since: ${started}`))));
}
