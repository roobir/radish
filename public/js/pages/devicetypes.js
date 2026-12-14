// Work Centers › Device types: the onboarding catalogue. The list groups platforms by category;
// #/devicetypes/<key> opens one platform (guide, roles, editable device configuration).
import { get } from '../api.js';
import { h, pageHead, badge } from '../dom.js';
import { renderDetail } from './devicetype-detail.js';

export async function render(main, ctx, [key]) {
  if (key) return renderDetail(main, ctx, key);
  const { items } = await get('/api/templates');
  const categories = [...new Set(items.map((t) => t.category))];
  main.append(pageHead('Device types', 'Pick the platform you are onboarding: each has a step-by-step guide, ready-made roles and the configuration to paste on the device.'));
  for (const category of categories) {
    main.append(h('div', { class: 'category' }, category), h('div', { class: 'grid cards' }, items.filter((t) => t.category === category).map((t) => h('a', { class: 'type-card', href: `#/devicetypes/${t.key}` },
      h('h2', {}, t.label),
      h('p', {}, t.guide?.summary ?? t.notes),
      h('div', { class: 'meta' }, t.protocols.map((p) => h('span', { class: 'chip' }, p)),
        t.deviceCount ? badge(`${t.deviceCount} device${t.deviceCount === 1 ? '' : 's'}`, 'pass') : null,
        t.customized ? badge('Custom config', 'radish') : null)))));
  }
}
