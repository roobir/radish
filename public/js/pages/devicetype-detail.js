// One device type: Guide (steps with the device configuration inline, prerequisites, checks,
// gotchas), Roles (profiles in Radish for this platform + add the built-in roles), Policy (sets
// that apply to it + create the suggested one, devicetype-policy.js) and Device configuration
// (edit the text pasted on the device; {{placeholders}} are filled per device).
import { get, post, put } from '../api.js';
import { h, clear, pageHead, badge, fail, toast } from '../dom.js';
import { editItem, cellValue } from '../crud.js';
import { icon } from '../icons.js';
import { policyView } from './devicetype-policy.js';
import { fillGuide, guideForm, snippetBlock } from './guide-fill.js';
import { promptPanel } from './oidc-prompt-panel.js';
import { blockPart } from '../blocks.js';

const list = (items) => h('ul', {}, (items ?? []).map((text) => h('li', {}, text)));

export async function renderDetail(main, ctx, key) {
  const canWrite = ['admin', 'superadmin'].includes(ctx.session.admin.role);
  const [type, settings, oidcInfo] = await Promise.all([get(`/api/templates/${key}`), get('/api/settings'), get('/api/oidc/info')]);
  settings.oidcIssuer = oidcInfo.issuer;
  const config = () => Object.fromEntries(['radius', 'tacacs', 'oidc'].map((part) => [part, type.config.custom[part] || type.config.builtin[part] || '']));
  const body = h('div', {});
  const tabs = h('div', { class: 'tabs', role: 'tablist' });
  const reload = () => renderDetail(clear(main), ctx, key);

  // Steps with their paste blocks (or the part of one a step names with until/from); the form
  // above refills the blocks as the person types.
  const stepBlock = (step) => (step.code ? blockPart(config()[step.code], step) : '');
  const guide = () => {
    const steps = h('ol', { class: 'walk' });
    const drawSteps = () => steps.replaceChildren(...(type.guide?.steps ?? []).map((step) => h('li', {}, h('h2', {}, step.title), h('p', {}, step.text),
      stepBlock(step) ? snippetBlock(fillGuide(stepBlock(step), settings)) : null)));
    drawSteps();
    const prompt = key === 'generic-oidc' ? promptPanel(settings) : null;
    const redraw = () => { drawSteps(); prompt?.refresh(); };
    const usesTacacs = (type.guide?.steps ?? []).some((step) => step.code === 'tacacs' && config().tacacs.includes('{{tacacsKey}}'));
    const usesBlocks = (type.guide?.steps ?? []).some((step) => step.code && config()[step.code]);
    return h('div', { class: 'guide' }, h('div', {}, usesBlocks ? guideForm(settings, { tacacs: usesTacacs, app: type.isApp, onChange: redraw }) : null, steps, prompt?.element ?? null), aside());
  };
  const aside = () => h('aside', {},
      h('div', { class: 'panel' }, h('h3', {}, 'Before you start'), list(type.guide?.prerequisites)),
      h('div', { class: 'panel' }, h('h3', {}, 'Check it works'), list(type.guide?.verify)),
      type.guide?.gotchas?.length ? h('div', { class: 'panel' }, h('h3', {}, 'Watch out for'), list(type.guide.gotchas)) : null);

  const roles = () => {
    const rows = [...type.radiusProfiles.map((p) => ({ ...p, kind: 'RADIUS', resource: 'radius_profiles' })), ...type.shellProfiles.map((p) => ({ ...p, kind: 'TACACS+', resource: 'shell_profiles' })),
      ...type.oidcProfiles.map((p) => ({ ...p, kind: 'OIDC', resource: 'oidc_profiles' }))];
    const open = async (row) => editItem(row.resource, ctx.schema, (await get(`/api/r/${row.resource}/${row.id}`)), reload, { canWrite });
    return h('div', { class: 'stack' },
      h('div', { class: 'row' }, h('p', { class: 'muted', style: 'margin:0;flex:1' }, 'Profiles in Radish for this platform. Edit one to change what a role sends (for example another F5 role number); policy rules point at these.'),
        canWrite ? h('button', { class: 'accent', onClick: async () => {
          try { const r = await post(`/api/templates/${key}/apply`); toast(r.created.length ? `Added ${r.created.length} role profile(s)` : 'All built-in roles are already in Radish', 'ok'); reload(); } catch (error) { fail(error); }
        } }, icon('plus'), 'Add built-in roles') : null),
      h('div', { class: 'panel flush table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, ['Profile', 'Type', 'Access', 'Sends'].map((c) => h('th', {}, c)))),
        h('tbody', {}, rows.length ? rows.map((row) => h('tr', { class: 'clickable', tabindex: '0', onClick: () => open(row).catch(fail) },
          h('td', {}, h('b', {}, row.name)), h('td', {}, row.kind), h('td', {}, cellValue({ name: 'decision' }, row.decision)),
          h('td', { class: 'mono muted' }, row.roles ? `roles: ${row.roles.join(', ') || 'none'}` : row.attributes ? row.attributes.map((a) => `${a.name}=${a.value}`).join('  ') || 'accept only' : `priv ${row.default_priv}-${row.max_priv}`)))
          : h('tr', {}, h('td', { colspan: 4, class: 'empty' }, 'No profiles for this platform yet. Use "Add built-in roles".'))))));
  };

  const configuration = () => {
    if (type.isApp) return appConfiguration();
    const radius = h('textarea', { id: 'cfg-radius', rows: 14, value: config().radius, disabled: !canWrite });
    const tacacs = h('textarea', { id: 'cfg-tacacs', rows: 10, value: config().tacacs, disabled: !canWrite });
    const hasTacacs = Boolean(config().tacacs.trim()) || type.protocols.some((p) => p.startsWith('TACACS'));
    const save = async (values) => {
      try { await put(`/api/templates/${key}/config`, values); toast(values.radius || values.tacacs ? 'Configuration saved' : 'Back to the built-in configuration', 'ok'); reload(); } catch (error) { fail(error); }
    };
    return h('div', { class: 'stack' },
      h('p', { class: 'muted', style: 'margin:0' }, 'What Network devices › Configuration shows for this platform. Placeholders are filled per device: {{server}}, {{authPort}}, {{acctPort}}, {{tacacsPort}}, {{secret}}, {{tacacsKey}}.'),
      h('div', {}, h('label', { for: 'cfg-radius' }, 'RADIUS'), radius), hasTacacs ? h('div', {}, h('label', { for: 'cfg-tacacs' }, 'TACACS+'), tacacs) : null,
      canWrite ? h('div', { class: 'row' }, h('button', { class: 'primary', onClick: () => save({ radius: radius.value, tacacs: tacacs.value }) }, 'Save configuration'),
        type.config.custom.radius || type.config.custom.tacacs ? h('button', { onClick: () => save({ radius: '', tacacs: '' }) }, 'Reset to built-in') : null) : null);
  };

  const appConfiguration = () => {
    const oidc = h('textarea', { id: 'cfg-oidc', rows: 18, value: config().oidc, disabled: !canWrite });
    const save = async (text) => {
      try { await put(`/api/templates/${key}/config`, { oidc: text }); toast(text ? 'Configuration saved' : 'Back to the built-in configuration', 'ok'); reload(); } catch (error) { fail(error); }
    };
    return h('div', { class: 'stack' },
      h('p', { class: 'muted', style: 'margin:0' }, 'What the Guide shows for this application. Placeholders are filled in the browser by the guide form: {{issuer}}, {{clientId}}, {{clientSecret}}, {{appUrl}}.'),
      h('div', {}, h('label', { for: 'cfg-oidc' }, 'Application configuration'), oidc),
      canWrite ? h('div', { class: 'row' }, h('button', { class: 'primary', onClick: () => save(oidc.value) }, 'Save configuration'),
        type.config.custom.oidc ? h('button', { onClick: () => save('') }, 'Reset to built-in') : null) : null);
  };

  const views = { Guide: guide, Roles: roles, Policy: () => policyView(type, key, () => renderDetail(clear(main), { ...ctx, query: { tab: 'Policy' } }, key), canWrite), [type.isApp ? 'App configuration' : 'Device configuration']: configuration };
  const show = (name) => {
    for (const button of tabs.children) button.classList.toggle('active', button.textContent === name);
    clear(body).append(views[name]());
  };
  tabs.append(...Object.keys(views).map((name) => h('button', { role: 'tab', onClick: () => show(name) }, name)));
  main.append(
    h('p', { style: 'margin:0 0 8px' }, h('a', { href: '#/devicetypes' }, 'Device types'), h('span', { class: 'muted' }, ` / ${type.category}`)),
    pageHead(type.label, type.guide?.summary ?? type.notes,
      type.isApp ? h('a', { href: `#/r/oidc_clients?q=${key}` }, h('button', {}, `${type.devices} application${type.devices === 1 ? '' : 's'}`))
        : h('a', { href: `#/r/devices?vendor=${key}` }, h('button', {}, `${type.devices} device${type.devices === 1 ? '' : 's'}`)),
      Object.values(type.config.custom).some(Boolean) ? badge('Custom config', 'radish') : null),
    tabs, body);
  show(ctx.query.tab ?? 'Guide');
}
