// Device types › Other OIDC application › Guide: "Let Claude build or fix it". Two choices (build
// or fix, public client or with a secret) pick the text from oidc-prompt.js; the issuer, client
// ID and application URL come from the form above it. The client secret is never filled in.
import { h } from '../dom.js';
import { oidcPrompt } from '../oidc-prompt.js';
import { fillGuide, guideField, snippetBlock } from './guide-fill.js';

const CHOICES = {
  task: ['What to do', [['build', 'Add sign-in to an application'], ['fix', 'Fix a sign-in that does not work']]],
  client: ['Client type in Radish', [['public', 'Public client (no secret)'], ['confidential', 'With a client secret']]],
};
const chosen = { task: 'build', client: 'public' }; // kept while the tab is open, like the form's values

// Returns { element, refresh }; the guide calls refresh when its form changes.
export function promptPanel(settings) {
  const block = h('div', { class: 'prompt-block' });
  const refresh = () => block.replaceChildren(snippetBlock(fillGuide(oidcPrompt(chosen), settings)));
  const choice = (key) => {
    const [label, options] = CHOICES[key];
    const select = h('select', { id: `op-${key}` }, options.map(([value, text]) => h('option', { value, selected: chosen[key] === value }, text)));
    select.addEventListener('change', () => { chosen[key] = select.value; refresh(); });
    return h('div', {}, h('label', { for: `op-${key}` }, label), select);
  };
  refresh();
  const element = h('section', { class: 'panel oidc-prompt', id: 'claude-prompt', 'aria-label': 'Prompt for Claude' },
    h('h2', {}, 'Let Claude build or fix it'),
    h('p', { class: 'muted' }, 'For an application you have the code of: open it in Claude Code (or another coding assistant) and paste this prompt. Fill in the form above first. The client secret is never put in the prompt.'),
    h('div', { class: 'guide-fill-grid' }, choice('task'), choice('client'), guideField('role', 'Role the application asks for', 'app-admin', refresh)),
    block);
  return { element, refresh };
}
