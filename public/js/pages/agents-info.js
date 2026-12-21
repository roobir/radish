// Identities › Internal agents: the panel above the list (what agents are, how they connect, and
// "Add read-only agent rules" for policy sets made before 0.2.5), the dialog that shows a new
// agent's password and API token exactly once, and the per-row actions (briefing, rotate).
import { get, post } from '../api.js';
import { h, modal, toast, fail, confirmAction } from '../dom.js';
import { snippetBlock } from './guide-fill.js';

// The published address agents use: the OIDC issuer (the OIDC-only listener), else this page's.
let base = window.location.origin;

// Comments on their own lines: docker --env-file would read a trailing comment as part of the value.
const setupText = (username, credentials) => [
  '# Environment for the agent (keep these out of git and logs)',
  `RADISH_AGENT_USER=${username}`,
  ...(credentials.password ? ['# SSH / HTTPS logins to network devices', `RADISH_AGENT_PASSWORD=${credentials.password}`] : []),
  ...(credentials.token ? ['# Briefing, MCP and OIDC client credentials', `RADISH_AGENT_TOKEN=${credentials.token}`] : []),
].join('\n');

const mcpText = () => JSON.stringify({ mcpServers: { radish: { type: 'http', url: `${base}/mcp`, headers: { Authorization: 'Bearer ${RADISH_AGENT_TOKEN}' } } } }, null, 2);

export function showCredentials(agent, credentials, onDone) {
  const close = modal(`${agent.username}: credentials`, h('div', { class: 'stack' },
    h('p', { style: 'margin:0' }, 'Copy them now into the agent\'s secret store. Radish keeps only hashes and cannot show them again; Rotate makes new ones and the old ones stop working at once.'),
    credentials.password ? h('div', {}, h('label', {}, 'Device password (RADIUS / TACACS+ logins)'), snippetBlock(credentials.password)) : null,
    credentials.token ? h('div', {}, h('label', {}, 'API token (briefing, MCP, client credentials)'), snippetBlock(credentials.token)) : null,
    h('div', {}, h('label', {}, 'Environment'), snippetBlock(setupText(agent.username, credentials))),
    credentials.token ? h('div', {}, h('label', {}, 'MCP server (.mcp.json; the token comes from the environment)'), snippetBlock(mcpText())) : null),
  { footer: [h('span', { class: 'spacer' }), h('button', { class: 'primary', onClick: () => close() }, 'I have copied them')], onClose: () => onDone?.() });
}

async function rotate(agent, credential) {
  const what = credential === 'password' ? 'device password' : 'API token';
  if (!(await confirmAction(`Make a new ${what} for ${agent.username}? The current one stops working at once.`, { action: 'Rotate', danger: true }))) return;
  try {
    const result = await post(`/api/agents/${agent.id}/rotate`, { credential });
    showCredentials(agent, result);
  } catch (error) { fail(error); }
}

async function briefing(agent) {
  let result;
  try { result = await get(`/api/agents/${agent.id}/briefing`); } catch (error) { fail(error); return; }
  const close = modal(`${agent.username}: briefing`, h('div', { class: 'stack' },
    h('p', { class: 'muted', style: 'margin:0' }, `What the agent gets now, calling from ${result.assumedSource}: ${result.devices} devices and ${result.applications} applications open to it.`),
    h('pre', { class: 'snippet', style: 'max-height:60vh;overflow:auto;white-space:pre-wrap' }, result.markdown)),
  { footer: [h('span', { class: 'spacer' }), h('button', { onClick: () => close() }, 'Close')] });
}

export const agentActions = (agent, canWrite) => [
  h('button', { class: 'small', onClick: () => briefing(agent) }, 'Briefing'),
  canWrite ? h('button', { class: 'small', onClick: () => rotate(agent, 'password') }, 'New password') : null,
  canWrite ? h('button', { class: 'small', onClick: () => rotate(agent, 'token') }, 'New token') : null,
];

export async function agentsPanel(canWrite) {
  try { base = (await get('/api/oidc/info')).issuer || base; } catch { /* keep this page's address */ }
  const addRules = async () => {
    try {
      const { added } = await post('/api/agents/readonly-rules');
      toast(added ? `${added} agent rule${added === 1 ? '' : 's'} added at the top of the policy sets` : 'No rule added: every enabled read-only rule (a name with "read-only" or "viewer") already has its agent rule, or there is none', 'ok', 9000);
    } catch (error) { fail(error); }
  };
  return h('div', { class: 'panel stack' },
    h('h3', { style: 'margin:0' }, 'How agents work'),
    h('dl', { class: 'kv' },
      h('dt', {}, 'Devices'), h('dd', {}, 'Log in as the agent name with its device password; the device asks Radish as for any person.'),
      h('dt', {}, 'Briefing'), h('dd', { class: 'mono' }, `GET ${base}/api/agent/briefing  ·  MCP ${base}/mcp`),
      h('dt', {}, 'Applications'), h('dd', {}, 'OIDC client credentials, only for applications with "Accept agent tokens" on.'),
      h('dt', {}, 'Read-only'), h('dd', {}, 'Agents in agents-readonly match the "Agents: …" rules at the top of each policy set: the same results as the set\'s read-only rule. Take an agent out of that group, on purpose, to give it more.'),
      h('dt', {}, 'Source lock'), h('dd', {}, 'Every request must come from the agent\'s allowed sources. Device logins without a client address (Calling-Station-Id, TACACS+ rem_addr) are refused.')),
    canWrite ? h('div', { class: 'row' }, h('button', { class: 'small', onClick: addRules }, 'Add read-only agent rules to existing policy sets')) : null);
}
