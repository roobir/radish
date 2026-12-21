// The briefing as Markdown, for an agent's context window: a welcome, who the agent is, the house
// rules, then every device and application the policy opens to it, with how to connect.
const list = (items) => items.map((item) => `\`${item}\``).join(', ');

function viaLine(via) {
  const parts = [`${via.access} via ${via.protocol} (result "${via.profile}")`];
  if (via.commands) {
    parts.push(`commands permitted: ${via.commands.permitted.length ? list(via.commands.permitted) : 'none listed'}`);
    if (via.commands.denied.length) parts.push(`denied: ${list(via.commands.denied)}`);
    parts.push(`anything else: ${via.commands.otherwise}`);
  }
  return parts.join('; ');
}

function deviceBlock(device) {
  return [
    `### ${device.name} (${device.type}${device.location ? `, ${device.location}` : ''})`,
    `- Address: ${device.address}`,
    `- Connect: ${device.connect}, as your Radish user name and agent password`,
    ...device.via.map((via) => `- Access: ${viaLine(via)}`),
    `- Read-only commands: ${list(device.readOnlyCommands)}`,
  ].join('\n');
}

function appBlock(app, briefing) {
  return [
    `### ${app.name} (${app.type})`,
    `- URL: ${app.url || 'not registered'}`,
    `- Access: ${app.access}, roles ${app.roles.length ? list(app.roles) : 'none'}`,
    `- Token: \`POST ${briefing.tokenEndpoint}\` with HTTP Basic \`${briefing.agent.username}:<API token>\` and the form body \`grant_type=client_credentials&resource=${app.resource}\`; valid ${app.lifetimeMinutes} minutes, then ask again`,
  ].join('\n');
}

export function briefingMarkdown(briefing) {
  const { agent } = briefing;
  const nothing = 'Nothing is open to you yet. Ask an administrator to add you to a group; `agents-readonly` gives read-only access wherever the policy has an agent rule.';
  return [
    `# Radish briefing for ${agent.username}`,
    '',
    'Welcome. Radish is the access server for this network: network devices check your logins with it (RADIUS / TACACS+), and applications accept tokens it issues (OpenID Connect). What you may reach follows your groups, so this briefing is worked out from the live policy each time you ask.',
    '',
    '## Who you are',
    `- User name: \`${agent.username}\`; device logins use your agent password (not your API token)`,
    `- Groups: ${agent.groups.length ? list(agent.groups) : 'none'}`,
    `- Allowed sources: ${list(agent.allowedSources)}; you are calling from \`${agent.callingFrom}\``,
    `- Account expires: ${agent.expiresAt || 'never'}`,
    '',
    '## House rules',
    '1. Read this briefing before you touch a system. It changes when your groups change.',
    '2. On a read-only system run only commands that read. On a read-write system change nothing a person did not ask for.',
    '3. Before a command that could change something, ask `radish_can_i_access` (MCP) or `POST /api/agent/can-i`.',
    '4. If a device or application refuses you, stop and tell your person. Do not retry, and never try another account.',
    '5. Every login, lookup and token request is logged with your name.',
    '',
    `## Network devices (${briefing.devices.length})`,
    briefing.devices.length ? briefing.devices.map(deviceBlock).join('\n\n') : nothing,
    '',
    `## Applications (${briefing.applications.length})`,
    briefing.applications.length ? briefing.applications.map((app) => appBlock(app, briefing)).join('\n\n') : 'No application accepts agent tokens for you.',
    '',
    `_Generated ${briefing.generatedAt}._`,
  ].join('\n');
}
