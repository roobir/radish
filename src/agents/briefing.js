// The agent briefing: what an internal agent can reach and how, computed on request from the live
// policy. For every enabled device (over RADIUS and TACACS+, where the device has a secret) and
// every application that accepts agent tokens, the policy engine runs in dry run for this agent,
// from the address it called from; only accepted results are listed. Assigning a group therefore
// changes the next briefing with nothing else to do. can() answers one question the same way.
import { describeLibrary } from '../templates/index.js';
import { shapeClient } from '../oidc/clients.js';
import { authorizeCommand } from '../policy/commands.js';
import { hintsFor } from './hints.js';
import { PREFIX } from './readonly-rules.js';

const labels = () => Object.fromEntries(describeLibrary().map((entry) => [entry.key, entry.label]));
// Read-only when an "Agents: …" rule matched (the read-only default) or an admin marked the
// result read-only; anything else may write.
const accessOf = (decision, profile) => (decision.rule.startsWith(PREFIX) || profile?.read_only ? 'read-only' : 'read-write');
const originOf = (uris) => { try { return new URL(uris[0]).origin; } catch { return ''; } };

export function summarizeCommands(commandSet) {
  if (!commandSet) return null;
  const permitted = commandSet.rules.filter((rule) => rule.action === 'permit').map((rule) => `${rule.command}${rule.arguments ? ` ${rule.arguments}` : ''}`);
  const denied = commandSet.rules.filter((rule) => rule.action === 'deny').map((rule) => `${rule.command}${rule.arguments ? ` ${rule.arguments}` : ''}`);
  return { name: commandSet.name, permitted, denied, otherwise: commandSet.default_action };
}

export function createBriefing({ db, engine }) {
  function deviceContext(device, protocol, agent, ip, command = '') {
    const hints = hintsFor(device.vendor);
    return {
      request: { protocol, service: 'device-admin', method: protocol === 'tacacs' ? (command ? 'authorization' : 'ascii') : 'pap' },
      device: { name: device.name, vendor: device.vendor, location: device.location, ip: device.address.split('/')[0] },
      identity: { username: agent.username }, endpoint: {},
      radius: protocol === 'radius' ? { 'Calling-Station-Id': ip, 'Service-Type': 'Administrative-User', ...(hints.radius ?? {}) } : {},
      tacacs: protocol === 'tacacs' ? { service: 'shell', cmd: command, remote_address: ip } : {},
    };
  }

  const appContext = (client, agent, ip) => ({
    request: { protocol: 'oidc', service: 'app-login', method: 'client_credentials' },
    device: { name: client.name, vendor: client.appType, location: '', ip: '' },
    identity: { username: agent.username }, endpoint: {}, radius: {}, tacacs: {}, oidc: { client_id: client.clientId, scope: '', client_ip: ip },
  });

  const protocolsOf = (device) => [device.radius_secret_enc ? 'radius' : null, device.tacacs_key_enc ? 'tacacs' : null].filter(Boolean);
  const decide = (context) => engine.decide(context, { mode: context.request.protocol === 'oidc' ? 'recheck' : 'lookup', dryRun: true });
  const agentApps = () => db.all('SELECT * FROM oidc_clients WHERE enabled = 1 AND accept_agent_tokens = 1 ORDER BY name COLLATE NOCASE').map(shapeClient);

  async function deviceEntry(device, agent, ip, typeLabels) {
    const via = [];
    for (const protocol of protocolsOf(device)) {
      const decision = await decide(deviceContext(device, protocol, agent, ip));
      if (decision.outcome !== 'accept') continue;
      const profile = protocol === 'tacacs' ? decision.shellProfile : decision.radiusProfile;
      via.push({ protocol: protocol === 'tacacs' ? 'TACACS+' : 'RADIUS', profile: decision.profile, access: accessOf(decision, profile), commands: summarizeCommands(decision.commandSet) });
    }
    if (!via.length) return null;
    const hints = hintsFor(device.vendor);
    const range = device.address.includes('/') && !/\/(32|128)$/.test(device.address);
    return {
      name: device.name, type: typeLabels[device.vendor] ?? device.vendor, location: device.location,
      address: range ? `an address in ${device.address} (ask a person which host)` : device.address.split('/')[0],
      access: via.every((entry) => entry.access === 'read-only') ? 'read-only' : 'read-write', via,
      connect: hints.connect, readOnlyCommands: hints.read,
    };
  }

  async function appEntry(client, agent, ip, typeLabels) {
    const decision = await decide(appContext(client, agent, ip));
    if (decision.outcome !== 'accept') return null;
    return {
      name: client.name, type: typeLabels[client.appType] ?? client.appType, url: originOf(client.redirectUris),
      resource: client.clientId, roles: decision.oidcProfile?.roles ?? [], access: accessOf(decision, decision.oidcProfile),
      lifetimeMinutes: client.accessTokenSeconds / 60,
    };
  }

  // issuer: the OIDC issuer the agent should send token requests to.
  async function build(agent, ip, issuer) {
    const typeLabels = labels();
    const devices = [];
    for (const device of db.all('SELECT * FROM devices WHERE enabled = 1 ORDER BY name COLLATE NOCASE')) {
      const entry = await deviceEntry(device, agent, ip, typeLabels);
      if (entry) devices.push(entry);
    }
    const applications = [];
    for (const client of agentApps()) {
      const entry = await appEntry(client, agent, ip, typeLabels);
      if (entry) applications.push(entry);
    }
    return { generatedAt: new Date().toISOString(), agent: { ...agent, callingFrom: ip }, tokenEndpoint: `${issuer}/oidc/token`, devices, applications };
  }

  // One question: may I log in to <device> (and run <command>), or get a token for <application>?
  async function can(agent, ip, { device: deviceName, application, command }) {
    if (application) {
      const row = db.get('SELECT * FROM oidc_clients WHERE enabled = 1 AND accept_agent_tokens = 1 AND (name = ? COLLATE NOCASE OR client_id = ?)', String(application), String(application));
      const entry = row ? await appEntry(shapeClient(row), agent, ip, labels()) : null;
      return entry ? { allowed: true, target: entry.name, access: entry.access, roles: entry.roles, resource: entry.resource } : { allowed: false, target: String(application), reason: 'not an application open to you' };
    }
    const device = db.get('SELECT * FROM devices WHERE enabled = 1 AND name = ? COLLATE NOCASE', String(deviceName ?? ''));
    const entry = device ? await deviceEntry(device, agent, ip, labels()) : null;
    if (!entry) return { allowed: false, target: String(deviceName ?? ''), reason: 'not a device open to you' };
    const line = String(command ?? '').trim();
    if (!line) return { allowed: true, target: entry.name, access: entry.access, via: entry.via.map((v) => v.protocol) };
    if (!device.tacacs_key_enc) {
      return { allowed: true, commandChecked: false, target: entry.name, access: entry.access,
        note: `Radish gives this device a role (${entry.access}), not per-command checks; the device enforces the role. ${entry.access === 'read-only' ? 'Run only commands that read.' : 'Change nothing a person did not ask for.'}` };
    }
    const [word, ...rest] = line.split(/\s+/);
    const decision = await decide(deviceContext(device, 'tacacs', agent, ip, word));
    if (decision.outcome !== 'accept') return { allowed: false, target: entry.name, reason: decision.reason };
    const verdict = authorizeCommand(decision.commandSet, word, rest.join(' '));
    return { allowed: verdict.permit, target: entry.name, access: entry.access, command: line, rule: verdict.rule };
  }

  return { build, can };
}
