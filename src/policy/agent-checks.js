// Extra checks for internal agents (users with kind 'agent'), run by the policy engine after the
// agent is found and before any rule:
//   - browser sign-in to applications is refused: agents use OIDC client credentials;
//   - the request must come from one of the agent's allowed sources (mandatory, fail closed).
// The source is the address of the agent itself, not of the device: RADIUS Calling-Station-Id
// (what network devices send for an SSH/HTTPS admin login), the TACACS+ rem_addr, or the HTTP
// client address for the API and the token endpoint.
import net from 'node:net';
import { cleanIp, contains } from '../devices.js';

export function sourceOf(context) {
  const protocol = context.request?.protocol;
  const raw = protocol === 'radius' ? context.radius?.['Calling-Station-Id']
    : protocol === 'tacacs' ? context.tacacs?.remote_address
      : protocol === 'oidc' ? context.oidc?.client_ip : '';
  return cleanIp(String(raw ?? '').trim());
}

export const sourceAllowed = (sources, ip) => net.isIP(ip) > 0 && (sources ?? []).some((entry) => contains(entry, ip));

// agent: {allowedSources}. Returns null when the agent may continue, else {code, extra}.
export function checkAgent(context, agent, steps) {
  if (context.request.protocol === 'oidc' && context.request.method !== 'client_credentials') {
    return { code: 'AGENT_BROWSER' };
  }
  const ip = sourceOf(context);
  if (!ip) return { code: 'AGENT_SOURCE', extra: 'the request carries no client address' };
  if (!sourceAllowed(agent.allowedSources, ip)) return { code: 'AGENT_SOURCE', extra: `${ip} is not in ${(agent.allowedSources ?? []).join(', ') || 'an empty list'}` };
  steps.push(`Agent source ${ip} is allowed (${agent.allowedSources.find((entry) => contains(entry, ip))})`);
  return null;
}
