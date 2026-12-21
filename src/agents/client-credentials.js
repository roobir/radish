// OIDC client credentials for internal agents (RFC 6749 4.4, resource indicator RFC 8707):
//   POST /oidc/token  Authorization: Basic <agent name>:<agent API token>
//   grant_type=client_credentials&resource=<client ID of the target application>
// The agent is checked (token, enabled, not expired, allowed source), then the policy runs as
// for a person signing in to that application, with request.method client_credentials and
// identity.kind agent. Accept gives a short access token (JWT, typ at+jwt) for that one
// application: no refresh token, no ID token. Only applications with "Accept agent tokens" on.
import { OAuthError } from '../oidc/clients.js';
import { randomToken } from '../lib/secrets.js';

export function createAgentGrant({ agentAuth, clients, engine, logs, keys }) {
  async function issue(request, body, issuer) {
    const caller = agentAuth.fromBasic(request);
    if (!caller) throw new OAuthError('invalid_client', 'client_credentials is for internal agents: send HTTP Basic <agent name>:<agent API token>', 401);
    if (caller.error) throw new OAuthError('invalid_client', caller.error, caller.status);
    if (body.client_id !== undefined || body.client_secret !== undefined) throw new OAuthError('invalid_request', 'use one client authentication method, not two');
    const { agent, ip } = caller;
    const client = clients.byClientId(body.resource);
    if (!client || !client.enabled || !client.acceptAgentTokens) throw new OAuthError('invalid_target', 'resource must be the client ID of an application that accepts agent tokens');

    const started = Date.now();
    const context = {
      request: { protocol: 'oidc', service: 'app-login', method: 'client_credentials' },
      device: { name: client.name, vendor: client.appType, location: '', ip: '' },
      identity: { username: agent.username }, endpoint: {}, radius: {}, tacacs: {}, oidc: { client_id: client.clientId, scope: '', client_ip: ip },
    };
    const decision = await engine.decide(context, { mode: 'recheck' });
    const accepted = decision.outcome === 'accept';
    const roles = accepted ? decision.oidcProfile?.roles ?? [] : [];
    logs.record({
      protocol: 'oidc', kind: 'client_credentials', outcome: accepted ? 'pass' : 'fail', username: agent.username, device: client.name, endpoint: ip,
      policy_set: decision.policySet, rule: decision.rule, profile: decision.profile ?? '', identity_source: decision.identitySource, reason: decision.reason ?? '',
      duration_ms: Date.now() - started, detail: { method: 'client_credentials', agent: true, steps: decision.steps, request: { resource: client.clientId }, response: accepted ? { roles } : {} },
    });
    if (!accepted) throw new OAuthError('invalid_grant', `access refused: ${decision.reason}`);

    const iat = Math.floor(Date.now() / 1000);
    const accessToken = keys.sign({ typ: 'at+jwt' }, {
      iss: issuer, sub: agent.uuid, aud: client.clientId, client_id: agent.username, azp: agent.username, preferred_username: agent.username,
      agent: true, roles, scope: '', iat, exp: iat + client.accessTokenSeconds, jti: randomToken(12),
    });
    return { access_token: accessToken, token_type: 'Bearer', expires_in: client.accessTokenSeconds };
  }

  return { issue };
}
