// The agent API, for internal agents with their API token (Bearer, or HTTP Basic name:token),
// on the GUI listener and the OIDC listener:
//   GET  /api/agent/whoami     who Radish thinks the caller is
//   GET  /api/agent/briefing   Markdown, or JSON with Accept: application/json
//   POST /api/agent/can-i      {device, command?} or {application}: one dry-run decision
//   POST /mcp                  the same three as MCP tools (mcp.js)
// Every call is written to Live logs (protocol "agent"), so admins see what an agent looked up.
import { briefingMarkdown } from './briefing-text.js';
import { registerMcp } from './mcp.js';

// issuerOf: the OIDC issuer for a request (oidc/index.js), named in the briefing's token lines.
export function registerAgentApi(app, { agentAuth, briefing, logs, version, issuerOf }) {
  const callerOf = (request) => ({ ...agentAuth.fromRequest(request), issuer: issuerOf(request) });
  const note = (agent, ip, kind, outcome, extra = {}) => logs.record({
    protocol: 'agent', kind, outcome, username: agent.username, endpoint: ip, identity_source: 'internal', ...extra,
  });

  // The three operations, shared by REST and MCP.
  const operations = {
    whoami({ agent, ip }) {
      note(agent, ip, 'whoami', 'info');
      return { ...agent, callingFrom: ip };
    },
    async briefing({ agent, ip, issuer }) {
      const result = await briefing.build(agent, ip, issuer);
      note(agent, ip, 'briefing', 'info', { reason: `${result.devices.length} devices, ${result.applications.length} applications open`, detail: { devices: result.devices.map((d) => d.name), applications: result.applications.map((a) => a.name) } });
      return result;
    },
    async can({ agent, ip }, question) {
      const answer = await briefing.can(agent, ip, {
        device: question.device ? String(question.device).slice(0, 128) : undefined,
        application: question.application ? String(question.application).slice(0, 128) : undefined,
        command: question.command ? String(question.command).slice(0, 512) : undefined,
      });
      note(agent, ip, 'check', answer.allowed ? 'pass' : 'fail', { device: answer.target, reason: answer.reason ?? answer.rule ?? answer.note ?? '', detail: { request: question, response: answer } });
      return answer;
    },
  };

  app.get('/api/agent/whoami', ({ request }) => operations.whoami(callerOf(request)));

  app.get('/api/agent/briefing', async ({ request, response }) => {
    const result = await operations.briefing(callerOf(request));
    if (/application\/json/i.test(String(request.headers.accept ?? ''))) return result;
    response.writeHead(200, { 'content-type': 'text/markdown; charset=utf-8', 'cache-control': 'no-store' });
    response.end(briefingMarkdown(result));
    return undefined;
  });

  app.post('/api/agent/can-i', async ({ request, body }) => operations.can(callerOf(request), body ?? {}));

  registerMcp(app, { callerOf, operations, version, render: briefingMarkdown });
}
