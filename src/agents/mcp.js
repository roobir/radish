// The agent MCP endpoint: POST /mcp, Streamable HTTP without sessions, JSON responses only (no
// SSE), which is all three read-only tools need. JSON-RPC 2.0 by hand keeps Radish free of
// runtime dependencies. Authentication is the agent's API token (auth.js); a browser Origin
// that is not Radish's own is refused (DNS rebinding, as the MCP transport spec asks).
import { HttpError, sendJson } from '../web/http.js';
import { sameOrigin } from '../oidc/web.js';

const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const INSTRUCTIONS = 'Radish is the access server for this network. Call radish_briefing before you touch a network device or an application: it lists what you may reach, how to connect and whether you are read-only. Ask radish_can_i_access before a command that could change something. If something refuses you, stop and report it.';

const TOOLS = [
  { name: 'radish_whoami', description: 'Who Radish thinks you are: user name, groups, allowed sources, expiry and the address you are calling from.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false }, annotations: { readOnlyHint: true } },
  { name: 'radish_briefing', description: 'Everything you may reach right now (network devices and applications), how to connect, and whether each is read-only. Worked out from the live policy.',
    inputSchema: { type: 'object', properties: { format: { type: 'string', enum: ['markdown', 'json'], description: 'markdown (default) or json' } }, additionalProperties: false }, annotations: { readOnlyHint: true } },
  { name: 'radish_can_i_access', description: 'Ask before you act: may I log in to this device (and run this command), or get a token for this application?',
    inputSchema: { type: 'object', properties: { device: { type: 'string', description: 'Device name from the briefing' }, command: { type: 'string', description: 'Full command line, e.g. "configure terminal"' }, application: { type: 'string', description: 'Application name or client ID' } }, additionalProperties: false },
    annotations: { readOnlyHint: true } },
];

const result = (id, value) => ({ jsonrpc: '2.0', id, result: value });
const failure = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });
const text = (value) => ({ content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }] });

export function registerMcp(app, { callerOf, operations, version, render }) {
  async function call(caller, name, args = {}) {
    if (name === 'radish_whoami') return text(operations.whoami(caller));
    if (name === 'radish_briefing') { const briefing = await operations.briefing(caller); return text(args.format === 'json' ? briefing : render(briefing)); }
    if (name === 'radish_can_i_access') {
      if (!args.device && !args.application) return { ...text('Name a device or an application.'), isError: true };
      return text(await operations.can(caller, args));
    }
    return null;
  }

  async function handle(caller, message) {
    const { id, method, params = {} } = message ?? {};
    if (message?.jsonrpc !== '2.0' || typeof method !== 'string') return failure(id, -32600, 'not a JSON-RPC 2.0 request');
    if (id === undefined) return null; // a notification (e.g. notifications/initialized): no reply
    if (method === 'initialize') {
      const asked = String(params.protocolVersion ?? '');
      return result(id, { protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0], capabilities: { tools: {} }, serverInfo: { name: 'radish', version }, instructions: INSTRUCTIONS });
    }
    if (method === 'ping') return result(id, {});
    if (method === 'tools/list') return result(id, { tools: TOOLS });
    if (method === 'tools/call') {
      const answer = await call(caller, params.name, params.arguments ?? {});
      return answer ? result(id, answer) : failure(id, -32602, `unknown tool '${params.name}'`);
    }
    return failure(id, -32601, `method '${method}' is not supported`);
  }

  app.post('/mcp', async ({ request, response, body }) => {
    if (!sameOrigin(request)) throw new HttpError(403, 'cross-origin MCP request refused');
    const caller = callerOf(request);
    const batch = Array.isArray(body);
    // A batch runs one message at a time and holds at most 5: each briefing is a policy dry run
    // over every device, so a large parallel batch would only load the event loop.
    if (batch && body.length > 5) throw new HttpError(400, 'a batch holds at most 5 messages');
    const replies = [];
    for (const message of batch ? body : [body]) {
      const reply = await handle(caller, message);
      if (reply) replies.push(reply);
    }
    if (!replies.length) { response.writeHead(202, { 'cache-control': 'no-store' }); response.end(); return undefined; }
    sendJson(response, 200, batch ? replies : replies[0]);
    return undefined;
  });

  // No server-to-client stream and no sessions: GET and DELETE are not offered.
  const notAllowed = ({ response }) => { response.writeHead(405, { allow: 'POST' }); response.end(); return undefined; };
  app.get('/mcp', notAllowed);
  app.delete('/mcp', notAllowed);
}
