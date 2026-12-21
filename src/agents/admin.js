// Agent administration (Identities › Internal agents). The list and the edit form are the generic
// resource API (resource "agents" in web/resources.js); creating one goes through crud.js, which
// calls issueAgentCredentials. The routes here are what the generic API cannot do:
//   POST /api/agents/:id/rotate         {credential: password | token}: a new one, shown once
//   GET  /api/agents/:id/briefing       what the agent would see now (Markdown)
//   POST /api/agents/readonly-rules     add "Agents: Read-only" rules to existing policy sets
import { HttpError } from '../web/http.js';
import { hashPassword } from '../lib/passwords.js';
import { now } from '../db/database.js';
import { generatePassword, generateToken, hashToken } from './credentials.js';
import { shapeAgent } from './auth.js';
import { briefingMarkdown } from './briefing-text.js';
import { addAgentRules } from './readonly-rules.js';

const setPassword = (db, id, password) => db.run('UPDATE users SET password_hash = ?, nt_hash_enc = NULL, allow_peap = 0, failed_count = 0, locked_until = NULL, updated_at = ? WHERE id = ?', hashPassword(password), now(), id);
const setToken = (db, id, token) => db.run('UPDATE users SET api_token_hash = ?, api_token_created_at = ?, updated_at = ? WHERE id = ?', hashToken(token), now(), now(), id);

// Both credentials for a new agent. Returns them in clear text, once.
export function issueAgentCredentials(db, id) {
  const password = generatePassword();
  const token = generateToken();
  setPassword(db, id, password);
  setToken(db, id, token);
  return { password, token };
}

export function registerAgentAdmin(app, { db, requireRole, audit, briefing, issuerOf }) {
  const agentRow = (id) => {
    const row = db.get("SELECT * FROM users WHERE id = ? AND kind = 'agent'", Number(id));
    if (!row) throw new HttpError(404, `internal agent ${id} not found`);
    return row;
  };

  app.post('/api/agents/:id/rotate', requireRole('admin'), ({ params, body, admin }) => {
    const row = agentRow(params.id);
    if (body.credential === 'password') {
      const password = generatePassword();
      setPassword(db, row.id, password);
      audit.record(admin.username, 'rotate agent password', 'agents', row.username);
      return { username: row.username, password };
    }
    if (body.credential === 'token') {
      const token = generateToken();
      setToken(db, row.id, token);
      audit.record(admin.username, 'rotate agent token', 'agents', row.username);
      return { username: row.username, token };
    }
    throw new HttpError(400, 'credential must be password or token');
  });

  // The briefing as the agent would get it from its first allowed source (a CIDR stands for its
  // first address), with the issuer this request reached Radish on.
  app.get('/api/agents/:id/briefing', requireRole('readonly'), async ({ params, request }) => {
    const agent = shapeAgent(agentRow(params.id));
    if (!agent.allowedSources.length) throw new HttpError(400, `${agent.username} has no allowed sources, so every request would be refused: add one first`);
    const ip = String(agent.allowedSources[0]).split('/')[0];
    const result = await briefing.build(agent, ip, issuerOf(request));
    return { markdown: briefingMarkdown(result), devices: result.devices.length, applications: result.applications.length, assumedSource: ip };
  });

  app.post('/api/agents/readonly-rules', requireRole('admin'), ({ admin }) => {
    const added = db.transaction(() => addAgentRules(db));
    audit.record(admin.username, 'add agent read-only rules', 'policy', 'all policy sets', `${added} rules`);
    return { added };
  });
}
