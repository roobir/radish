// Operations API: live auth logs (query + server-sent events stream), live RADIUS sessions with
// CoA, the dashboard summary, service status and the admin audit trail.
import { HttpError } from './http.js';
import { ldapWarnings } from '../ldap/warnings.js';

const HEARTBEAT_MS = 25_000;

export function registerOps(app, { requireRole, sessionActive, logs, sessions, audit, supervisor, tacacsStatus, db, startedAt }) {
  app.get('/api/logs', requireRole('readonly'), ({ query }) => ({ items: logs.query(query) }));

  // The stream ends at the first heartbeat after its session expires, signs out or is revoked;
  // the browser's EventSource then reconnects and gets 401 like any other request.
  app.get('/api/logs/stream', requireRole('readonly'), ({ request, response, session }) => {
    response.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-store', 'x-accel-buffering': 'no' });
    response.write('retry: 3000\n\n');
    const unsubscribe = logs.subscribe((entry) => response.write(`data: ${JSON.stringify(entry)}\n\n`));
    const stop = () => { clearInterval(heartbeat); unsubscribe(); };
    const heartbeat = setInterval(() => {
      if (sessionActive(session.tokenHash)) response.write(': keep-alive\n\n');
      else { stop(); response.end(); }
    }, HEARTBEAT_MS);
    request.on('close', stop);
  });

  app.get('/api/logs/export.csv', requireRole('readonly'), ({ query, response }) => {
    const columns = ['ts', 'protocol', 'kind', 'outcome', 'username', 'device', 'device_ip', 'endpoint', 'policy_set', 'rule', 'profile', 'identity_source', 'reason'];
    // Leading = + - @ (and tab or carriage return, OWASP CSV injection) would run as formulas in
    // Excel: prefix them with a quote.
    const cell = (value) => `"${String(value ?? '').replace(/^([=+\-@\t\r])/, "'$1").replaceAll('"', '""')}"`;
    const rows = logs.query({ ...query, limit: 1000 }).map((row) => columns.map((c) => cell(row[c])).join(','));
    response.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="radish-auth-log.csv"', 'cache-control': 'no-store' });
    response.end([columns.join(','), ...rows].join('\n'));
  });

  app.get('/api/sessions', requireRole('readonly'), ({ query }) => ({ items: sessions.list({ active: query.all !== '1' }) }));

  app.post('/api/sessions/coa', requireRole('operator'), async ({ body, admin }) => {
    if (!['reauthenticate', 'disconnect'].includes(body.action)) throw new HttpError(400, 'action must be reauthenticate or disconnect');
    audit.record(admin.username, `coa ${body.action}`, 'session', body.sessionId);
    return sessions.changeOfAuthorization(String(body.sessionId ?? ''), body.action, admin.username);
  });

  app.get('/api/dashboard', requireRole('readonly'), () => ({
    summary: logs.summary(24),
    counts: {
      devices: db.get('SELECT COUNT(*) AS n FROM devices WHERE enabled = 1').n,
      users: db.get("SELECT COUNT(*) AS n FROM users WHERE enabled = 1 AND kind = 'person'").n,
      agents: db.get("SELECT COUNT(*) AS n FROM users WHERE enabled = 1 AND kind = 'agent'").n,
      endpoints: db.get('SELECT COUNT(*) AS n FROM endpoints').n,
      policySets: db.get('SELECT COUNT(*) AS n FROM policy_sets WHERE enabled = 1').n,
      activeSessions: db.get("SELECT COUNT(*) AS n FROM radius_sessions WHERE status = 'active'").n,
    },
    services: { radius: supervisor.status(), tacacs: tacacsStatus(), startedAt },
    warnings: ldapWarnings(db),
  }));

  app.get('/api/status/radiusd', requireRole('readonly'), () => supervisor.status());
  app.get('/api/health/summary', requireRole('readonly'), () => ({ radius: supervisor.status().running, tacacs: tacacsStatus().listening }));
  app.post('/api/status/radiusd/restart', requireRole('admin'), async ({ admin }) => {
    audit.record(admin.username, 'restart', 'service', 'radiusd');
    await supervisor.restart();
    return supervisor.status();
  });

  app.get('/api/audit', requireRole('admin'), ({ query }) => ({ items: audit.list(query) }));
}
