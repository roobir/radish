// Prometheus metrics at /metrics for the observability stack (VictoriaMetrics + Grafana).
// Off unless RADISH_METRICS_TOKEN is set; scrapers send it as a bearer token.
import { safeEqual } from '../lib/secrets.js';
import { HttpError } from './http.js';

export function registerMetrics(app, { token, logs, supervisor, syslog, db }) {
  app.get('/metrics', ({ request, response }) => {
    if (!token) throw new HttpError(404, 'metrics are disabled (set RADISH_METRICS_TOKEN)');
    if (!safeEqual(request.headers.authorization ?? '', `Bearer ${token}`)) throw new HttpError(401, 'bad metrics token');
    const lines = ['# HELP radish_auth_total Auth log entries since start, by protocol, kind and outcome.', '# TYPE radish_auth_total counter'];
    for (const [key, count] of logs.counters) {
      const [protocol, kind, outcome] = key.split('|');
      lines.push(`radish_auth_total{protocol="${protocol}",kind="${kind}",outcome="${outcome}"} ${count}`);
    }
    const radius = supervisor.status();
    const syslogStats = syslog.stats();
    lines.push('# TYPE radish_radiusd_up gauge', `radish_radiusd_up ${radius.running ? 1 : 0}`,
      '# TYPE radish_radiusd_restarts_total counter', `radish_radiusd_restarts_total ${radius.restarts}`,
      '# TYPE radish_active_sessions gauge', `radish_active_sessions ${db.get("SELECT COUNT(*) AS n FROM radius_sessions WHERE status = 'active'").n}`,
      '# TYPE radish_syslog_sent_total counter', `radish_syslog_sent_total ${syslogStats.sent}`,
      '# TYPE radish_syslog_failed_total counter', `radish_syslog_failed_total ${syslogStats.failed}`);
    response.writeHead(200, { 'content-type': 'text/plain; version=0.0.4' });
    response.end(`${lines.join('\n')}\n`);
  });

  app.get('/healthz', () => ({ ok: true }));
}
