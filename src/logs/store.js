// The auth log: every RADIUS and TACACS+ decision, command and accounting record.
// record() writes to SQLite, pushes to live subscribers (the GUI's SSE stream), counts metrics
// and hands the entry to the syslog forwarder. query() serves the Live Logs page.
import { EventEmitter } from 'node:events';

const COLUMNS = ['protocol', 'kind', 'outcome', 'username', 'device', 'device_ip', 'endpoint', 'policy_set', 'rule', 'profile', 'identity_source', 'reason'];

export function createLogStore({ db, forwarders = [] }) {
  const bus = new EventEmitter();
  bus.setMaxListeners(200);
  const counters = new Map();

  function record(entry) {
    const row = { ts: new Date().toISOString(), detail: {}, duration_ms: 0, ...entry };
    for (const column of COLUMNS) row[column] = String(row[column] ?? '').slice(0, 512);
    const result = db.run(
      `INSERT INTO auth_log (ts, ${COLUMNS.join(', ')}, detail, duration_ms) VALUES (?, ${COLUMNS.map(() => '?').join(', ')}, ?, ?)`,
      row.ts, ...COLUMNS.map((column) => row[column]), JSON.stringify(row.detail), Math.round(row.duration_ms));
    const saved = { id: Number(result.lastInsertRowid), ...row };
    const key = `${row.protocol}|${row.kind}|${row.outcome}`;
    counters.set(key, (counters.get(key) ?? 0) + 1);
    bus.emit('entry', saved);
    for (const forward of forwarders) forward(saved);
    return saved;
  }

  function query({ protocol, outcome, kind, search, device, beforeId, since, limit = 100 } = {}) {
    const where = [];
    const params = [];
    if (protocol) { where.push('protocol = ?'); params.push(protocol); }
    if (outcome) { where.push('outcome = ?'); params.push(outcome); }
    if (kind) { where.push('kind = ?'); params.push(kind); }
    if (device) { where.push('device = ?'); params.push(device); }
    if (since) { where.push('ts >= ?'); params.push(since); }
    if (beforeId) { where.push('id < ?'); params.push(Number(beforeId)); }
    if (search) {
      where.push('(username LIKE ? OR endpoint LIKE ? OR device LIKE ? OR reason LIKE ? OR profile LIKE ?)');
      params.push(...Array(5).fill(`%${search}%`));
    }
    const sql = `SELECT * FROM auth_log ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY id DESC LIMIT ?`;
    params.push(Math.min(Math.max(Number(limit) || 100, 1), 1000));
    return db.all(sql, ...params).map((row) => ({ ...row, detail: JSON.parse(row.detail) }));
  }

  function summary(hours = 24) {
    const since = new Date(Date.now() - hours * 3_600_000).toISOString();
    return {
      totals: db.all('SELECT protocol, outcome, COUNT(*) AS count FROM auth_log WHERE ts >= ? AND kind != ? GROUP BY protocol, outcome', since, 'accounting'),
      hourly: db.all("SELECT substr(ts, 1, 13) AS hour, outcome, COUNT(*) AS count FROM auth_log WHERE ts >= ? AND kind != 'accounting' GROUP BY hour, outcome ORDER BY hour", since),
      topFailures: db.all("SELECT reason, COUNT(*) AS count FROM auth_log WHERE ts >= ? AND outcome = 'fail' GROUP BY reason ORDER BY count DESC LIMIT 5", since),
      topUsers: db.all("SELECT username, COUNT(*) AS count FROM auth_log WHERE ts >= ? AND username != '' GROUP BY username ORDER BY count DESC LIMIT 5", since),
    };
  }

  function prune(days) {
    const cutoff = new Date(Date.now() - days * 86_400_000).toISOString();
    return Number(db.run('DELETE FROM auth_log WHERE ts < ?', cutoff).changes);
  }

  return { record, query, summary, prune, subscribe: (fn) => { bus.on('entry', fn); return () => bus.off('entry', fn); }, counters };
}
