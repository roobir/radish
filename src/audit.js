// Admin audit trail: who changed what and when, shown on the Audit page and kept with the data.
// Secrets are never written here; callers pass names and summaries only. Each entry also goes
// to `forward` (the syslog forwarder) as kind "audit", so a SIEM sees admin changes as well as
// authentications.
import { now } from './db/database.js';

export function createAudit(db, { forward = () => {} } = {}) {
  return {
    record(admin, action, objectType = '', objectName = '', detail = '') {
      const ts = now();
      const text = typeof detail === 'string' ? detail : JSON.stringify(detail);
      db.run('INSERT INTO audit (ts, admin, action, object_type, object_name, detail) VALUES (?, ?, ?, ?, ?, ?)',
        ts, admin, action, objectType, String(objectName ?? ''), text);
      forward({ ts, protocol: 'admin', kind: 'audit', outcome: 'info', username: admin, reason: [action, objectType, objectName, text].filter(Boolean).join(' ') });
    },
    list({ limit = 200, beforeId } = {}) {
      const capped = Math.min(Number(limit) || 200, 1000);
      return beforeId
        ? db.all('SELECT * FROM audit WHERE id < ? ORDER BY id DESC LIMIT ?', Number(beforeId), capped)
        : db.all('SELECT * FROM audit ORDER BY id DESC LIMIT ?', capped);
    },
    prune(days) {
      db.run('DELETE FROM audit WHERE ts < ?', new Date(Date.now() - days * 86_400_000).toISOString());
    },
  };
}
