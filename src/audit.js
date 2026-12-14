// Admin audit trail: who changed what and when, shown on the Audit page and kept with the data.
// Secrets are never written here; callers pass names and summaries only.
import { now } from './db/database.js';

export function createAudit(db) {
  return {
    record(admin, action, objectType = '', objectName = '', detail = '') {
      db.run('INSERT INTO audit (ts, admin, action, object_type, object_name, detail) VALUES (?, ?, ?, ?, ?, ?)',
        now(), admin, action, objectType, String(objectName ?? ''), typeof detail === 'string' ? detail : JSON.stringify(detail));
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
