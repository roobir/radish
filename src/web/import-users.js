// Internal users in a JSON configuration import, merged by user name. Passwords never travel in
// an export, so a new user arrives disabled without one. The uuid is the user's stable identity:
// an existing user always keeps theirs; a new user keeps the exported one when it is free, so a
// person moved from the lab to production stays the same person.

import { validAddress } from '../devices.js';

export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Internal agents (0.2.5) travel with their kind and allowed sources; never with credentials.
const kindOf = (user) => (user.kind === 'agent' ? 'agent' : 'person');
const sourcesOf = (user) => JSON.stringify((Array.isArray(user.allowed_sources) ? user.allowed_sources : []).filter((item) => typeof item === 'string' && validAddress(item)).slice(0, 20));
// An agent without allowed sources is refused everywhere; never let an import empty a working list.

// Runs inside the import transaction. Returns {count, newUuids, skipped}: count = rows applied,
// newUuids = new users whose exported uuid was taken here (they got a fresh one), skipped = names
// that are a person here and an agent in the file, or the other way round (left as they are).
export function importUsers(db, users, stamp) {
  let newUuids = 0;
  const skipped = [];
  for (const user of users ?? []) {
    const existing = db.get('SELECT id, kind FROM users WHERE username = ?', user.username);
    // A person and an agent with the same name are different identities: keep the local one.
    if (existing && existing.kind !== kindOf(user)) { skipped.push(user.username); continue; }
    const groups = JSON.stringify(user.groups ?? []);
    const peap = user.allow_peap ? 1 : 0;
    if (existing) {
      // email/display_name stay as they are when an older export does not carry them; the NT
      // hash goes when PEAP is switched off, as it does in the GUI.
      db.run(`UPDATE users SET groups = ?, allow_peap = CASE WHEN kind = 'agent' THEN 0 ELSE ? END, nt_hash_enc = CASE WHEN ? = 0 THEN NULL ELSE nt_hash_enc END,
        description = ?, enabled = ?, expires_at = ?, email = COALESCE(?, email), display_name = COALESCE(?, display_name),
        allowed_sources = CASE WHEN kind = 'agent' AND ? != '[]' THEN ? ELSE allowed_sources END, updated_at = ? WHERE id = ?`,
      groups, peap, peap, user.description ?? '', user.enabled ? 1 : 0, user.expires_at ?? null, user.email ?? null, user.display_name ?? null, sourcesOf(user), sourcesOf(user), stamp, existing.id);
      continue;
    }
    const wanted = UUID_PATTERN.test(String(user.uuid ?? '')) ? user.uuid : null;
    const taken = wanted && db.get('SELECT 1 AS one FROM users WHERE uuid = ?', wanted);
    if (taken) newUuids += 1;
    // uuid NULL = the users_uuid_on_insert trigger assigns a new one.
    db.run(`INSERT INTO users (username, uuid, email, display_name, groups, allow_peap, description, enabled, expires_at, kind, allowed_sources, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
    user.username, taken ? null : wanted, user.email ?? '', user.display_name ?? '', groups, kindOf(user) === 'agent' ? 0 : peap, user.description ?? '', user.expires_at ?? null, kindOf(user), sourcesOf(user), stamp, stamp);
  }
  return { count: (users ?? []).length - skipped.length, newUuids, skipped };
}
