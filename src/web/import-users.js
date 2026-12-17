// Internal users in a JSON configuration import, merged by user name. Passwords never travel in
// an export, so a new user arrives disabled without one. The uuid is the user's stable identity:
// an existing user always keeps theirs; a new user keeps the exported one when it is free, so a
// person moved from the lab to production stays the same person.

export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// Runs inside the import transaction. Returns {count, newUuids} where newUuids counts new users
// whose exported uuid was already taken here and who therefore got a fresh one.
export function importUsers(db, users, stamp) {
  let newUuids = 0;
  for (const user of users ?? []) {
    const existing = db.get('SELECT id FROM users WHERE username = ?', user.username);
    const groups = JSON.stringify(user.groups ?? []);
    const peap = user.allow_peap ? 1 : 0;
    if (existing) {
      // email/display_name stay as they are when an older export does not carry them; the NT
      // hash goes when PEAP is switched off, as it does in the GUI.
      db.run(`UPDATE users SET groups = ?, allow_peap = ?, nt_hash_enc = CASE WHEN ? = 0 THEN NULL ELSE nt_hash_enc END,
        description = ?, enabled = ?, expires_at = ?, email = COALESCE(?, email), display_name = COALESCE(?, display_name), updated_at = ? WHERE id = ?`,
      groups, peap, peap, user.description ?? '', user.enabled ? 1 : 0, user.expires_at ?? null, user.email ?? null, user.display_name ?? null, stamp, existing.id);
      continue;
    }
    const wanted = UUID_PATTERN.test(String(user.uuid ?? '')) ? user.uuid : null;
    const taken = wanted && db.get('SELECT 1 AS one FROM users WHERE uuid = ?', wanted);
    if (taken) newUuids += 1;
    // uuid NULL = the users_uuid_on_insert trigger assigns a new one.
    db.run(`INSERT INTO users (username, uuid, email, display_name, groups, allow_peap, description, enabled, expires_at, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
    user.username, taken ? null : wanted, user.email ?? '', user.display_name ?? '', groups, peap, user.description ?? '', user.expires_at ?? null, stamp, stamp);
  }
  return { count: (users ?? []).length, newUuids };
}
