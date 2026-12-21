// Read-only by default for agents. For every policy set with a read-only rule (a rule whose name
// says read-only or viewer(s), e.g. "Read-only", "Jenkins viewers"), add "Agents: <that rule>" at the top of the set: it matches
// identity.kind = agent in the group agents-readonly and returns the same read-only results.
// Being at the top, membership of agents-readonly caps an agent at read-only even if it is also
// in an admin group; write access means taking the agent out of agents-readonly on purpose.
// The twin replaces the rule's identity conditions (groups) with kind + agents-readonly and keeps
// the rest (device type, NAS-Identifier, ...). Only enabled rules are copied. The briefing reports
// an "Agents: …" match as read-only; nothing here changes the results themselves.
import { now } from '../db/database.js';

export const AGENT_GROUP = 'agents-readonly';
const READ_ONLY_RULE = /\b(read-only|viewers?)\b/i;
export const PREFIX = 'Agents: ';
const twinName = (rule) => `${PREFIX}${rule.name}`.slice(0, 80);

function agentConditions(conditions) {
  const block = JSON.parse(conditions);
  const items = (block.items ?? []).filter((item) => item.attr !== 'identity.groups' && item.attr !== 'identity.kind');
  return JSON.stringify({ match: 'all', items: [{ attr: 'identity.kind', op: 'equals', value: 'agent' }, { attr: 'identity.groups', op: 'equals', value: AGENT_GROUP }, ...items] });
}

// Returns the number of rules added. setIds: only these policy sets (default: all).
export function addAgentRules(db, setIds = null) {
  db.run("INSERT OR IGNORE INTO identity_groups (name, kind, description) VALUES (?, 'user', ?)", AGENT_GROUP, 'Internal agents limited to read-only access (Identities › Internal agents)');
  const sets = setIds ? setIds.map((id) => ({ id })) : db.all('SELECT id FROM policy_sets');
  let added = 0;
  const t = now();
  for (const set of sets) {
    const rules = db.all('SELECT * FROM policy_rules WHERE policy_set_id = ? ORDER BY position, id', set.id);
    // Only plain read-only rules: a rule with an "any" match cannot be narrowed safely to agents.
    // Names are capped at 80 characters, so two long rules could map to one twin name: keep the first.
    const taken = new Set(rules.map((rule) => rule.name));
    const missing = rules.filter((rule) => rule.enabled && !rule.name.startsWith(PREFIX) && READ_ONLY_RULE.test(rule.name) && JSON.parse(rule.conditions).match !== 'any')
      .filter((rule) => { const name = twinName(rule); if (taken.has(name)) return false; taken.add(name); return true; });
    if (!missing.length) continue;
    // Rules sort by (position, id), so a new rule loses a tie: make room below 1..n first.
    const lowest = Math.min(...rules.map((rule) => rule.position));
    if (lowest <= missing.length) db.run('UPDATE policy_rules SET position = position + ? WHERE policy_set_id = ?', missing.length + 1 - lowest, set.id);
    missing.forEach((rule, index) => {
      db.run(`INSERT INTO policy_rules (policy_set_id, name, position, enabled, conditions, radius_profile_id, shell_profile_id, command_set_id, oidc_profile_id, description, created_at, updated_at)
        VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)`, set.id, twinName(rule), index + 1, agentConditions(rule.conditions), rule.radius_profile_id, rule.shell_profile_id, rule.command_set_id, rule.oidc_profile_id,
      `Internal agents in ${AGENT_GROUP} get the results of '${rule.name}' (its group conditions replaced by agent + ${AGENT_GROUP})`, t, t);
      added += 1;
    });
  }
  return added;
}
