# Radish 0.2.5

**Internal agents**: automation agents get their own identity, read-only by default, locked to
their source addresses, and a briefing that tells them what they may reach and how. Nothing changes
for existing users, devices or applications; upgrading from 0.2.1 needs no configuration change
(new columns are added on start). Details: [agents.md](agents.md).

## New

| What | Where |
|---|---|
| Internal agents with a generated device password and API token, shown once and rotatable | *Identities › Internal agents* |
| Mandatory source lock: RADIUS `Calling-Station-Id`, TACACS+ `rem_addr`, HTTP client address; fails closed | policy engine (steps in Live logs) |
| Agents refused at browser sign-in to applications | OIDC sign-in page |
| `identity.kind` condition (`person`, `agent`) and `oidc.client_ip` | policy rules |
| "Agents: <read-only rule>" at the top of policy sets, group `agents-readonly` | new installs, suggested policies, *Add read-only agent rules* |
| *Read-only (shown to agents)* on RADIUS, TACACS+ and OIDC results, for results agents reach through other rules | Policy › results |
| Briefing, whoami and can-i over REST, and the same as MCP tools on `POST /mcp` | GUI and OIDC ports |
| OIDC `client_credentials` for agents with `resource=<client ID>`; *Accept agent tokens* per application (off by default) | `/oidc/token`, *Work Centers › Applications* |
| Agent API events in Live logs (filter *Agent API*) | *Operations › Live logs* |

## Upgrade notes

- Existing policy sets get no agent rules until you press *Add read-only agent rules to existing
  policy sets* (Identities › Internal agents). It only adds rules; it changes none.
- An export now carries `kind` and `allowed_sources` for users, the read-only flag of results and
  *Accept agent tokens*. Agents are imported disabled and without credentials (rotate both); an
  import never empties an agent's allowed sources, and a name that is a person on one side and an
  agent on the other is skipped and reported (`users_skipped_kind_differs`). A CSV of users can
  never change an agent.
- Agents need `/mcp` and `/api/agent` published on the OIDC port (next to `/oidc`).
- Discovery lists `client_credentials` in `grant_types_supported`.
