# Internal agents

Radish 0.2.5 gives automation agents (an AI coding agent, a pipeline, a bot) their own identity.
Groups decide what an agent may reach, as they do for people, and the agent can ask Radish at any
time **what it may reach and how to connect**. The answer is worked out from the live policy, so
adding the agent to a group is all it takes to give access and to explain it.

## Create one

*Identities › Internal agents › New*: a name (the user name it logs in to devices with, for
example `vibe-agent`), its groups (`agents-readonly` by default), its **allowed sources** (required: the IPs or CIDRs it runs
from) and an optional expiry. Radish then shows, once:

| Credential | Used for | Stored as |
|---|---|---|
| Device password (32 letters and digits) | SSH / HTTPS logins to network devices, checked over RADIUS or TACACS+ | the same hash as user passwords |
| API token (`rdsh_agent_…`) | the briefing, MCP and OIDC client credentials | SHA-256 |

They are separate on purpose: a device that logs the password never gains API access. *New
password* and *New token* on the list replace one at once; the old one stops working. The dialog
also gives the environment variables and the MCP entry:

```json
{ "mcpServers": { "radish": { "type": "http", "url": "https://radish.example.com/mcp",
  "headers": { "Authorization": "Bearer ${RADISH_AGENT_TOKEN}" } } } }
```

Agents never sign in to the Radish GUI (administrators are a separate table) and are refused at
the browser sign-in page of every application.

## Source lock (mandatory)

Every request must come from one of the agent's allowed sources, or it is refused:

| Path | Address checked |
|---|---|
| Device login over RADIUS | `Calling-Station-Id`: the SSH/HTTPS client address that network devices send for admin logins |
| Device login over TACACS+ | `rem_addr` |
| Agent API, MCP, token endpoint | the HTTP client address (`RADISH_TRUSTED_PROXIES` decides whether `X-Forwarded-For` counts) |

A login without a client address, or with a MAC address in it (802.1X), is refused: the lock
fails closed. A platform that never sends the client address cannot be used by agents.

## Read-only by default

Every policy set with a read-only rule (a rule whose name says *read-only* or *viewer(s)*) gets an
**Agents: <rule>** rule at the top (enabled rules only). It matches `identity.kind = agent` in
the group `agents-readonly`, keeps the rule's other conditions (device type and the like) and
returns the same results as the read-only rule. New installs, suggested
policies (*Device types › Policy*) and the sample plans get these rules automatically; for policy
sets made before 0.2.5 use *Add read-only agent rules to existing policy sets* on the agents page.

Because those rules come first, membership of `agents-readonly` caps an agent at read-only even if
it is also in an admin group. To give an agent write access somewhere, take it out of
`agents-readonly` on purpose and add it to the group (or a rule) that grants it. The briefing reports
`read-only` when an "Agents: …" rule matched or the result is marked **Read-only (shown to
agents)**, and `read-write` otherwise.

The condition attribute `identity.kind` (`person` or `agent`) is available to any rule.

## The briefing

```
GET  /api/agent/briefing        Markdown (Accept: application/json for JSON)
GET  /api/agent/whoami
POST /api/agent/can-i           {"device": "core-sw1", "command": "configure terminal"}
                                {"application": "jenkins"}
POST /mcp                       tools radish_whoami, radish_briefing, radish_can_i_access
Authorization: Bearer <API token>
```

They are on the GUI port and on the OIDC port. Publish `/mcp` and `/api/agent` on the OIDC port
next to `/oidc` and `/.well-known`; the admin GUI stays private. The briefing runs the policy
in dry run for the agent, from the address it called from, against every enabled device (RADIUS
and TACACS+, where the device has a secret) and every application that accepts agent tokens. It
lists only what would be accepted: address, how to connect, the result, read-only or read-write,
the TACACS+ command set and safe read-only commands for the platform. It opens with a welcome and
house rules (read the briefing first; stay read-only; ask `can-i` before a change; stop when
refused). `can-i` with a command runs TACACS+ command authorization; on a RADIUS-only device it
says the device enforces the role instead.

Every briefing, `can-i` and token request is in *Live logs* (protocol *Agent API*, or OIDC
*agent token*). Administrators can see an agent's current briefing with *Briefing* on the list.

## Tokens for applications (OIDC client credentials)

Turn on **Accept agent tokens** for the application (*Work Centers › Applications*), then:

```
POST /oidc/token
Authorization: Basic base64(<agent name>:<API token>)
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&resource=<client ID of the application>
```

Radish checks the agent and its source, runs the policy as for a person signing in to that
application (`request.method = client_credentials`, `identity.kind = agent`) and returns an access
token (JWT, `typ: at+jwt`, RS256) with `aud` = the application, `sub` = the agent's UUID, `azp` =
the agent name, `agent: true` and the `roles` claim; no refresh token and no ID token. Its lifetime
is the application's token lifetime (10 minutes by default). Applications accept it by validating
it against Radish's JWKS (`iss`, `aud`, `exp`, `roles`); whether they do depends on the
application.

## Not in 0.2.5

Secrets for agents (vault references, short-lived device credentials), a person approving
sensitive access (device authorization), token exchange.
