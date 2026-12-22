<p align="center">
  <img src="public/icon.svg" alt="Radish" width="84">
</p>

<h1 align="center">Radish</h1>

<p align="center">
  <b>A small AAA policy server for network and security devices.</b><br>
  RADIUS (FreeRADIUS 3.2 inside) · TACACS+ (native) · OpenID Connect single sign-on · policy sets · vendor templates · AD/LDAP · live authentication logs
</p>

<p align="center">
  <a href="https://github.com/roobir/radish/releases/latest"><img alt="release" src="https://img.shields.io/github/v/release/roobir/radish?color=ff2e88&labelColor=0d1117"></a>
  <a href="https://github.com/roobir/radish/pkgs/container/radish"><img alt="image" src="https://img.shields.io/badge/ghcr.io-roobir%2Fradish-ff2e88?labelColor=0d1117"></a>
  <img alt="runtime" src="https://img.shields.io/badge/image-FROM%20scratch-27c93f?labelColor=0d1117">
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-MIT-27c93f?labelColor=0d1117"></a>
</p>

<p align="center">
  <a href="#install-in-5-minutes">Install</a> ·
  <a href="#a-tour">Tour</a> ·
  <a href="#what-it-does">Features</a> ·
  <a href="#how-it-fits-together">Architecture</a> ·
  <a href="docs/">Docs</a>
</p>

<p align="center">
  <img src="docs/media/live-logs.gif" alt="Live logs streaming RADIUS decisions, then the full decision trace of one login" width="900">
</p>

Built for a home lab first and for enterprise labs next, where often only one result is needed:
*F5 BIG-IP WAF Application Security Administrator*. Every login is a decision you can read:
which policy set matched, which rule, which profile, and why it failed.

## A tour

Recorded with [demo/](demo/): a throwaway Radish with the lab sample, real FreeRADIUS, invented
devices and users and a live stream of logins (`cd demo && npm install && npm run record`).

<table>
<tr>
<td width="50%"><b>Dashboard</b>: authentications per hour, pass rate, failure reasons and the latest failures<br><img src="docs/media/dashboard.gif" alt="The dashboard: counters, hourly chart, failure reasons"></td>
<td width="50%"><b>Policy sets</b>: when each set applies, its rules top-down, what they return and how often they hit<br><img src="docs/media/policy.gif" alt="Policy sets with their authorization rules and hit counts"></td>
</tr>
<tr>
<td><b>Device types</b>: per platform or application a guide that fills itself in, role profiles, the policies that cover it (or a suggested one, one click)<br><img src="docs/media/device-types.gif" alt="The device type catalogue down to Applications (OIDC), then the Jenkins guide filled in, its roles and policy"></td>
<td><b>Policy simulator</b>: what would happen to this user on that device, without touching a device<br><img src="docs/media/simulator.gif" alt="Simulating a RADIUS login for a user on an F5 device"></td>
</tr>
<tr>
<td colspan="2"><b>Single sign-on (OIDC)</b>: Jenkins sends the browser to Radish, the person signs in, the policy picks their role; Live logs shows every step and the role issued<br><img src="docs/media/single-sign-on.gif" alt="The Applications page, the Radish sign-in page for Jenkins, the return to the app, then the sign-in in Live logs with its policy steps and roles"></td>
</tr>
</table>

## Install in 5 minutes

You need Docker or Podman; nothing else. Everything Radish keeps (database, generated encryption
key, certificates) lives in the `radish-data` volume.

**1. Run it**

```bash
docker run -d --name radish --read-only --tmpfs /tmp --restart unless-stopped \
  -e RADISH_SECURE_COOKIES=false \
  -p 8080:8080 -p 8081:8081 -p 1812:1812/udp -p 1813:1813/udp -p 49:4949 \
  -v radish-data:/data ghcr.io/roobir/radish:0.2.6
docker logs radish 2>&1 | grep "setup token"
```

`podman` works with the same command. `RADISH_SECURE_COOKIES=false` lets you sign in over plain
`http://`; put Radish behind TLS and remove it for real use.

**2. Sign in.** Open `http://<host>:8080`, paste the setup token, create your administrator.

**3. Connect your first device** (an F5, a firewall, a switch, a Linux server…)
1. *Work Centers › Device types* › your platform › **Policy** › **Create policy set**.
2. *Work Centers › Network devices* › **New**: its IP, the device type, a RADIUS shared secret.
3. *Identities › Internal users* › **New**: a user in one of the policy's groups (or add your AD under *AD / LDAP*).
4. Back in the device type's **Guide**: type the Radish address and the secret into the boxes,
   copy the filled-in block onto the device.
5. Log in to the device and watch it in *Operations › Live logs*.

**4. Connect a web application (optional)**: *Work Centers › Applications (OIDC)* › **New**, then
follow *Device types › Jenkins*, *Forgejo* or *Other OIDC application*.

**5. Upgrade**: run the same command with the new tag, after `docker rm -f radish`. The volume
keeps everything.

More: a RHEL 9, Ubuntu or Debian host with Podman Quadlet or Docker in
[docs/install-linux.md](docs/install-linux.md), Kubernetes in [Deploy on Kubernetes](#deploy-on-kubernetes).

## What it does

| Area | What you get |
|---|---|
| Device administration | Logins to F5, Palo Alto firewalls and Panorama, Check Point Gaia and SmartConsole, FortiGate, OPNsense, Cisco IOS/IOS-XE/NX-OS/ASA, Junos, Arista, Proxmox VE and Linux (RHEL 9, Debian, Ubuntu) over RADIUS or TACACS+ |
| Network access | 802.1X (PEAP-MSCHAPv2, EAP-TTLS, EAP-TLS) and MAB, with VLAN / ACL / SGT / re-auth results, accounting sessions and CoA (re-auth, disconnect) |
| Identity | Internal users and groups, MAB endpoints and groups, AD/LDAP sources (LDAPS, nested AD groups) |
| Policy | Ordered **policy sets** (when does it apply), identity source order, ordered **authorization rules** (first match), results: RADIUS authorization profiles, TACACS+ shell profiles, command sets |
| Device types (Work Centers) | Per platform: a step-by-step onboarding guide (prerequisites, steps, checks, gotchas), its role profiles, the policy sets that apply to it with a suggested one to create in one step, and the device configuration (tmsh, set, clish, IOS, PAM...) which admins can edit; it is filled per device |
| Single sign-on (OIDC) | OpenID Provider for web applications: authorization code flow with PKCE (S256), RS256-signed ID and access tokens, refresh tokens that rotate and re-check the policy, userinfo, RP-initiated logout. Each application is a "device" in the policy, so a rule decides who may sign in and returns a `roles` claim. Step-by-step guides for **Jenkins**, **Forgejo** and **Swimlane**, and a ready prompt for Claude to add or repair sign-in in an application of your own |
| Internal agents | Automation agents (for example an AI coding agent) as identities: a generated device password and API token, a mandatory source lock, read-only by default through `agents-readonly`, and a **briefing** (REST and MCP) that tells the agent what it may reach and how to connect, worked out from the live policy. OIDC client credentials give agents short tokens for applications that accept them. See [docs/agents.md](docs/agents.md) |
| Live logs | Every RADIUS/TACACS+ decision, command and accounting record streamed to the GUI, with each policy step, the attributes returned and the failure reason; CSV export and syslog/SIEM forwarding (UDP, TCP, TLS) of every decision and every admin change |
| Tooling | Policy simulator, LDAP test, EAP certificate management (built-in CA or your PKI), JSON export/import, audit trail, Prometheus `/metrics` |
| Administration | First-run setup with a one-time token, onboarding of GUI admins with temporary passwords, roles (readonly, operator, admin, superadmin), optional TOTP |

## How it fits together

```
 network devices ──RADIUS udp/1812,1813──▶ FreeRADIUS (child process) ──rlm_rest──┐
                 ──TACACS+ tcp/49 (4949)─▶ TACACS+ server (Node)                   │
                                                  │                                 ▼
 browser ──HTTPS (ingress)──▶ GUI + REST API ─────┴──────────▶ policy engine ◀── identity: internal / AD-LDAP / endpoints
                                     │                              │
                                     └── SQLite (/data) ◀───────────┴── live log ──▶ GUI (SSE), syslog, metrics
 web apps (Jenkins, Forgejo) + browsers ──HTTPS──▶ OIDC provider (8081: /oidc/*, /.well-known/*) ──▶ policy engine
```

One container, one process tree: Node 24 runs the GUI/API, the TACACS+ server and the policy
engine, and supervises `radiusd`. FreeRADIUS does the RADIUS and EAP heavy lifting; every
decision is made by Radish over a loopback REST call protected by a per-boot token. FreeRADIUS
clients are Radish network devices, looked up by source IP (`dynamic_clients`), so adding a device
in the GUI needs no restart.

## Run it locally

```bash
brew install freeradius-server            # optional: RADIUS; TACACS+ and the GUI work without it
npm run dev                               # http://localhost:8080, data in ./data
```

On macOS point Radish at Homebrew's FreeRADIUS:
`RADISH_FREERADIUS_PREFIX=$(brew --prefix freeradius-server)` and
`RADISH_RADIUSD_BIN=$(brew --prefix freeradius-server)/bin/radiusd`. Use high ports when not root:
`RADISH_RADIUS_AUTH_PORT=18120 RADISH_RADIUS_ACCT_PORT=18130`.

The first start prints a **setup token** in the log; open the GUI, enter it and create the first
superadmin. Onboard everyone else from *Administration → Administrators*.

## Who is who: administrators vs users

| | Administrators | Internal users | Internal agents |
|---|---|---|---|
| Where | *Administration → Administrators* | *Identities → Internal users* | *Identities → Internal agents* |
| Used for | Signing in to the Radish GUI | Logging in to network devices over RADIUS, TACACS+ or 802.1X | Device logins, the agent briefing (REST/MCP) and OIDC client credentials; never the GUI or browser sign-in |
| Roles / access | readonly, operator, admin, superadmin | Whatever the matching authorization rule returns (e.g. F5 WAF admin) | The same rules (`identity.kind = agent`); read-only by default via `agents-readonly` |
| Protection | 12+ char passwords, forced change on first sign-in, optional TOTP (enrolment needs the password), sign-in lockout | 8+ char passwords, lockout after N wrong device logins (Settings), optional expiry date | Generated 32-character password and API token (shown once, rotatable), mandatory allowed sources, optional expiry |
| Identity | User name | User name plus a stable **User ID** (UUID) that Radish sets and never changes, also across renames and export/import | Same, the UUID is the `sub` of its tokens |

Most real users should come from AD/LDAP (*Identities → AD / LDAP*); internal users are for
labs, break-glass and service accounts. Bulk-load users, endpoints, devices or groups with
**Import CSV** on their page (header = field names, lists separated by `;`, dry run first).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `RADISH_SECRET_KEY` | generated into `/data/master.key` | 32 bytes (`openssl rand -hex 32`) that encrypt shared secrets, TACACS+ keys, bind passwords, TOTP |
| `RADISH_SETUP_TOKEN` | random, printed once | One-time token for the first-run setup |
| `RADISH_SEED` | `lab` | First-boot content: `lab` (every device type), `enterprise` (F5 WAF, Palo Alto + Panorama, Check Point, RHEL 9, Proxmox), `f5-waf` (one F5 WAF admin result), `none`. Later: Settings › Sample policy adds a sample's missing parts |
| `RADISH_DATA_DIR` | `/data` | SQLite database and certificates |
| `RADISH_HTTP_PORT` / `RADISH_TACACS_PORT` | `8080` / `4949` | GUI and TACACS+ listeners |
| `RADISH_RADIUS_AUTH_PORT` / `_ACCT_PORT` | `1812` / `1813` | FreeRADIUS listeners |
| `RADISH_RADIUS_ENABLED`, `RADISH_RADIUS_DEBUG` | `true`, `false` | Run FreeRADIUS; run it with `-X` |
| `RADISH_SECURE_COOKIES` | `true` | `Secure` + `__Host-` session cookie and HSTS (behind TLS) |
| `RADISH_SESSION_HOURS` | `8` | GUI session lifetime |
| `RADISH_LOG_RETENTION_DAYS` | `30` | Default auth-log retention (changeable in Settings) |
| `RADISH_METRICS_TOKEN` | off | Bearer token for `/metrics` |
| `RADISH_OIDC_ISSUER` | `RADISH_PUBLIC_URL` | The issuer applications trust, an origin such as `https://sso.example.com`. Unset: it follows each request's host (lab only, the GUI warns) |
| `RADISH_OIDC_PORT` / `RADISH_OIDC_HOST` | `8081` / `0.0.0.0` | The OIDC-only listener: serves `/oidc/*` and `/.well-known/*` and nothing of the admin GUI. `0` = off (OIDC stays on the GUI port) |
| `RADISH_OIDC_SESSION_HOURS` | `12` | Single sign-on session lifetime |
| `RADISH_TRUSTED_PROXIES` | empty | Ingress / reverse-proxy IPs or CIDRs (comma separated) whose `X-Forwarded-For` is believed, so sign-in lockout and audit see the real client address. Empty = the socket address |

## Single sign-on for web applications (OIDC)

Radish 0.2.0 is an OpenID Provider. An application signs in the way a firewall does: a policy set
matches (`request.protocol = oidc`, `device.name` = the application, `device.vendor` = its type such
as `jenkins`), the user is checked against the set's identity sources (internal or AD/LDAP), and
the first matching rule's **OIDC result** decides access and the `roles` claim.

1. Set `RADISH_OIDC_ISSUER` and publish `/oidc` and `/.well-known` (the OIDC port) through your ingress;
   for [internal agents](docs/agents.md) also `/mcp` and `/api/agent` (same port).
2. *Work Centers › Applications (OIDC)*: add the application with its exact redirect URI; copy the
   client secret Radish shows once.
3. *Work Centers › Device types › Jenkins* (or *Forgejo*, *Swimlane*): create the suggested policy and follow
   the guide; its configuration block fills itself with your issuer, client ID and secret.

How it works, the endpoints, the claims and the security choices: [docs/oidc.md](docs/oidc.md).
The vendor facts the guides rely on, with sources: [docs/integrations.md](docs/integrations.md).

## Test and scan

```bash
npm test          # node:test: unit, policy, LDAP (fake directory), TACACS+ over TCP,
                  # and real FreeRADIUS end to end when radiusd is installed
npm run scan      # npm audit, Trivy (vuln/secret/misconfig), gitleaks, Semgrep, hadolint, file sizes
```

CI is one workflow, `.github/workflows/ci.yml`. Pull requests and pushes to `main` run the
tests, Trivy, gitleaks over the whole history, Semgrep, hadolint and the container build
(with the FreeRADIUS, TACACS+ and LDAP integration tests) plus a Trivy scan of the image; they feed
one `gate` job, the check to require on `main`. A `v*` tag also publishes the multi-arch image to
`ghcr.io/roobir/radish`.

## The image

`FROM scratch`: node, radiusd + modules + dictionaries, the shared libraries they link, CA bundle,
nonroot 65532. No shell, no package manager, read-only root filesystem. FreeRADIUS is built from
the pinned upstream release (checksum-verified) because Alpine ships only the end-of-life 3.0 line.
The Alpine libraries that ship are listed in a trimmed apk database so Trivy and Sysdig report
them; FreeRADIUS itself is tracked by its pinned version in the `Dockerfile`.

## Run with Docker

For production, create the encryption key once and keep it outside the container, so a restored
volume or a new host can still read every stored secret:

```bash
openssl rand -hex 32 > radish.key && chmod 600 radish.key      # once; back it up
docker run -d --name radish --read-only --tmpfs /tmp --restart unless-stopped \
  -e RADISH_SECRET_KEY="$(cat radish.key)" -e RADISH_OIDC_ISSUER=https://radish.example.com \
  -p 8080:8080 -p 8081:8081 -p 1812:1812/udp -p 1813:1813/udp -p 49:4949 \
  -v radish-data:/data ghcr.io/roobir/radish:0.2.6
```

Always start it with the same key: it decrypts every stored shared secret. Put the GUI behind
TLS and drop `RADISH_SECURE_COOKIES=false` in production. Port 8081 is the OpenID Connect provider
(single sign-on for Jenkins, Forgejo and other web apps): publish it, keep 8080 (the admin GUI) private.

On a RHEL 9, Ubuntu or Debian host (Podman Quadlet or Docker, firewall ports, upgrades), see
[docs/install-linux.md](docs/install-linux.md). The vendor facts behind each device guide, with
their sources, are in [docs/integrations.md](docs/integrations.md).

## Deploy on Kubernetes

Example manifests are in `deploy/k8s`: create the `radish-secrets` Secret as described in
`deployment.yaml`, set your host in `ingress.yaml` and the device-facing address in
`service.yaml` (`radish-aaa`). Devices are identified by their source IP, so the load balancer
must keep it (`externalTrafficPolicy: Local`; with kube-vip enable `svc_election`). Enter that
address under *Settings → Radish address for devices* so generated device configurations use it.
The Ingress sends `/oidc` and `/.well-known` to the OIDC port (8081); `RADISH_OIDC_ISSUER` in
`deployment.yaml` is the URL Jenkins and Forgejo are given.
Set `RADISH_TRUSTED_PROXIES` to the ingress controller's address range so GUI sign-in lockout and the
audit trail record the browser's address, not the ingress pod's.

## Enterprise adoption

See [docs/enterprise-f5-waf.md](docs/enterprise-f5-waf.md): start with `RADISH_SEED=f5-waf`, add the AD source and
the F5 devices, paste the generated tmsh, and nothing else changes. What changed in a release and how to
upgrade: [docs/release-0.2.6.md](docs/release-0.2.6.md).

## License

Radish is released under the [MIT License](LICENSE).

The container image also ships [FreeRADIUS](https://freeradius.org) 3.2, which is licensed
under the GNU GPL v2. Radish runs it as a separate program (`radiusd`) and does not link to
it; its source is the pinned upstream release named in the `Dockerfile`
(`FREERADIUS_VERSION`, checksum-verified). The image's other components (Node.js, musl, OpenSSL,
libcurl and the rest) keep their own licenses. The console fonts, Inter and JetBrains Mono, are under the
SIL Open Font License 1.1 (`public/fonts/OFL-*.txt`).
