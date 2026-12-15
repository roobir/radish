# Radish

<img src="public/icon.svg" alt="Radish" width="72" align="right">

Radish is a small AAA policy server for network and security devices: **RADIUS** (FreeRADIUS 3.2
inside) and **TACACS+** (native), with policy sets, vendor templates, AD/LDAP, a web GUI and
**live authentication logs**. Built for a home lab first and for enterprise labs next, where often only
one result is needed: *F5 BIG-IP WAF Application Security Administrator*.

## What it does

| Area | What you get |
|---|---|
| Device administration | Logins to F5, Palo Alto firewalls and Panorama, Check Point Gaia and SmartConsole, FortiGate, OPNsense, Cisco IOS/IOS-XE/NX-OS/ASA, Junos, Arista, Proxmox VE and Linux (RHEL 9, Debian, Ubuntu) over RADIUS or TACACS+ |
| Network access | 802.1X (PEAP-MSCHAPv2, EAP-TTLS, EAP-TLS) and MAB, with VLAN / ACL / SGT / re-auth results, accounting sessions and CoA (re-auth, disconnect) |
| Identity | Internal users and groups, MAB endpoints and groups, AD/LDAP sources (LDAPS, nested AD groups) |
| Policy | Ordered **policy sets** (when does it apply), identity source order, ordered **authorization rules** (first match), results: RADIUS authorization profiles, TACACS+ shell profiles, command sets |
| Device types (Work Centers) | Per platform: a step-by-step onboarding guide (prerequisites, steps, checks, gotchas), its role profiles, the policy sets that apply to it with a suggested one to create in one step, and the device configuration (tmsh, set, clish, IOS, PAM...) which admins can edit; it is filled per device |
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

| | Administrators | Internal users |
|---|---|---|
| Where | *Administration → Administrators* | *Identities → Internal users* |
| Used for | Signing in to the Radish GUI | Logging in to network devices over RADIUS, TACACS+ or 802.1X |
| Roles / access | readonly, operator, admin, superadmin | Whatever the matching authorization rule returns (e.g. F5 WAF admin) |
| Protection | 12+ char passwords, forced change on first sign-in, optional TOTP, sign-in lockout | 8+ char passwords, lockout after N wrong device logins (Settings), optional expiry date |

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

```bash
docker run -d --name radish --read-only --tmpfs /tmp \
  -e RADISH_SECRET_KEY="$(openssl rand -hex 32)" -e RADISH_SECURE_COOKIES=false \
  -p 8080:8080 -p 1812:1812/udp -p 1813:1813/udp -p 49:4949 \
  -v radish-data:/data ghcr.io/roobir/radish:0.1.3
docker logs radish | grep "setup token"      # one-time token for the first sign-in
```

Keep the `RADISH_SECRET_KEY` you choose: it decrypts every stored shared secret. Put the GUI behind
TLS and drop `RADISH_SECURE_COOKIES=false` in production.

## Deploy on Kubernetes

Example manifests are in `deploy/k8s`: create the `radish-secrets` Secret as described in
`deployment.yaml`, set your host in `ingress.yaml` and the device-facing address in
`service.yaml` (`radish-aaa`). Devices are identified by their source IP, so the load balancer
must keep it (`externalTrafficPolicy: Local`; with kube-vip enable `svc_election`). Enter that
address under *Settings → Radish address for devices* so generated device configurations use it.

## Enterprise adoption

See [docs/enterprise-f5-waf.md](docs/enterprise-f5-waf.md): start with `RADISH_SEED=f5-waf`, add the AD source and
the F5 devices, paste the generated tmsh, and nothing else changes.

## License

Radish is released under the [MIT License](LICENSE).

The container image also ships [FreeRADIUS](https://freeradius.org) 3.2, which is licensed
under the GNU GPL v2. Radish runs it as a separate program (`radiusd`) and does not link to
it; its source is the pinned upstream release named in the `Dockerfile`
(`FREERADIUS_VERSION`, checksum-verified). The image's other components (Node.js, musl, OpenSSL,
libcurl and the rest) keep their own licenses. The console fonts, Inter and JetBrains Mono, are under the
SIL Open Font License 1.1 (`public/fonts/OFL-*.txt`).
