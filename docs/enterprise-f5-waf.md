# Enterprise: F5 WAF Application Security Administrator first

For a wider estate (F5, Palo Alto + Panorama, Check Point, RHEL 9 VMs, Proxmox) start
with RADISH_SEED=enterprise instead, or add it later from Settings › Sample policy, and follow each
platform's guide under Work Centers › Device types. This page covers the smallest start.

The smallest useful Radish: AD users in one group log in to BIG-IP as **Web Application
Security Administrator** (role 800) and nobody else gets in. Everything else stays off.

## 1. Start with the f5-waf seed

```bash
RADISH_SEED=f5-waf          # instead of lab
RADISH_SECRET_KEY=...       # from your secret store, 32 bytes hex
```

The seed creates exactly:

| Object | Value |
|---|---|
| Identity group | `waf-admins` |
| RADIUS result | `F5 WAF Application Security Administrator`: `F5-LTM-User-Info-1 = waf-admin`, `F5-LTM-User-Role = 800`, `F5-LTM-User-Console = 0`, `F5-LTM-User-Partition = Common` |
| TACACS+ result | the same four values as AV pairs (BIG-IP asks with `service=ppp protocol=ip`) |
| Policy set | `F5 WAF administration`: device type `f5-bigip` and service `device-admin` |
| Rules | `WAF admins` (group `waf-admins`) → the WAF result; `Default` → DenyAccess |
| Fallback | policy set `Default` → DenyAccess for anything else |

## 2. Point it at AD

*Identities → AD / LDAP → New*: `ldaps://<dc>:636`, service account DN + password, base DN,
filter `(sAMAccountName={username})`, CA certificate of your PKI. Use **Test** with a real
user name; it shows the groups Radish sees.

Then in the policy set, set identity sources to `ldap:<name>` and change the `WAF admins` rule
condition to the AD group's CN, e.g. `identity.groups equals APP-F5-WAF-ADMINS`.

## 3. Add the F5 devices

*Network devices → New*: name, management IP, type `f5-bigip`, a RADIUS secret (12+ chars) or a
TACACS+ key. Press **Config** to get the tmsh for that device. The relevant part:

```
create auth radius-server radish_primary server <radish-vip> port 1812 secret <secret>
create auth radius system-auth servers add { radish_primary }
modify auth source type radius fallback true
modify auth remote-user default-role no-access remote-console-access disabled default-partition Common
modify auth remote-role role-info add {
  waf-admin { attribute "F5-LTM-User-Info-1=waf-admin" console disabled line-order 20 role web-application-security-administrator user-partition Common }
}
save sys config
```

`fallback true` keeps local accounts usable if Radish is unreachable; `default-role no-access`
means a user Radish accepts without the WAF tag gets nothing.

## 4. Prove it

1. *Operations → Policy simulator*: device = the BIG-IP, a WAF admin user (no password needed)
   → Access-Accept, rule `WAF admins`, four F5 attributes.
2. Log in to the BIG-IP GUI as that user; *Operations → Live logs* shows the PASS with every step.
3. Log in as a user outside the group: FAIL, reason "The matched rule selected a deny profile".

## Moving a lab policy to production

*Settings & backup → Export configuration* writes JSON without secrets or password hashes.
Review it in git, then *Import* in production: objects merge by name, imported devices arrive
without secrets and imported users arrive disabled until a password is set.
