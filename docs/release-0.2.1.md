# Radish 0.2.1

A fix and polish release after the first Jenkins, Forgejo and RHEL 9 sign-ins on 0.2.0. Policy
decisions are unchanged. No configuration change is needed to upgrade from 0.2.0. From 0.1.x, read
[release-0.2.0.md](release-0.2.0.md) first.

## Fixed

| Problem in 0.2.0 | Effect | Now |
|---|---|---|
| Renaming an identity group did not touch the users and endpoints in it (membership is stored by name) | Everyone silently left the group, and every rule on it stopped matching | Users and endpoints move to the new name with the group. Policy conditions are free text and keep the old name; the GUI says so when you rename |
| A user's *Identity groups* list offered every group, endpoint groups included, in creation order | Printers and other MAB groups in a person's group list; hard to find a group | User groups only for users, endpoint groups only for endpoints, sorted A–Z; names already picked are left out |
| Resource lists (network devices, users, applications, profiles, …) came back in creation order | Hard to find an entry in a long list | Sorted by name, case-insensitive. Every column header sorts the list on click (again to reverse). Policy sets and rules keep their own order |
| `HEAD` requests got 404 | Some health checks and link checkers saw Radish as down | `HEAD` is answered like `GET`, without a body |
| The policy steps did not show the user's groups | A sign-in that fell to the Default rule did not say why | Live logs and the simulator show `Groups: …` (up to 20, then "+N more") right after the identity step |

## Faster edit dialogs

Opening an edit dialog used to make six requests for full lists (groups, policy sets and every
profile type). Now it makes one request, `GET /api/options`. That returns names only, sorted by
the server, and is cached until something is saved, deleted or imported. Device and application
type dropdowns are sorted by label. The list filter builds each row's search text once per load,
not on every keystroke.

## Guides

- **Forgejo 15 LTS**:
  - Leave `[oauth2_client] USERNAME` at its default. Forgejo 15 does not accept
    `preferred_username`, and the default `nickname` already falls back to it.
  - The `app.ini` lines are only needed for automatic account creation; account linking works
    by default.
  - The web UI field is *Additional scopes*, comma separated.
  - Linking an existing site admin needs the Forgejo admin result in Radish first.
- **Linux (RHEL 9, Debian, Ubuntu)**: creating each person locally is now a step of its own, with
  a paste block. Use the same user name as in Radish, add the account to `radish-users`, and lock
  it with `usermod -L`. This was confirmed on RHEL 9. Without the account, the login fails even
  though Live logs shows a Pass. A locked account still signs in through Radish (sshd with
  `UsePAM yes`). Expiring the account or giving it a `nologin` shell blocks it.
- **Jenkins**:
  - Both plugins are named up front.
  - Steps follow the order that works, with the plugin's exact labels.
  - The escape hatch is part of the manual setup.
  - "Could not extract credentials from request" is explained.
  - There is a rollback section for the Jenkins host.

## Upgrade

```bash
docker pull ghcr.io/roobir/radish:0.2.1     # or podman; same data volume, same environment
```
