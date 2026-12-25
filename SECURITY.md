# Security policy

**Report a vulnerability privately**, not in a public issue: choose **Security > Report a vulnerability** on GitHub. Include the
version, the steps and the impact. Expect a first answer within a week.

Only the latest release gets fixes.

Radish decides who may sign in to firewalls, switches, servers and web apps, so a wrong answer is as serious as a leak.

## Please report

- A sign-in that is accepted when the policy says no, or that gets a higher role than the policy gives
- A way around the lockout, the second factor or the roles of the administration pages
- Reading a shared secret, key, password or token that Radish stores
- Stopping RADIUS, TACACS+ or single sign-on with a request or a packet

## Keep your installation safe

- Put the administration pages behind HTTPS, and keep their port (8080) and `/metrics` on an internal network
- Publish only the single sign-on port (8081), and only if web apps need it
- Allow RADIUS and TACACS+ only from your devices. Both protocols rely on a shared secret, so use a long one per device
- Set `RADISH_SECRET_KEY` yourself and keep it apart from the data. Without it, the key lies next to the data it protects
