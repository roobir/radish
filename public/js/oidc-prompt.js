// The text a person gives to Claude (or another coding assistant) to add or repair Radish
// sign-in in their own application. Device types › Other OIDC application shows it
// (pages/oidc-prompt-panel.js) and fills {{issuer}}, {{clientId}}, {{appUrl}} and {{role}}.
// The client secret is never part of it: the text says which variable to read it from.
// No browser code here, so the tests can import it.

const SETTINGS = `## Radish (the identity provider)

- Issuer: {{issuer}} (use it exactly; discovery is at {{issuer}}/.well-known/openid-configuration)
- Client ID: {{clientId}}
- This application's address: {{appUrl}}
- Flow: authorization code (response_type=code) with PKCE S256. No implicit or hybrid flow, no \`plain\` PKCE.
- ID tokens are signed with RS256; the keys are at the jwks_uri from discovery and can rotate.
- Scopes: \`openid profile\`. Add \`email\` or \`groups\` only if the application needs them.
- Claims: \`sub\` (stable UUID per person), \`preferred_username\`, \`name\`, and \`roles\` (a list, decided by the Radish policy).`;

const CLIENTS = {
  public: `## Client type: public (no secret)

Radish has this application marked "Public client".
- Send \`client_id\` in the token request body and no Authorization header and no secret.
- PKCE is what protects the code, so it is mandatory.
- Do not add a setting for a client secret unless the application already has one; if it does, it must work empty.`,
  confidential: `## Client type: confidential (with a secret)

Radish has "Public client" switched off and issued a client secret.
- Read the secret from the environment variable OIDC_CLIENT_SECRET (or this project's own secret store). Never write it in code, configuration files in git, logs, error messages or anything sent to the browser. Do not ask me to paste it here.
- Authenticate at the token endpoint with client_secret_basic (client_secret_post also works). Send PKCE as well.
- The token request must be made by the server, never by the browser.`,
};

const TASKS = {
  build: `Add sign-in with Radish (OpenID Connect) to this application.

First read the code: which language and framework it uses, how sign-in, sessions and configuration work today, and how it is tested. Tell me your plan in a few lines, then build it. Follow the project's existing style and keep the change small.`,
  fix: `Sign-in with Radish (OpenID Connect) in this application does not work. Find out why and repair it.

What happens now: <describe it, and paste the error and the log lines, without secrets, codes or tokens>

First read the existing sign-in code and settings and compare them with everything below. Name the cause and how you proved it before you change anything. Change only what is needed, and add a test that fails without the fix.`,
};

const REQUIREMENTS = `## What it must do

1. Use the maintained OpenID Connect library of this language or framework. Do not write your own token checks if such a library exists.
2. Read the settings from the environment: OIDC_ISSUER, OIDC_CLIENT_ID and the application's public address. Fail at startup with a clear message when only some of them are set.
3. Redirect URI: {{appUrl}}/auth/callback, unless the framework has its own path. Build it from the configured public address, not from the request's Host header.
4. Make a new random \`state\`, \`nonce\` and PKCE verifier for each sign-in. Keep them on the server or in a signed, HttpOnly cookie that expires after 10 minutes, and use them once.
5. On the callback, check \`state\` before anything else, then handle \`error\` and \`error_description\` from Radish (escape them; show a readable message, not raw JSON).
6. Check the ID token: signature with the provider's keys, algorithm RS256 only, \`iss\`, \`aud\`, \`exp\` and \`nonce\`. Load the keys again once when the \`kid\` is unknown.
7. Access: let a person in only when \`roles\` contains "{{role}}". Make the role a setting. When it is missing, say which role is needed.
8. Identify people by \`sub\`, never by name or email.
9. Create a new session after sign-in. Session cookies: HttpOnly, Secure on https, SameSite=Lax. (Strict cookies are not sent on the way back from Radish, which looks like an endless sign-in loop.)
10. Signing out ends this application's session with a POST request.
11. Keep the existing sign-in as a backup for when Radish cannot be reached, unless I say otherwise. API tokens and other machine access stay as they are.
12. Never log tokens, codes, the PKCE verifier or a secret. Never switch certificate checks off; for a private CA, trust its certificate.`;

const PROBLEMS = `## If something fails

| What you see | Cause |
|---|---|
| "unknown or disabled client_id" on the Radish page | The application is missing or disabled in Radish, or the client ID differs |
| Radish page about the redirect URI | It must match exactly: scheme, host, port, path, trailing slash |
| invalid_client, HTTP 401 from the token endpoint | "Public client" in Radish does not match what the application sends, or the secret is wrong |
| access_denied | The Radish policy refused the person; Radish > Operations > Live logs names the rule |
| Signed in at Radish, but the role is missing here | The policy rule returns another App result (OIDC). The role comes from that result, not from the rule's name |
| Provider unreachable, fetch failed | The application's server or container cannot resolve, reach or trust the issuer address. Test from there, not from a desktop |
| Issuer mismatch | OIDC_ISSUER differs from \`issuer\` in the discovery document (http or https, trailing slash) |`;

const REPORT = {
  build: 'Write tests with a small fake provider: a good sign-in, a wrong state, a wrong nonce, an expired token, a missing role, and an error from the provider.',
  fix: 'Run the existing tests as well.',
};

const FINISH = {
  public: 'the exact redirect URI, "Public client" ticked, and the role the App result must return.',
  confidential: 'the exact redirect URI, "Public client" not ticked, the role the App result must return, and where I put the secret.',
};

// task: 'build' | 'fix'; client: 'public' | 'confidential'.
export function oidcPrompt({ task, client }) {
  return [TASKS[task], SETTINGS, CLIENTS[client], REQUIREMENTS, PROBLEMS,
    `## When you are done\n\n${REPORT[task]} Say what you tested and what you could not test. Then list what I must set in Radish: ${FINISH[client]}`].join('\n\n');
}
