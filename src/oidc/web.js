// HTTP helpers shared by the OIDC routes: redirects that add parameters to a registered
// redirect URI, OAuth error bodies, a small HTML error page (no user input is ever echoed
// unescaped), the single sign-on cookie and the per-address sign-in rate limit.
export function redirect(response, location) {
  response.writeHead(302, { location, 'cache-control': 'no-store' });
  response.end();
}

// Adds parameters to a registered URI, keeping any query it already has (OIDC Core 3.1.2.5).
export function withParams(base, params) {
  const url = new URL(base);
  for (const [name, value] of Object.entries(params)) if (value !== undefined && value !== null && value !== '') url.searchParams.set(name, value);
  return url.toString();
}

export function oauthError(response, error, extraHeaders = {}) {
  response.writeHead(error.status ?? 400, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', pragma: 'no-cache', ...extraHeaders });
  response.end(JSON.stringify({ error: error.code, error_description: error.message }));
}

const escapeHtml = (text) => String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// Shown when Radish must not redirect (unknown client or unregistered redirect_uri: sending the
// browser there would make Radish an open redirector).
export function errorPage(response, status, message) {
  response.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  response.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Radish sign-in</title><link rel="stylesheet" href="/oidc/login.css"></head><body><main class="card">
<h1>Sign-in stopped</h1><p>${escapeHtml(message)}</p><p class="muted">Ask the Radish administrator to check the application under Work Centers › Applications (OIDC).</p></main></body></html>`);
}

export function ssoCookie(secure) {
  const name = secure ? '__Host-radish-sso' : 'radish-sso';
  // Lax, not Strict: the cookie must come along when an app sends the browser to /oidc/authorize
  // (a top-level cross-site GET); Strict would ask for the password on every app.
  const build = (value, maxAge) => `${name}=${value}; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}; Max-Age=${maxAge}`;
  return { name, set: (value, hours) => build(value, hours * 3600), clear: () => build('', 0) };
}

// Failed sign-ins per client address: 20 in 15 minutes, then refused until the window ends.
// The per-user lockout in Settings still applies on top of this.
export function createRateLimit({ limit = 20, windowMs = 15 * 60_000 } = {}) {
  const failures = new Map();
  return {
    blocked(ip) { const entry = failures.get(ip); return Boolean(entry && entry.count >= limit && entry.until > Date.now()); },
    fail(ip) {
      if (failures.size > 5000) for (const [key, value] of failures) if (value.until <= Date.now()) failures.delete(key);
      const entry = failures.get(ip);
      const fresh = !entry || entry.until <= Date.now();
      failures.set(ip, { count: fresh ? 1 : entry.count + 1, until: fresh ? Date.now() + windowMs : entry.until });
    },
    clear: (ip) => failures.delete(ip),
  };
}

export function sameOrigin(request) {
  const origin = request.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === request.headers.host; } catch { return false; }
}
