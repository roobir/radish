// Tiny HTTP framework for the Radish GUI and API: routing with :params, JSON or form-encoded
// bodies (the OIDC token endpoint) with a size cap, cookies, strict security headers on every
// response and static files from public/. `staticPrefix` limits static files to one folder and
// turns off the single-page fallback (the OIDC-only listener serves just public/oidc/).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const MAX_BODY = 2 * 1024 * 1024;
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json', '.png': 'image/png', '.ico': 'image/x-icon', '.woff2': 'font/woff2', '.txt': 'text/plain; charset=utf-8' };

export const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
};

export class HttpError extends Error {
  constructor(status, message, details) { super(message); this.status = status; this.details = details; }
}

// decodeURIComponent throws on a broken %-escape; a request must never be able to throw here.
const decodeOrNull = (text) => { try { return decodeURIComponent(text); } catch { return null; } };

// Cookies whose value is not valid %-encoding are dropped, as if the client had not sent them.
export function parseCookies(header = '') {
  return Object.fromEntries(header.split(';').map((part) => part.trim().split('=')).filter(([name]) => name)
    .map(([name, ...rest]) => [name, decodeOrNull(rest.join('='))]).filter(([, value]) => value !== null));
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    request.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) { reject(new HttpError(413, 'request body too large')); request.destroy(); return; }
      chunks.push(chunk);
    });
    request.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      if (!text) return resolve({});
      // Form posts become plain objects; a repeated name keeps its first value and is reported
      // in duplicateParams, since OAuth refuses repeated parameters (RFC 6749 3.1).
      if (/^application\/x-www-form-urlencoded/i.test(request.headers['content-type'] ?? '')) {
        const params = new URLSearchParams(text);
        const body = {};
        const duplicates = new Set();
        for (const [name, value] of params) { if (Object.hasOwn(body, name)) duplicates.add(name); else body[name] = value; }
        return resolve(Object.defineProperty(body, 'duplicateParams', { value: [...duplicates], enumerable: false }));
      }
      try { resolve(JSON.parse(text)); } catch { reject(new HttpError(400, 'request body is not valid JSON')); }
    });
    request.on('error', reject);
  });
}

export function createApp({ publicDir, hsts = false, log = console, staticPrefix = '' }) {
  const routes = [];
  const add = (method, pattern, ...handlers) => {
    const names = [];
    // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- route patterns are string literals in the code, never request data
    const regex = new RegExp(`^${pattern.replace(/:(\w+)/g, (_, name) => { names.push(name); return '([^/]+)'; })}$`);
    routes.push({ method, regex, names, handlers });
  };

  const staticFile = (pathname, response) => {
    if (staticPrefix && !pathname.startsWith(staticPrefix)) return false;
    const relative = pathname === '/' ? 'index.html' : pathname.slice(1);
    const file = path.resolve(publicDir, relative);
    if (!file.startsWith(path.resolve(publicDir) + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) return false;
    const type = TYPES[path.extname(file)] ?? 'application/octet-stream';
    response.writeHead(200, { 'content-type': type, 'cache-control': type.startsWith('text/html') ? 'no-store' : 'no-cache' });
    // A read error must end this response, not reach the process as an unhandled 'error' event.
    fs.createReadStream(file).on('error', () => response.destroy()).pipe(response);
    return true;
  };

  async function handle(request, response) {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) response.setHeader(name, value);
    if (hsts) response.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
    let url = null;
    try {
      // Inside the try: an absolute-form request target such as "http://[" makes URL() throw.
      try { url = new URL(request.url, 'http://radish.local'); } catch { throw new HttpError(400, 'request target is not a valid URL'); }
      const context = { request, response, url, query: Object.fromEntries(url.searchParams), cookies: parseCookies(request.headers.cookie), params: {} };
      // HEAD is answered like GET; Node sends the headers and drops the body by itself.
      const method = request.method === 'HEAD' ? 'GET' : request.method;
      const route = routes.find((r) => r.method === method && r.regex.test(url.pathname));
      if (!route) {
        if (method === 'GET' && !url.pathname.startsWith('/api/') && staticFile(url.pathname, response)) return;
        if (!staticPrefix && method === 'GET' && !url.pathname.startsWith('/api/') && staticFile('/', response)) return;
        throw new HttpError(404, `no route for ${request.method} ${url.pathname}`);
      }
      const match = route.regex.exec(url.pathname);
      route.names.forEach((name, i) => {
        const value = decodeOrNull(match[i + 1]);
        if (value === null) throw new HttpError(400, 'request path has a broken %-escape');
        context.params[name] = value;
      });
      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) context.body = await readBody(request);
      let result;
      for (const handler of route.handlers) {
        result = await handler(context);
        if (result !== undefined || response.writableEnded) break;
      }
      if (response.writableEnded || response.headersSent) return;
      sendJson(response, 200, result ?? { ok: true });
    } catch (error) {
      const status = error?.status ?? 500;
      if (status >= 500) log.error(`radish: ${request.method} ${url?.pathname ?? '(bad URL)'}: ${error?.stack ?? error}`);
      if (!response.headersSent) sendJson(response, status, { error: status >= 500 ? 'internal error, see the server log' : error.message, details: error.details });
      else response.end();
    }
  }

  // Last line of defence: the GUI shares its process with RADIUS and TACACS+, so an error that
  // escapes handle() must end this one response, never the process.
  const server = http.createServer((request, response) => {
    handle(request, response).catch((error) => {
      log.error(`radish: unhandled error for ${request.method} ${request.url}: ${error?.stack ?? error}`);
      if (!response.headersSent) sendJson(response, 500, { error: 'internal error, see the server log' });
      else response.destroy();
    });
  });
  server.headersTimeout = 20_000;
  server.requestTimeout = 60_000;
  return {
    get: (p, ...h) => add('GET', p, ...h), post: (p, ...h) => add('POST', p, ...h),
    put: (p, ...h) => add('PUT', p, ...h), delete: (p, ...h) => add('DELETE', p, ...h),
    listen: (port, host) => new Promise((resolve, reject) => {
      // Reject on EADDRINUSE etc.; otherwise a taken port would leave start() waiting forever.
      server.once('error', reject);
      server.listen(port, host, () => { server.off('error', reject); resolve(server.address()); });
    }),
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(() => resolve()); }),
    server,
  };
}

export function sendJson(response, status, body) {
  response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  response.end(JSON.stringify(body));
}
