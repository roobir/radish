// Tiny HTTP framework for the Radish GUI and API: routing with :params, JSON bodies with a size
// cap, cookies, strict security headers on every response and static files from public/.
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

export function parseCookies(header = '') {
  return Object.fromEntries(header.split(';').map((part) => part.trim().split('=')).filter(([name]) => name).map(([name, ...rest]) => [name, decodeURIComponent(rest.join('='))]));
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
      try { resolve(JSON.parse(text)); } catch { reject(new HttpError(400, 'request body is not valid JSON')); }
    });
    request.on('error', reject);
  });
}

export function createApp({ publicDir, hsts = false, log = console }) {
  const routes = [];
  const add = (method, pattern, ...handlers) => {
    const names = [];
    // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- route patterns are string literals in the code, never request data
    const regex = new RegExp(`^${pattern.replace(/:(\w+)/g, (_, name) => { names.push(name); return '([^/]+)'; })}$`);
    routes.push({ method, regex, names, handlers });
  };

  const staticFile = (pathname, response) => {
    const relative = pathname === '/' ? 'index.html' : pathname.slice(1);
    const file = path.resolve(publicDir, relative);
    if (!file.startsWith(path.resolve(publicDir) + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) return false;
    const type = TYPES[path.extname(file)] ?? 'application/octet-stream';
    response.writeHead(200, { 'content-type': type, 'cache-control': type.startsWith('text/html') ? 'no-store' : 'no-cache' });
    fs.createReadStream(file).pipe(response);
    return true;
  };

  async function handle(request, response) {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) response.setHeader(name, value);
    if (hsts) response.setHeader('strict-transport-security', 'max-age=31536000; includeSubDomains');
    const url = new URL(request.url, 'http://radish.local');
    const context = { request, response, url, query: Object.fromEntries(url.searchParams), cookies: parseCookies(request.headers.cookie), params: {} };
    try {
      const route = routes.find((r) => r.method === request.method && r.regex.test(url.pathname));
      if (!route) {
        if (request.method === 'GET' && !url.pathname.startsWith('/api/') && staticFile(url.pathname, response)) return;
        if (request.method === 'GET' && !url.pathname.startsWith('/api/') && staticFile('/', response)) return;
        throw new HttpError(404, `no route for ${request.method} ${url.pathname}`);
      }
      const match = route.regex.exec(url.pathname);
      route.names.forEach((name, i) => { context.params[name] = decodeURIComponent(match[i + 1]); });
      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) context.body = await readBody(request);
      let result;
      for (const handler of route.handlers) {
        result = await handler(context);
        if (result !== undefined || response.writableEnded) break;
      }
      if (response.writableEnded || response.headersSent) return;
      sendJson(response, 200, result ?? { ok: true });
    } catch (error) {
      const status = error.status ?? 500;
      if (status >= 500) log.error(`radish: ${request.method} ${url.pathname}: ${error.stack ?? error.message}`);
      if (!response.headersSent) sendJson(response, status, { error: status >= 500 ? 'internal error, see the server log' : error.message, details: error.details });
      else response.end();
    }
  }

  const server = http.createServer((request, response) => { handle(request, response); });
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
