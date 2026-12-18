// Test helpers: temporary data dirs, free ports, a config for a full Radish instance and the
// local FreeRADIUS install (Homebrew on macOS, /opt/freeradius in the CI image) when present.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import { loadConfig } from '../src/config.js';

export const tempDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'radish-test-'));

// Linux can hand the same ephemeral port out twice in a row once it is closed, so ports given
// out in this process are remembered and never repeated.
const givenPorts = new Set();
export async function freePort() {
  for (;;) {
    const port = await new Promise((resolve, reject) => {
      const server = net.createServer();
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => { const { port: chosen } = server.address(); server.close(() => resolve(chosen)); });
    });
    if (!givenPorts.has(port)) { givenPorts.add(port); return port; }
  }
}

const FREERADIUS_CANDIDATES = [
  process.env.RADISH_FREERADIUS_PREFIX,
  '/opt/freeradius',
  '/opt/homebrew/opt/freeradius-server',
  '/usr/local/opt/freeradius-server',
].filter(Boolean);

export function findFreeRadius() {
  // RADISH_TEST_NO_FREERADIUS=1 runs the suite as the plain Node CI job does (no radiusd).
  if (process.env.RADISH_TEST_NO_FREERADIUS === '1') return null;
  for (const prefix of FREERADIUS_CANDIDATES) {
    for (const bin of ['sbin/radiusd', 'bin/radiusd']) {
      if (fs.existsSync(path.join(prefix, bin))) {
        return { bin: path.join(prefix, bin), libDir: path.join(prefix, 'lib'), dictDir: path.join(prefix, 'share/freeradius') };
      }
    }
  }
  return null;
}

export async function testConfig(overrides = {}) {
  const dataDir = tempDir();
  const freeradius = findFreeRadius();
  const config = loadConfig({
    RADISH_DATA_DIR: dataDir, RADISH_RUN_DIR: path.join(dataDir, 'run'), RADISH_SECURE_COOKIES: 'false',
    RADISH_HTTP_HOST: '127.0.0.1', RADISH_TACACS_HOST: '127.0.0.1',
    RADISH_HTTP_PORT: String(await freePort()), RADISH_INTERNAL_PORT: String(await freePort()),
    RADISH_TACACS_PORT: String(await freePort()), RADISH_OIDC_PORT: String(await freePort()), RADISH_OIDC_HOST: '127.0.0.1', RADISH_RADIUS_AUTH_PORT: String(await freePort()), RADISH_RADIUS_ACCT_PORT: String(await freePort()),
    RADISH_SECRET_KEY: crypto.randomBytes(32).toString('hex'), RADISH_SETUP_TOKEN: 'test-setup-token', RADISH_SEED: 'lab',
    RADISH_RADIUS_ENABLED: freeradius ? 'true' : 'false',
    ...(freeradius ? { RADISH_RADIUSD_BIN: freeradius.bin, RADISH_RADIUSD_LIBDIR: freeradius.libDir, RADISH_RADIUSD_DICTDIR: freeradius.dictDir } : {}),
  });
  return { ...config, ...overrides, freeradiusFound: Boolean(freeradius) };
}

export const quietLog = { log() {}, warn() {}, error() {} };

// Minimal cookie-keeping API client for the web tests.
export function client(baseUrl) {
  let cookie = '';
  let csrf = '';
  async function call(method, pathname, body) {
    const headers = { 'content-type': 'application/json' };
    if (cookie) headers.cookie = cookie;
    if (csrf && method !== 'GET') headers['x-csrf-token'] = csrf;
    const response = await fetch(baseUrl + pathname, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const setCookie = response.headers.get('set-cookie');
    if (setCookie) cookie = setCookie.split(';')[0];
    const text = await response.text();
    let data;
    try { data = JSON.parse(text); } catch { data = text; }
    if (data?.csrf) csrf = data.csrf;
    return { status: response.status, data, headers: response.headers };
  }
  return { get: (p) => call('GET', p), post: (p, b = {}) => call('POST', p, b), put: (p, b = {}) => call('PUT', p, b), del: (p) => call('DELETE', p, {}), setCsrf: (v) => { csrf = v; } };
}
