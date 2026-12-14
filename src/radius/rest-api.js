// The loopback HTTP API FreeRADIUS (rlm_rest) calls for every RADIUS decision.
//   GET  /radius/<token>/client?ip=      dynamic client lookup (shared secret by source IP)
//   POST /radius/<token>/authorize       PAP / MAB: authenticate + authorize in one call
//   POST /radius/<token>/inner           PEAP/TTLS inner tunnel: credentials for MSCHAPv2/PAP
//   POST /radius/<token>/post-auth       after EAP succeeded: authorization result
//   POST /radius/<token>/reject          EAP failure: logged only
//   POST /radius/<token>/accounting      sessions for the Live Sessions page
// 401 = reject, 404 = not found, 204 = ok with nothing to add, 200 + JSON = attributes.
import http from 'node:http';
import { safeEqual } from '../lib/secrets.js';
import { flattenRequest } from './attributes.js';
import { createRadiusDecisions } from './decisions.js';

const MAX_BODY = 256 * 1024;

export function createRadiusRestApi({ token, devices, engine, identity, logs, sessions, log = console }) {
  const decisions = createRadiusDecisions({ devices, engine, identity, logs, sessions });

  const server = http.createServer(async (request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1');
    const [, prefix, given, stage] = url.pathname.split('/');
    const reply = (status, body) => {
      response.writeHead(status, body ? { 'content-type': 'application/json' } : {});
      response.end(body ? JSON.stringify(body) : undefined);
    };
    if (prefix !== 'radius' || !safeEqual(given ?? '', token)) return reply(403);
    try {
      if (request.method === 'GET' && stage === 'client') {
        const result = decisions.client(url.searchParams.get('ip'));
        return result ? reply(200, result) : reply(404);
      }
      if (request.method !== 'POST') return reply(405);
      const attributes = flattenRequest(await readJson(request));
      const query = Object.fromEntries(url.searchParams);
      const handler = { authorize: decisions.authorize, inner: decisions.inner, 'post-auth': decisions.postAuth, reject: decisions.reject, accounting: decisions.accounting }[stage];
      if (!handler) return reply(404);
      const result = await handler(attributes, query);
      return reply(result.status, result.body);
    } catch (error) {
      log.error(`radish: RADIUS ${stage} failed: ${error.stack ?? error.message}`);
      return reply(500);
    }
  });

  return {
    listen: (port) => new Promise((resolve, reject) => {
      // Reject on EADDRINUSE etc.; otherwise a taken port would leave start() waiting forever.
      server.once('error', reject);
      server.listen(port, '127.0.0.1', () => { server.off('error', reject); resolve(server.address()); });
    }),
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    request.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) { reject(new Error('rlm_rest body too large')); request.destroy(); return; }
      chunks.push(chunk);
    });
    request.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      try { resolve(text ? JSON.parse(text) : {}); } catch (error) { reject(new Error(`rlm_rest body is not JSON: ${error.message}`)); }
    });
    request.on('error', reject);
  });
}
