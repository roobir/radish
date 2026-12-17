// Every environment variable Radish reads, in one place, with its default.
// The container sets RADISH_* for k3s; `npm run dev` sets a local data dir.
import path from 'node:path';
import { parseTrustedProxies } from './web/client-ip.js';

const bool = (value, fallback) => (value === undefined || value === '' ? fallback : /^(1|true|yes|on)$/i.test(value));
const int = (value, fallback) => (value === undefined || value === '' ? fallback : Number.parseInt(value, 10));

export function loadConfig(env = process.env) {
  const dataDir = path.resolve(env.RADISH_DATA_DIR ?? '/data');
  const freeradiusPrefix = env.RADISH_FREERADIUS_PREFIX ?? '/opt/freeradius';
  return {
    dataDir,
    runDir: path.resolve(env.RADISH_RUN_DIR ?? path.join(env.TMPDIR ?? '/tmp', 'radish')),
    httpHost: env.RADISH_HTTP_HOST ?? '0.0.0.0',
    httpPort: int(env.RADISH_HTTP_PORT, 8080),
    // FreeRADIUS calls the policy engine here; loopback only, protected by a per-boot token.
    internalPort: int(env.RADISH_INTERNAL_PORT, 18081),
    tacacsHost: env.RADISH_TACACS_HOST ?? '0.0.0.0',
    tacacsPort: int(env.RADISH_TACACS_PORT, 4949),
    radiusAuthPort: int(env.RADISH_RADIUS_AUTH_PORT, 1812),
    radiusAcctPort: int(env.RADISH_RADIUS_ACCT_PORT, 1813),
    radiusEnabled: bool(env.RADISH_RADIUS_ENABLED, true),
    radiusDebug: bool(env.RADISH_RADIUS_DEBUG, false),
    freeradius: {
      bin: env.RADISH_RADIUSD_BIN ?? path.join(freeradiusPrefix, 'sbin/radiusd'),
      libDir: env.RADISH_RADIUSD_LIBDIR ?? path.join(freeradiusPrefix, 'lib'),
      dictDir: env.RADISH_RADIUSD_DICTDIR ?? path.join(freeradiusPrefix, 'share/freeradius'),
    },
    secureCookies: bool(env.RADISH_SECURE_COOKIES, true),
    sessionHours: int(env.RADISH_SESSION_HOURS, 8),
    // 32-byte key (hex or base64) that encrypts shared secrets and bind passwords at rest.
    secretKey: env.RADISH_SECRET_KEY ?? '',
    setupToken: env.RADISH_SETUP_TOKEN ?? '',
    seed: env.RADISH_SEED ?? 'lab',
    logRetentionDays: int(env.RADISH_LOG_RETENTION_DAYS, 30),
    metricsToken: env.RADISH_METRICS_TOKEN ?? '',
    publicUrl: env.RADISH_PUBLIC_URL ?? '',
    // Ingress / reverse proxies whose X-Forwarded-For is believed (IPs or CIDRs, comma separated).
    trustedProxies: parseTrustedProxies(env.RADISH_TRUSTED_PROXIES ?? ''),
  };
}
