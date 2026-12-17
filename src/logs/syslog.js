// Forwards every auth-log entry to a SIEM over syslog: UDP, TCP or TLS, RFC 5424 with
// structured key=value message, or one JSON object per line. Failures are counted, not thrown,
// so a SIEM outage never blocks a login.
import dgram from 'node:dgram';
import net from 'node:net';
import tls from 'node:tls';
import os from 'node:os';

const FACILITY_AUTH = 10; // authpriv
const SEVERITY = { pass: 6, info: 6, fail: 4 };
const FIELDS = ['protocol', 'kind', 'outcome', 'username', 'device', 'device_ip', 'endpoint', 'policy_set', 'rule', 'profile', 'identity_source', 'reason'];

const quote = (value) => `"${String(value ?? '').replace(/["\\\]]/g, '\\$&')}"`;

export function formatEntry(entry, format = 'rfc5424', hostname = os.hostname()) {
  if (format === 'json') return JSON.stringify({ ts: entry.ts, app: 'radish', ...Object.fromEntries(FIELDS.map((f) => [f, entry[f]])) });
  const priority = FACILITY_AUTH * 8 + (SEVERITY[entry.outcome] ?? 6);
  const data = FIELDS.map((field) => `${field}=${quote(entry[field])}`).join(' ');
  return `<${priority}>1 ${entry.ts} ${hostname} radish - ${entry.kind} [radish@32473 ${data}] ${entry.outcome} ${entry.username} ${entry.reason}`.trim();
}

export function createSyslogForwarder(log = console) {
  let settings = { enabled: false };
  let stream = null;
  const stats = { sent: 0, failed: 0, lastError: '' };
  const udp = dgram.createSocket('udp4');
  udp.on('error', (error) => { stats.failed += 1; stats.lastError = error.message; });
  udp.unref();

  function connectStream() {
    const options = { host: settings.host, port: settings.port };
    // caPem (Settings) replaces the public roots, for a SIEM behind an internal CA.
    const trust = settings.caPem ? { ca: settings.caPem } : {};
    const socket = settings.protocol === 'tls' ? tls.connect({ ...options, ...trust, servername: net.isIP(settings.host) ? undefined : settings.host }) : net.connect(options);
    socket.on('error', (error) => { stats.failed += 1; stats.lastError = error.message; socket.destroy(); stream = null; });
    socket.on('close', () => { stream = null; });
    socket.unref();
    return socket;
  }

  function forward(entry) {
    if (!settings.enabled || !settings.host) return;
    const line = formatEntry(entry, settings.format);
    try {
      if (settings.protocol === 'udp') { udp.send(Buffer.from(line), settings.port, settings.host); stats.sent += 1; return; }
      stream ??= connectStream();
      stream.write(`${Buffer.byteLength(line)} ${line}`); // RFC 6587 octet counting
      stats.sent += 1;
    } catch (error) {
      stats.failed += 1;
      stats.lastError = error.message;
      log.warn(`radish: syslog forward failed: ${error.message}`);
    }
  }

  return {
    forward,
    configure(next) { settings = { ...next }; stream?.destroy(); stream = null; },
    stats: () => ({ ...stats, enabled: Boolean(settings.enabled) }),
  };
}
