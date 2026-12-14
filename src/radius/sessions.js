// Live RADIUS sessions from accounting records, plus Change of Authorization (RFC 5176):
// "reauthenticate" (Cisco subscriber command) and "disconnect" sent to the device's CoA port.
import { CODE, send } from './packet.js';
import { normalizeMac } from '../policy/identity.js';

const CISCO_VENDOR = 9;
const CISCO_AVPAIR = 1;

export function createSessions({ db, devices, logs, sender = send }) {
  function update(attributes, device) {
    const sessionId = String(attributes['Acct-Session-Id'] ?? '');
    if (!sessionId) return;
    const status = String(attributes['Acct-Status-Type'] ?? '');
    const stamp = new Date().toISOString();
    const values = {
      username: String(attributes['User-Name'] ?? ''), device: device?.name ?? 'unknown', device_ip: device?.ip ?? '',
      endpoint: normalizeMac(attributes['Calling-Station-Id']), framed_ip: String(attributes['Framed-IP-Address'] ?? ''),
      nas_port: String(attributes['NAS-Port-Id'] ?? attributes['NAS-Port'] ?? ''),
      input: Number(attributes['Acct-Input-Octets'] ?? 0), output: Number(attributes['Acct-Output-Octets'] ?? 0),
    };
    const key = `${device?.id ?? 0}:${sessionId}`;
    db.run(`INSERT INTO radius_sessions (session_id, username, device, device_ip, endpoint, framed_ip, nas_port, status, started_at, updated_at, stopped_at, input_octets, output_octets)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at,
              framed_ip = CASE WHEN excluded.framed_ip != '' THEN excluded.framed_ip ELSE framed_ip END,
              stopped_at = excluded.stopped_at, input_octets = excluded.input_octets, output_octets = excluded.output_octets`,
    key, values.username, values.device, values.device_ip, values.endpoint, values.framed_ip, values.nas_port,
    status === 'Stop' ? 'stopped' : 'active', stamp, stamp, status === 'Stop' ? stamp : null, values.input, values.output);
  }

  function list({ active = true, limit = 200 } = {}) {
    const where = active ? "WHERE status = 'active'" : '';
    return db.all(`SELECT * FROM radius_sessions ${where} ORDER BY updated_at DESC LIMIT ?`, Math.min(Number(limit) || 200, 1000));
  }

  function prune(hours = 24) {
    const cutoff = new Date(Date.now() - hours * 3_600_000).toISOString();
    db.run("DELETE FROM radius_sessions WHERE (status = 'stopped' AND stopped_at < ?) OR updated_at < ?", cutoff, new Date(Date.now() - 7 * 86_400_000).toISOString());
  }

  async function changeOfAuthorization(sessionKey, action, admin) {
    const session = db.get('SELECT * FROM radius_sessions WHERE session_id = ?', sessionKey);
    if (!session) throw new Error(`session ${sessionKey} not found`);
    const device = devices.findByIp(session.device_ip);
    if (!device?.radiusSecret) throw new Error(`device for session ${sessionKey} is unknown or has no RADIUS secret`);
    const sessionId = sessionKey.slice(sessionKey.indexOf(':') + 1);
    const attributes = [['Acct-Session-Id', sessionId]];
    if (session.username) attributes.push(['User-Name', session.username]);
    if (session.endpoint) attributes.push(['Calling-Station-Id', session.endpoint]);
    const code = action === 'disconnect' ? CODE.DISCONNECT_REQUEST : CODE.COA_REQUEST;
    if (action === 'reauthenticate') attributes.push([26, { vendor: CISCO_VENDOR, type: CISCO_AVPAIR, value: 'subscriber:command=reauthenticate' }]);
    const started = Date.now();
    let outcome = 'fail';
    let reason;
    try {
      const reply = await sender({ host: device.ip, port: device.coaPort, secret: device.radiusSecret, code, attributes });
      outcome = [CODE.COA_ACK, CODE.DISCONNECT_ACK].includes(reply.code) ? 'pass' : 'fail';
      reason = outcome === 'pass' ? `${action} acknowledged` : `${action} refused by the device (NAK)`;
    } catch (error) {
      reason = `${action} failed: ${error.message}`;
    }
    logs.record({ protocol: 'radius', kind: 'coa', outcome, username: session.username, device: device.name, device_ip: device.ip,
      endpoint: session.endpoint, reason, detail: { steps: [`CoA ${action} sent by ${admin} to ${device.ip}:${device.coaPort}`, reason] }, duration_ms: Date.now() - started });
    return { ok: outcome === 'pass', message: reason };
  }

  return { update, list, prune, changeOfAuthorization };
}
