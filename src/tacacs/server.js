// TACACS+ TCP server (RFC 8907). Frames packets, finds the device by source address, de-obfuscates
// with its key and runs the ASCII/PAP login dialogue, authorization and accounting.
// Single-connect is honoured when the client asks; unknown devices and bad keys are logged.
import net from 'node:net';
import * as packet from './packet.js';
import { cleanIp } from '../devices.js';

const IDLE_TIMEOUT_MS = 120_000;
const MAX_LOGIN_PROMPTS = 3;

export function createTacacsServer({ devices, handlers, logs, log = console }) {
  const server = net.createServer((socket) => handleConnection(socket));
  server.on('error', (error) => log.error(`radish: TACACS+ server error: ${error.message}`));

  function reject(socket, ip, reason, device = null) {
    logs.record({ protocol: 'tacacs', kind: 'connection', outcome: 'fail', device: device?.name ?? 'unknown', device_ip: ip, reason });
    socket.destroy();
  }

  function handleConnection(socket) {
    const ip = cleanIp(socket.remoteAddress);
    const device = devices.findByIp(ip);
    if (!device || !device.tacacsKey) return reject(socket, ip, device ? `Device '${device.name}' has no TACACS+ key configured` : `Unknown network device ${ip}`, device);
    socket.setTimeout(IDLE_TIMEOUT_MS, () => socket.destroy());
    socket.on('error', () => socket.destroy());
    const sessions = new Map();
    let buffer = Buffer.alloc(0);
    let queue = Promise.resolve();

    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= packet.HEADER_LENGTH) {
        const header = packet.parseHeader(buffer);
        if (header.length > packet.MAX_BODY) return reject(socket, ip, 'TACACS+ packet larger than allowed', device);
        if (buffer.length < packet.HEADER_LENGTH + header.length) return;
        const raw = buffer.subarray(packet.HEADER_LENGTH, packet.HEADER_LENGTH + header.length);
        buffer = buffer.subarray(packet.HEADER_LENGTH + header.length);
        queue = queue.then(() => handlePacket(socket, device, sessions, header, raw)).catch((error) => {
          reject(socket, ip, `Invalid TACACS+ packet, check that the shared key matches (${error.message})`, device);
        });
      }
    });
  }

  async function handlePacket(socket, device, sessions, header, raw) {
    if (header.version >> 4 !== 0xc) throw new Error(`unsupported major version 0x${header.version.toString(16)}`);
    if (header.flags & packet.FLAG.UNENCRYPTED) throw new Error('client sent an unobfuscated packet; Radish requires a key');
    const body = packet.obfuscate(raw, header, device.tacacsKey);
    const singleConnect = Boolean(header.flags & packet.FLAG.SINGLE_CONNECT);
    const send = (reply, done) => {
      socket.write(packet.buildPacket(header, header.seq + 1, reply, device.tacacsKey));
      if (done) { sessions.delete(header.sessionId); if (!singleConnect) socket.end(); }
    };

    if (header.type === packet.TYPE.AUTHOR) return send(await handlers.authorize(device, packet.parseAuthorRequest(body)), true);
    if (header.type === packet.TYPE.ACCT) return send(handlers.account(device, packet.parseAcctRequest(body)), true);
    if (header.type !== packet.TYPE.AUTHEN) throw new Error(`unknown packet type ${header.type}`);

    if (header.seq === 1) {
      const start = packet.parseAuthenStart(body);
      const type = packet.AUTHEN_TYPE[start.authenType];
      if (start.action !== 1 || !['ascii', 'pap'].includes(type)) {
        return send(packet.buildAuthenReply(packet.AUTHEN_STATUS.FAIL, `Radish supports ASCII and PAP login only (got ${type ?? start.authenType})`), true);
      }
      if (type === 'pap') return finishLogin(send, device, start, start.data.toString('utf8'));
      const session = { start, prompts: 0, stage: start.user ? 'password' : 'user' };
      sessions.set(header.sessionId, session);
      return promptFor(send, session);
    }
    const session = sessions.get(header.sessionId);
    if (!session) throw new Error(`CONTINUE for unknown session ${header.sessionId}`);
    const reply = packet.parseAuthenContinue(body);
    if (reply.abort) { sessions.delete(header.sessionId); return undefined; }
    if (session.stage === 'user') {
      session.start.user = reply.userMessage.trim();
      session.stage = 'password';
      return promptFor(send, session);
    }
    return finishLogin(send, device, session.start, reply.userMessage);
  }

  function promptFor(send, session) {
    session.prompts += 1;
    if (session.prompts > MAX_LOGIN_PROMPTS) return send(packet.buildAuthenReply(packet.AUTHEN_STATUS.FAIL, 'Too many prompts'), true);
    if (session.stage === 'user') return send(packet.buildAuthenReply(packet.AUTHEN_STATUS.GETUSER, 'Username: '), false);
    const enable = packet.AUTHEN_SERVICE[session.start.service] === 'enable';
    return send(packet.buildAuthenReply(packet.AUTHEN_STATUS.GETPASS, enable ? 'Enable password: ' : 'Password: ', { noEcho: true }), false);
  }

  async function finishLogin(send, device, start, password) {
    const result = await handlers.authenticate(device, start, password);
    send(packet.buildAuthenReply(result.pass ? packet.AUTHEN_STATUS.PASS : packet.AUTHEN_STATUS.FAIL, result.message), true);
  }

  return {
    listen: (port, host) => new Promise((resolve, reject) => {
      // Reject on EADDRINUSE etc.; otherwise a taken port would leave start() waiting forever.
      server.once('error', reject);
      server.listen(port, host, () => { server.off('error', reject); resolve(server.address()); });
    }),
    close: () => new Promise((resolve) => server.close(() => resolve())),
    server,
  };
}
