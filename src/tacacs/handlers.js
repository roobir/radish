// TACACS+ decisions: login and enable authentication, session/command authorization and
// accounting. Each handler gets a parsed request, asks the policy engine, logs the outcome
// and returns the reply body. The socket plumbing lives in server.js.
import { AUTHEN_SERVICE, AUTHEN_TYPE, AUTHOR_STATUS, ACCT_FLAG, ACCT_STATUS, buildAuthorReply, buildAcctReply } from './packet.js';
import { splitCommand, authorizeCommand } from '../policy/commands.js';
import { deviceContext } from '../devices.js';

const argValue = (args, name) => args.find((arg) => arg.name === name)?.value;

export function createTacacsHandlers({ engine, identity, logs }) {
  const context = (device, request, extra = {}) => ({
    request: { protocol: 'tacacs', service: 'device-admin', method: extra.method ?? 'ascii' },
    device: deviceContext(device),
    identity: { username: request.user },
    endpoint: {},
    radius: {},
    tacacs: { service: extra.service ?? '', cmd: extra.cmd ?? '', port: request.port, remote_address: request.remoteAddress, priv_lvl: request.privLvl },
  });

  const log = (kind, outcome, device, request, decision, started, extra = {}) => logs.record({
    protocol: 'tacacs', kind, outcome, username: request.user, device: device.name, device_ip: device.ip,
    endpoint: request.remoteAddress, policy_set: decision?.policySet, rule: decision?.rule, profile: decision?.profile,
    identity_source: decision?.identitySource, reason: extra.reason ?? decision?.reason ?? '',
    detail: { steps: decision?.steps ?? [], request: { port: request.port, priv_lvl: request.privLvl, ...extra.request }, response: extra.response ?? {} },
    duration_ms: Date.now() - started,
  });

  // Login (service login) or enable (service enable). Returns {pass, message}.
  async function authenticate(device, request, password) {
    const started = Date.now();
    const service = AUTHEN_SERVICE[request.service] ?? String(request.service);
    const method = service === 'enable' ? 'enable' : AUTHEN_TYPE[request.authenType] ?? 'unknown';
    if (service === 'enable') {
      const decision = await engine.decide(context(device, request, { method }), { mode: 'lookup' });
      const enable = identity.checkEnable(request.user, password);
      let ok = decision.outcome === 'accept' && (enable.known ? enable.ok : false);
      if (decision.outcome === 'accept' && !enable.known) {
        const viaSources = await engine.decide(context(device, request, { method }), { mode: 'password', password });
        ok = viaSources.outcome === 'accept';
      }
      const maxPriv = decision.shellProfile?.max_priv ?? 0;
      const privOk = request.privLvl <= maxPriv;
      const reason = !ok ? decision.reason || (enable.locked ? 'Account is locked after repeated wrong passwords' : 'Enable password wrong') : privOk ? '' : `Requested privilege ${request.privLvl} exceeds the shell profile maximum ${maxPriv}`;
      const pass = ok && privOk;
      decision.steps.push(pass ? `Enable to privilege ${request.privLvl} granted` : `Enable refused: ${reason}`);
      log('authentication', pass ? 'pass' : 'fail', device, request, decision, started, { reason, request: { service, method } });
      return { pass, message: pass ? '' : 'Enable refused' };
    }
    const decision = await engine.decide(context(device, request, { method }), { mode: 'password', password });
    const pass = decision.outcome === 'accept';
    log('authentication', pass ? 'pass' : 'fail', device, request, decision, started, { request: { service, method } });
    return { pass, message: pass ? '' : 'Authentication failed' };
  }

  async function authorize(device, request) {
    const started = Date.now();
    const service = argValue(request.args, 'service') ?? '';
    const { command, args, line } = splitCommand(request.args);
    const decision = await engine.decide(context(device, request, { method: 'authorization', service, cmd: command }), { mode: 'lookup' });
    const requestDetail = { service, protocol: argValue(request.args, 'protocol') ?? '', command: line, args: request.args.map((a) => `${a.name}=${a.value}`) };
    if (decision.outcome !== 'accept') {
      log(command ? 'command' : 'authorization', 'fail', device, request, decision, started, { request: requestDetail });
      return buildAuthorReply(AUTHOR_STATUS.FAIL, [], decision.reason);
    }
    if (command) {
      const verdict = authorizeCommand(decision.commandSet, command, args);
      decision.steps.push(`Command '${line}': ${verdict.permit ? 'PERMIT' : 'DENY'} (${verdict.rule})`);
      log('command', verdict.permit ? 'pass' : 'fail', device, request, decision, started, {
        reason: verdict.permit ? '' : `Command denied by ${decision.commandSet?.name}: ${verdict.rule}`, request: requestDetail,
      });
      return buildAuthorReply(verdict.permit ? AUTHOR_STATUS.PASS_ADD : AUTHOR_STATUS.FAIL, [], verdict.permit ? '' : 'Command not authorized');
    }
    const profile = decision.shellProfile;
    const reply = profile.attributes.map((attr) => ({ name: attr.name, value: String(attr.value), optional: Boolean(attr.optional) }));
    if (service === 'shell' && !reply.some((attr) => attr.name === 'priv-lvl')) reply.unshift({ name: 'priv-lvl', value: String(profile.default_priv), optional: false });
    log('authorization', 'pass', device, request, decision, started, { request: requestDetail, response: { args: reply.map((a) => `${a.name}${a.optional ? '*' : '='}${a.value}`) } });
    return buildAuthorReply(AUTHOR_STATUS.PASS_ADD, reply);
  }

  function account(device, request) {
    const kind = request.flags & ACCT_FLAG.START ? 'start' : request.flags & ACCT_FLAG.STOP ? 'stop' : 'watchdog';
    const { line } = splitCommand(request.args);
    logs.record({
      protocol: 'tacacs', kind: 'accounting', outcome: 'info', username: request.user, device: device.name, device_ip: device.ip,
      endpoint: request.remoteAddress, reason: line ? `${kind}: ${line}` : `${kind}: ${argValue(request.args, 'service') ?? 'session'}`,
      detail: { request: { record: kind, port: request.port, priv_lvl: request.privLvl, args: request.args.map((a) => `${a.name}=${a.value}`) } },
    });
    return buildAcctReply(ACCT_STATUS.SUCCESS);
  }

  return { authenticate, authorize, account };
}
