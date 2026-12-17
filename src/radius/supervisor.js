// Runs FreeRADIUS (radiusd -f) as a child of the Radish process: writes the raddb, starts it,
// keeps the last output lines for the GUI, and restarts it with back-off if it exits.
// Radish is the only process in the container, so there is no shell or init system to lean on.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { writeRaddb } from './raddb.js';

const KEEP_LINES = 200;
// A run this long counts as healthy: the next crash restarts after 2 s again, not after the
// back-off earlier crashes built up (restarts stays the lifetime total for the GUI and metrics).
const STABLE_RUN_MS = 10 * 60_000;

export function createSupervisor({ config, restBase, certs, log = console, stableRunMs = STABLE_RUN_MS }) {
  const state = { running: false, pid: null, restarts: 0, startedAt: null, lastExit: null, lines: [], enabled: config.radiusEnabled };
  let child = null;
  let stopping = false;
  let timer = null;
  let crashesInRow = 0;

  const remember = (text) => {
    for (const line of text.split('\n').filter(Boolean)) {
      state.lines.push(line);
      if (state.lines.length > KEEP_LINES) state.lines.shift();
      if (/error|fail|refusing|unknown|invalid/i.test(line)) log.warn(`radiusd: ${line}`);
    }
  };

  function start() {
    if (!state.enabled) return;
    if (!fs.existsSync(config.freeradius.bin)) {
      state.lastExit = `radiusd not found at ${config.freeradius.bin}; RADIUS is off (TACACS+ and the GUI still work)`;
      log.warn(`radish: ${state.lastExit}`);
      return;
    }
    const raddb = writeRaddb({ runDir: config.runDir, libDir: config.freeradius.libDir, restBase, certs: certs(),
      authPort: config.radiusAuthPort, acctPort: config.radiusAcctPort });
    const args = ['-f', '-l', 'stdout', '-d', raddb, '-D', config.freeradius.dictDir, ...(config.radiusDebug ? ['-X'] : [])];
    child = spawn(config.freeradius.bin, args, {
      env: { LD_LIBRARY_PATH: config.freeradius.libDir, DYLD_LIBRARY_PATH: config.freeradius.libDir },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    Object.assign(state, { running: true, pid: child.pid, startedAt: new Date().toISOString() });
    child.stdout.on('data', (chunk) => remember(chunk.toString()));
    child.stderr.on('data', (chunk) => remember(chunk.toString()));
    child.on('error', (error) => remember(`spawn failed: ${error.message}`));
    child.on('exit', (code, signal) => {
      const ranMs = Date.now() - Date.parse(state.startedAt);
      Object.assign(state, { running: false, pid: null, lastExit: `exited with ${signal ?? `code ${code}`} at ${new Date().toISOString()}` });
      child = null;
      if (stopping) return;
      state.restarts += 1;
      crashesInRow = ranMs >= stableRunMs ? 1 : crashesInRow + 1;
      const delay = Math.min(30_000, 1000 * 2 ** Math.min(crashesInRow, 5));
      log.error(`radish: radiusd ${state.lastExit}; restarting in ${delay / 1000}s`);
      timer = setTimeout(start, delay);
    });
  }

  function stop() {
    stopping = true;
    clearTimeout(timer);
    if (!child) return Promise.resolve();
    return new Promise((resolve) => {
      child.once('exit', resolve);
      child.kill('SIGTERM');
      setTimeout(() => child?.kill('SIGKILL'), 5000).unref();
    });
  }

  async function restart() {
    await stop();
    stopping = false;
    start();
  }

  return { start, stop, restart, status: () => ({ ...state, lines: state.lines.slice(-50) }) };
}
