// Image self-check: writes a throwaway raddb and EAP certificates and runs `radiusd -C`
// (load every module, check the config, exit). Run in the scratch image during the build, so
// a library or OpenSSL provider missing from the distroless root fails the build, not the pod.
//   node src/selfcheck.js        (exit code = radiusd's)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { loadConfig } from './config.js';
import { createCertificateStore } from './radius/certificates.js';
import { writeRaddb } from './radius/raddb.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'radish-selfcheck-'));
const config = loadConfig({ ...process.env, RADISH_DATA_DIR: dir, RADISH_RUN_DIR: path.join(dir, 'run') });
const certs = createCertificateStore({ dataDir: dir }).ensure();
const raddb = writeRaddb({
  runDir: config.runDir, libDir: config.freeradius.libDir, restBase: 'http://127.0.0.1:1/radius/selfcheck', certs,
  authPort: config.radiusAuthPort, acctPort: config.radiusAcctPort,
});
const result = spawnSync(config.freeradius.bin, ['-C', '-l', 'stdout', '-d', raddb, '-D', config.freeradius.dictDir], {
  env: { LD_LIBRARY_PATH: config.freeradius.libDir, DYLD_LIBRARY_PATH: config.freeradius.libDir }, encoding: 'utf8',
});
if (result.error) {
  console.error(`selfcheck: cannot run ${config.freeradius.bin}: ${result.error.message}`);
  process.exit(1);
}
process.stdout.write(result.stdout);
process.stderr.write(result.stderr);
console.log(`selfcheck: radiusd -C exited ${result.status}`);
fs.rmSync(dir, { recursive: true, force: true });
process.exit(result.status ?? 1);
