// Local security scan: the same scanners the codescan gate runs in CI, on this machine.
//   npm run scan            every scanner that is installed (missing ones are reported, not fatal)
//   npm run scan -- --strict  a missing scanner also fails
// Scanners: npm audit, Trivy (vulnerabilities, secrets, misconfiguration), gitleaks (git
// history), Semgrep CE (same rule packs as CI), hadolint (Dockerfile), actionlint (GitHub workflows,
// when present) and the house rule that
// source files stay at or under 150 lines unless they carry a size-exception.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';

const { values } = parseArgs({ options: { strict: { type: 'boolean', default: false } } });
const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const results = [];

function run(name, command, args) {
  const probe = spawnSync(command, ['--version'], { encoding: 'utf8' });
  if (probe.error) { results.push({ name, status: values.strict ? 'FAIL' : 'SKIP', note: `${command} not installed` }); return; }
  console.log(`\n── ${name}: ${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit' });
  results.push({ name, status: result.status === 0 ? 'PASS' : 'FAIL', note: `exit ${result.status}` });
}

function fileSizes() {
  const offenders = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) { if (!['node_modules', '.git', 'data'].includes(entry.name)) walk(full); continue; }
      if (!/\.(m?js|cjs|ts|css|sh)$/.test(entry.name) && entry.name !== 'Dockerfile') continue; // as in home-coding-standard checks.json
      const text = fs.readFileSync(full, 'utf8');
      const lines = text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
      if (lines > 150 && !text.includes('size-exception:')) offenders.push(`${path.relative(root, full)} (${lines} lines)`);
    }
  };
  walk(root);
  results.push({ name: 'file size <= 150', status: offenders.length ? 'FAIL' : 'PASS', note: offenders.join(', ') || 'all files' });
}

run('npm audit', 'npm', ['audit', '--audit-level=high']);
run('trivy vulnerabilities', 'trivy', ['fs', '--quiet', '--exit-code', '1', '--scanners', 'vuln', '--severity', 'HIGH,CRITICAL', '--skip-dirs', 'node_modules', '.']);
run('trivy secrets', 'trivy', ['fs', '--quiet', '--exit-code', '1', '--scanners', 'secret', '--secret-config', 'trivy-secret.yaml', '--skip-dirs', 'node_modules', '.']);
run('trivy secrets (test/)', 'trivy', ['fs', '--quiet', '--exit-code', '1', '--scanners', 'secret', '--secret-config', 'trivy-secret.yaml', 'test']);
run('trivy misconfiguration', 'trivy', ['fs', '--quiet', '--exit-code', '1', '--scanners', 'misconfig', '--severity', 'HIGH,CRITICAL', '--skip-dirs', 'node_modules', '.']);
run('gitleaks (history)', 'gitleaks', ['git', '--no-banner', '--redact', '--config', '.gitleaks.toml', '.']);
run('gitleaks (uncommitted files)', 'gitleaks', ['dir', '--no-banner', '--redact', '--config', '.gitleaks.toml', '.']);
run('semgrep', 'semgrep', ['scan', '--metrics=off', '--error', '--quiet', '--config', 'p/javascript', '--config', 'p/nodejs', '--config', 'p/command-injection',
  '--config', 'p/security-audit', '--config', 'p/secrets', '--exclude', 'node_modules', '.']);
run('hadolint', 'hadolint', ['--failure-threshold', 'warning', 'Dockerfile']);
if (fs.existsSync(path.join(root, '.github/workflows'))) run('actionlint (GitHub workflows)', 'actionlint', []);
fileSizes();

console.log('\n── summary');
for (const r of results) console.log(`${r.status.padEnd(5)} ${r.name.padEnd(26)} ${r.note}`);
if (results.some((r) => r.status === 'FAIL')) process.exitCode = 1;
