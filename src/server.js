// Radish entrypoint: read the environment, start every service, stop cleanly on SIGTERM
// (Kubernetes) or SIGINT (Ctrl-C). All wiring lives in app.js.
import { loadConfig } from './config.js';
import { createRadish } from './app.js';

const radish = createRadish(loadConfig());
await radish.start();

let stopping = false;
for (const signal of ['SIGTERM', 'SIGINT']) {
  process.on(signal, async () => {
    if (stopping) return;
    stopping = true;
    console.log(`radish: ${signal} received, stopping`);
    await radish.stop();
    process.exit(0);
  });
}
