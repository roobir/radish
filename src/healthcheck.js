// Container HEALTHCHECK without a shell or curl: exits 0 when the GUI answers /healthz.
const port = process.env.RADISH_HTTP_PORT ?? '8080';
try {
  const response = await fetch(`http://127.0.0.1:${port}/healthz`, { signal: AbortSignal.timeout(3000) });
  process.exit(response.ok ? 0 : 1);
} catch {
  process.exit(1);
}
