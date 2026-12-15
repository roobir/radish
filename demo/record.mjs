// Records the README animations into ../docs/media/<scene>.gif: Playwright drives Chrome
// against the demo world (world.mjs) with a visible pointer, ffmpeg turns each video into an
// optimised GIF (same settings as labber-pve's demo). Needs FreeRADIUS, Chrome and ffmpeg.
//   npm install && npm run record            every scene
//   npm run record -- live-logs policy       just these
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { chromium } from 'playwright';
import { startWorld } from './world.mjs';

const OUT = path.join(import.meta.dirname, '..', 'docs', 'media');
const TMP = path.join(import.meta.dirname, 'out');
const SIZE = { width: 1280, height: 800 };
const pause = (page, ms) => page.waitForTimeout(ms);

const SCENES = {
  async dashboard(page) { await page.goto('/#/dashboard'); await pause(page, 4500); },
  async 'live-logs'(page) {
    await page.goto('/#/logs'); await pause(page, 5000);
    await page.locator('tbody tr.clickable').first().click(); await pause(page, 3500);
    await page.getByRole('button', { name: 'Close' }).click(); await pause(page, 1200);
  },
  async policy(page) {
    await page.goto('/#/policy'); await pause(page, 2000);
    await page.mouse.wheel(0, 500); await pause(page, 1800);
    await page.mouse.wheel(0, 500); await pause(page, 1500);
  },
  async 'device-types'(page) {
    await page.goto('/#/devicetypes'); await pause(page, 1800);
    await page.getByText('F5 BIG-IP', { exact: true }).first().click(); await pause(page, 2000);
    await page.mouse.wheel(0, 500); await pause(page, 1500);
    for (const tab of ['Roles', 'Policy', 'Device configuration']) { await page.getByRole('tab', { name: tab }).click(); await pause(page, 2200); }
  },
  async simulator(page) {
    await page.goto('/#/simulate'); await pause(page, 1200);
    await page.locator('#s-device').selectOption({ label: 'bigip-edge (f5-bigip)' });
    await page.locator('#s-username').pressSequentially('ana', { delay: 90 });
    await page.getByRole('button', { name: 'Simulate' }).click(); await pause(page, 3500);
  },
};

// A pointer the viewer can follow, drawn into the page.
const POINTER = () => document.addEventListener('DOMContentLoaded', () => {
  const dot = Object.assign(document.createElement('div'), { id: 'demo-pointer' });
  Object.assign(dot.style, { position: 'fixed', width: '16px', height: '16px', borderRadius: '50%', background: 'rgba(255,255,255,.85)', pointerEvents: 'none', zIndex: 2147483647, transform: 'translate(-50%,-50%)', left: '-40px' });
  document.body.append(dot);
  document.addEventListener('mousemove', (e) => { dot.style.left = `${e.clientX}px`; dot.style.top = `${e.clientY}px`; }, true);
});

function toGif(video, name) {
  const filter = 'fps=12,scale=1024:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle';
  const gif = path.join(OUT, `${name}.gif`);
  execFileSync('ffmpeg', ['-loglevel', 'error', '-y', '-ss', '0.6', '-i', video, '-vf', filter, gif]);
  console.log(`${name}: ${gif} (${(fs.statSync(gif).size / 1e6).toFixed(1)} MB)`);
}

const world = await startWorld();
const browser = await chromium.launch({ channel: 'chrome' });
try {
  fs.mkdirSync(OUT, { recursive: true });
  const login = await browser.newContext({ baseURL: world.base });
  await login.request.post('/api/login', { data: { username: 'admin', password: 'Demo-Admin-Pass-1' } });
  const storageState = await login.storageState();
  await login.close();
  world.traffic(true);
  const wanted = process.argv.slice(2);
  for (const [name, scene] of Object.entries(SCENES)) {
    if (wanted.length && !wanted.includes(name)) continue;
    fs.rmSync(TMP, { recursive: true, force: true });
    const context = await browser.newContext({ baseURL: world.base, viewport: SIZE, storageState, recordVideo: { dir: TMP, size: SIZE } });
    await context.addInitScript(POINTER);
    const page = await context.newPage();
    await scene(page);
    const video = await page.video().path();
    await context.close();
    toGif(video, name);
  }
} finally {
  await browser.close();
  await world.stop();
  fs.rmSync(TMP, { recursive: true, force: true });
}
