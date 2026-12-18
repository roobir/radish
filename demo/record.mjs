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
  // The catalogue down to the Applications (OIDC) category, then the Jenkins guide filled in.
  async 'device-types'(page) {
    await page.goto('/#/devicetypes'); await pause(page, 1400);
    // Jumps, not smooth scrolls: every scrolled frame differs and the GIF size doubles.
    await page.getByText('Applications (OIDC)', { exact: true }).first().evaluate((el) => el.scrollIntoView({ block: 'center' })); await pause(page, 2200);
    await page.getByText('Jenkins', { exact: true }).first().click(); await pause(page, 1800);
    await page.locator('#gf-issuer').pressSequentially('https://sso.example.com', { delay: 35 });
    await page.locator('#gf-appUrl').pressSequentially('https://jenkins.example.com', { delay: 35 });
    await page.locator('#gf-clientId').pressSequentially('jenkins', { delay: 60 }); await pause(page, 500);
    await page.locator('pre.snippet').first().evaluate((el) => el.scrollIntoView({ block: 'start' })); await pause(page, 3200);
    await page.evaluate(() => window.scrollTo({ top: 0 })); await pause(page, 900);
    for (const tab of ['Roles', 'Policy']) { await page.getByRole('tab', { name: tab }).click(); await pause(page, 2300); }
  },
  // Single sign-on: the applications, Radish's sign-in page for Jenkins, back at the app (a plain
  // stand-in page for jenkins.example.com), then the sign-in in Live logs with the role returned.
  async 'single-sign-on'(page, world) {
    await page.route('https://jenkins.example.com/**', (route) => route.fulfill({ contentType: 'text/html',
      body: '<body style="margin:0;display:grid;place-items:center;height:100vh;background:#f4f4f4;font:20px system-ui;color:#222"><div>jenkins.example.com<br><b>Signed in with Radish</b></div></body>' }));
    await page.goto('/#/r/oidc_clients'); await pause(page, 2400);
    const query = new URLSearchParams({ response_type: 'code', client_id: 'jenkins', redirect_uri: 'https://jenkins.example.com/securityRealm/finishLogin', scope: 'openid profile email groups', state: 'tour',
      code_challenge: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', code_challenge_method: 'S256' });
    await page.goto(`${world.oidcBase}/oidc/authorize?${query}`); await pause(page, 1200);
    await page.locator('#username').pressSequentially('ana', { delay: 110 });
    await page.locator('#password').pressSequentially('Demo-Password-1', { delay: 45 }); await pause(page, 400);
    await page.getByRole('button', { name: 'Sign in' }).click(); await pause(page, 1800);
    await page.goto('/#/logs?protocol=oidc&kind=authentication&search=ana'); await pause(page, 1600);
    // The row of ana's own sign-in ("ana" alone: the search also matches dana).
    await page.locator('tbody tr.clickable').filter({ has: page.locator('td:nth-child(4)', { hasText: /^ana$/ }) }).first().click(); await pause(page, 4000);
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

// seconds: how long the scene ran. Closing a context can take far longer than the scene (a
// live-log stream still open), and the video would record that wait as a frozen frame.
function toGif(video, name, seconds) {
  const filter = 'fps=10,scale=1024:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle';
  const gif = path.join(OUT, `${name}.gif`);
  execFileSync('ffmpeg', ['-loglevel', 'error', '-y', '-ss', '0.6', '-t', String(Math.max(seconds - 0.4, 1)), '-i', video, '-vf', filter, gif]);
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
    const started = Date.now();
    await scene(page, world);
    const seconds = (Date.now() - started) / 1000;
    const video = await page.video().path();
    await context.close();
    toGif(video, name, seconds);
  }
} finally {
  await browser.close();
  await world.stop();
  fs.rmSync(TMP, { recursive: true, force: true });
}
