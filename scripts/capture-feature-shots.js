#!/usr/bin/env node
'use strict';
// Capture the side-panel store screenshot (#9) from the real extension in
// Chromium over CDP: the ?panel=1 layout at side-panel size, docked beside
// the sample alert page it is triaging, composited into one 1280x800 frame.
// Dependency-free (Node >= 22 for the global WebSocket), headless, no
// synthetic OS input. Writes screenshots/09-side-panel.png and
// screenshots/store/screenshot-9.jpg. Shots 1-8 come from
// screenshots/take.js + scripts/make-store-jpegs.sh (full recipe at the top
// of screenshots/take.js).
//
// Usage: node scripts/capture-feature-shots.js [chromium-binary]
//   Default binary: $CHROME_BIN, else the newest Playwright-cached Chromium
//   (Chrome for Testing), else /Applications/Chromium.app. Branded Google
//   Chrome ignores --load-extension, so it will not work. HEADED=1 shows it.

const { spawn, execSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

function defaultChrome() {
  const cache = path.join(os.homedir(), 'Library/Caches/ms-playwright');
  if (fs.existsSync(cache)) {
    const builds = fs.readdirSync(cache).filter((d) => /^chromium-\d+$/.test(d))
      .sort((a, b) => Number(b.split('-')[1]) - Number(a.split('-')[1]));
    for (const b of builds) {
      for (const arch of ['chrome-mac-arm64', 'chrome-mac']) {
        const p = path.join(cache, b, arch, 'Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing');
        if (fs.existsSync(p)) return p;
      }
    }
  }
  return '/Applications/Chromium.app/Contents/MacOS/Chromium';
}

const CHROME = process.argv[2] || process.env.CHROME_BIN || defaultChrome();
const ROOT = path.resolve(__dirname, '..');
// The packaged build (bash scripts/build-store-package.sh), else the checkout.
const EXT = fs.existsSync(path.join(ROOT, 'dist/staging/manifest.json')) ? path.join(ROOT, 'dist/staging') : ROOT;
const PORT = Number(process.env.SHOTS_PORT || 9351);
const TMP = process.env.TMPDIR || os.tmpdir();
const PROFILE = path.join(TMP, 'soc-feature-shots');
const SAMPLE = fs.readFileSync(path.join(ROOT, 'tools/store-assets/sample-alert-v0.7.txt'), 'utf8').trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function openPage(url, metrics) {
  const t = await (await fetch(`http://127.0.0.1:${PORT}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' })).json();
  const ws = new WebSocket(t.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let seq = 0; const pending = new Map(); const logs = [];
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { const p = pending.get(m.id); pending.delete(m.id); m.error ? p.rej(new Error(JSON.stringify(m.error))) : p.res(m.result); }
    else if (m.method === 'Runtime.consoleAPICalled') logs.push(m.params.args.map((a) => a.value ?? a.description ?? '').join(' ').slice(0, 160));
    else if (m.method === 'Runtime.exceptionThrown') logs.push('EXC ' + (m.params.exceptionDetails.exception?.description || '').slice(0, 200));
  };
  const send = (method, params = {}) => new Promise((res, rej) => { const i = ++seq; pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); });
  await send('Runtime.enable'); await send('Page.enable');
  await send('Emulation.setDeviceMetricsOverride', { ...metrics, mobile: false });
  const page = {
    send, logs,
    eval: async (expression) => {
      const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
      if (r.exceptionDetails) throw new Error('eval threw: ' + (r.exceptionDetails.exception?.description || '').slice(0, 200));
      return r.result.value;
    },
    shot: async (file) => {
      const r = await send('Page.captureScreenshot', { format: 'png' });
      fs.writeFileSync(file, Buffer.from(r.data, 'base64'));
    },
    analyze: async () => {
      for (let i = 0; i < 40 && !(await page.eval("!!document.getElementById('iocInput')")); i++) await sleep(250);
      await page.eval(`document.getElementById('iocInput').value = ${JSON.stringify(SAMPLE)}; document.getElementById('analyzeBtn').click(); 'ok'`);
      await sleep(1200);
    },
  };
  await sleep(1000);
  return page;
}

const pad = (input, output) => execSync(
  `ffmpeg -y -v error -i "${input}" -vf "scale=w='min(1280,iw*800/ih)':h='min(800,ih*1280/iw)':flags=lanczos,pad=1280:800:(ow-iw)/2:(oh-ih)/2:color=#0d1117" -q:v 2 "${output}"`);

async function main() {
  if (!fs.existsSync(CHROME)) throw new Error(`no Chromium at ${CHROME}; pass one as the first argument`);
  fs.rmSync(PROFILE, { recursive: true, force: true });
  // Spell-check squiggles are noise in a store shot.
  fs.mkdirSync(path.join(PROFILE, 'Default'), { recursive: true });
  fs.writeFileSync(path.join(PROFILE, 'Default', 'Preferences'), JSON.stringify({ browser: { enable_spellchecking: false } }));
  const chrome = spawn(CHROME, [
    `--remote-debugging-port=${PORT}`, `--user-data-dir=${PROFILE}`,
    `--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
    ...(process.env.HEADED ? [] : ['--headless=new']),
    '--no-first-run', '--window-size=1400,1000', 'about:blank',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });
  const panelRaw = path.join(TMP, 'soc-panel-raw.png');
  const mailRaw = path.join(TMP, 'soc-mail-raw.png');
  try {
    for (let i = 0; i < 40; i++) { try { await fetch(`http://127.0.0.1:${PORT}/json/version`); break; } catch { await sleep(250); } }
    await sleep(1500);
    const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
    // Chrome derives an unpacked extension's ID from the sha256 of its path
    // (first 32 hex chars mapped 0-f -> a-p). Match on it: newer builds run
    // component extensions with their own service workers too.
    const id = require('crypto').createHash('sha256').update(EXT, 'utf8').digest('hex').slice(0, 32)
      .replace(/[0-9a-f]/g, (c) => String.fromCharCode(97 + parseInt(c, 16)));
    if (!list.some((t) => t.url.startsWith(`chrome-extension://${id}/`))) throw new Error('extension service worker not found (did the extension load?)');

    // 09 — side panel: real ?panel=1 layout at panel dimensions.
    const PANEL_W = Number(process.env.PANEL_W || 560);
    const panel = await openPage(`chrome-extension://${id}/popup.html?panel=1`, { width: PANEL_W, height: 800, deviceScaleFactor: 2 });
    await panel.analyze();
    // Known-good rows (badge + reason) do not wrap at side-panel widths and
    // push the list sideways; collapse them with the results' own
    // "Hide known-good" toggle so the shot shows the actionable rows.
    await panel.eval(`(() => { const b = document.getElementById('allowlistHideToggle'); if (b && !b.classList.contains('active')) b.click(); return 'ok'; })()`);
    await sleep(400);
    const overflow = await panel.eval(`[document.documentElement, ...document.querySelectorAll('.tab-content.active, .ioc-list')]
      .filter((e) => e.scrollWidth - e.clientWidth > 1).map((e) => e.id || e.className).join(', ')`);
    if (overflow) throw new Error('panel overflows horizontally: ' + overflow);
    await panel.shot(panelRaw);

    // The composite: the sample alert page beside the panel that triages it.
    const mail = await openPage(`file://${path.join(ROOT, 'tools/store-assets/sample-alert.html')}`, { width: 1280 - PANEL_W, height: 800, deviceScaleFactor: 2 });
    await mail.shot(mailRaw);
    execSync(`ffmpeg -y -v error -i "${mailRaw}" -i "${panelRaw}" -filter_complex "[0]scale=${1280 - PANEL_W}:800:flags=lanczos[m];[1]scale=${PANEL_W}:800:flags=lanczos[p];[m][p]hstack=inputs=2" "${path.join(ROOT, 'screenshots/09-side-panel.png')}"`);

    pad(path.join(ROOT, 'screenshots/09-side-panel.png'), path.join(ROOT, 'screenshots/store/screenshot-9.jpg'));

    for (const p of [panel, mail]) {
      if (p.logs.length) throw new Error('console noise during capture: ' + p.logs.join(' | '));
    }
    console.log('wrote screenshots/09-side-panel.png and screenshots/store/screenshot-9.jpg');
  } finally {
    const exited = new Promise((r) => chrome.once('exit', r));
    chrome.kill('SIGKILL');
    await Promise.race([exited, sleep(5000)]);
    fs.rmSync(PROFILE, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
    for (const f of [panelRaw, mailRaw]) fs.rmSync(f, { force: true });
  }
}

main().catch((e) => { console.error('capture failed:', e.message); process.exit(1); });
