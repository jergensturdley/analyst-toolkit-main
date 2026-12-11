'use strict';
// Firefox built-in data collection consent for auto-enrich
// (features/data_consent.js + popup glue + Firefox manifest).
// Run with: node tests/verify_data_consent_feat.js
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { loadPopupToolkit } = require('./popup_harness.js');

const ROOT = path.join(__dirname, '..');
let passed = 0;
let failed = 0;
async function test(name, fn) {
  try { await fn(); console.log('[PASS]', name); passed++; }
  catch (e) { console.error('[FAIL]', name); console.error('  ', e && e.message ? e.message : e); failed++; }
}
const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));

// Minimal Firefox 140+ browser.permissions with data_collection support.
function fakeFirefox({ granted = false, answer = true, supportsDataCollection = true } = {}) {
  const state = { granted, requests: 0, removedListeners: [] };
  state.api = {
    getAll: async () => (supportsDataCollection
      ? { permissions: [], origins: [], data_collection: state.granted ? ['websiteContent'] : [] }
      : { permissions: [], origins: [] }),
    contains: async (p) => !!(p && p.data_collection && state.granted),
    request: (p) => {
      state.requests++;
      state.lastRequest = p;
      if (answer) state.granted = true;
      return Promise.resolve(answer);
    },
    onRemoved: { addListener: (fn) => state.removedListeners.push(fn) },
  };
  state.revoke = () => { state.granted = false; state.removedListeners.forEach((fn) => fn({ data_collection: ['websiteContent'] })); };
  return state;
}

async function loadWith(ff) {
  // The harness builds its own sandbox; inject `browser` through the feature
  // module lookup by defining it on globalThis of the vm via a seed hook.
  const kit = await loadPopupToolkit(ROOT, { beforeRun: (sandbox) => { if (ff) sandbox.browser = { permissions: ff.api }; } });
  await tick(50);
  return kit;
}

async function main() {
  const DC = require('../features/data_consent.js');

  await test('module: unsupported when there is no browser.permissions (Chrome)', async () => {
    delete globalThis.browser;
    assert.strictEqual(await DC.detect(), false);
    assert.strictEqual(await DC.request(), false);
  });

  await test('module: unsupported on Firefox < 140 (getAll has no data_collection)', async () => {
    globalThis.browser = { permissions: fakeFirefox({ supportsDataCollection: false }).api };
    assert.strictEqual(await DC.detect(), false);
    delete globalThis.browser;
  });

  await test('module: request asks for exactly websiteContent', async () => {
    const ff = fakeFirefox();
    globalThis.browser = { permissions: ff.api };
    assert.strictEqual(await DC.detect(), true);
    assert.strictEqual(await DC.request(), true);
    assert.deepStrictEqual(ff.lastRequest, { data_collection: ['websiteContent'] });
    assert.strictEqual(await DC.isGranted(), true);
    delete globalThis.browser;
  });

  const harnessSrc = fs.readFileSync(path.join(__dirname, 'popup_harness.js'), 'utf8');
  if (!/beforeRun/.test(harnessSrc)) {
    console.error('[FAIL] popup_harness.js lacks the beforeRun hook these tests need');
    failed++;
  } else {
    await test('popup: turning auto-enrich on requests the Firefox data permission', async () => {
      const ff = fakeFirefox();
      const { toolkit, document } = await loadWith(ff);
      assert.strictEqual(toolkit._dataConsentSupported, true);
      const t = document.getElementById('autoEnrichToggle');
      t.checked = true;
      t._listeners.change({ target: t });
      assert.strictEqual(ff.requests, 1, 'request() must be called synchronously in the handler');
      await tick();
      assert.strictEqual(toolkit.autoEnrich, true);
    });

    await test('popup: declining the Firefox prompt turns auto-enrich back off', async () => {
      const ff = fakeFirefox({ answer: false });
      const { toolkit, document } = await loadWith(ff);
      const t = document.getElementById('autoEnrichToggle');
      t.checked = true;
      t._listeners.change({ target: t });
      await tick();
      assert.strictEqual(toolkit.autoEnrich, false);
      assert.strictEqual(t.checked, false);
    });

    await test('popup: auto-enrich does not send anything once the permission is revoked', async () => {
      const ff = fakeFirefox({ granted: true });
      const { toolkit, globals } = await loadWith(ff);
      const sent = [];
      globals.chrome.runtime.sendMessage = (msg, cb) => { sent.push(msg); if (cb) cb({}); return Promise.resolve({}); };
      toolkit.autoEnrich = true;
      ff.revoke();
      assert.strictEqual(toolkit.autoEnrich, false, 'onRemoved must switch auto-enrich off');
      toolkit.autoEnrich = true; // stale setting from another window
      ff.granted = false;
      await toolkit._autoEnrichResults(toolkit.extractIOCs('8.8.8.8 example.com'));
      assert.strictEqual(sent.length, 0, JSON.stringify(sent));
      assert.strictEqual(toolkit.autoEnrich, false);
    });

    await test('popup: Chrome (no data_collection) keeps the old behaviour, no permission request', async () => {
      const { toolkit, document } = await loadWith(null);
      assert.strictEqual(toolkit._dataConsentSupported, false);
      const t = document.getElementById('autoEnrichToggle');
      t.checked = true;
      t._listeners.change({ target: t });
      await tick();
      assert.strictEqual(toolkit.autoEnrich, true);
    });
  }

  // Real Firefox 160: the Tools cards are <details open>, which fire `toggle`
  // during parse, before loadSettings() has read storage. That early toggle
  // used to call saveSettings() with constructor defaults, so auto-enrich
  // (and every other setting) reset to off on the next popup open.
  await test('popup: a tool-card toggle before settings load does not reset auto-enrich', async () => {
    const seed = { socSettings: { autoEnrich: true, autoAnalyze: false, theme: 'ember' } };
    const { toolkit, storage } = await loadPopupToolkit(ROOT, {
      seed,
      beforeRun: (sandbox) => {
        const local = sandbox.chrome.storage.local;
        const get = local.get;
        // Slow down only loadSettings' read so the toggle lands first.
        local.get = function (keys, cb) {
          if (Array.isArray(keys) && keys.includes('savedIOCInput')) {
            setTimeout(() => get.call(local, keys, cb), 30);
            return;
          }
          return get.call(local, keys, cb);
        };
        setTimeout(() => {
          const card = sandbox.document.getElementById('toolCard_transform');
          card.open = true;
          if (card._listeners.toggle) card._listeners.toggle({ target: card });
        }, 0);
      },
    });
    await tick(60);
    const saved = await new Promise((r) => storage.get(['socSettings'], (x) => r(x.socSettings)));
    assert.strictEqual(toolkit.autoEnrich, true);
    assert.strictEqual(saved.autoEnrich, true, 'stored autoEnrich was overwritten: ' + JSON.stringify(saved));
    assert.strictEqual(saved.autoAnalyze, false);
    assert.strictEqual(saved.theme, 'ember');
  });

  await test('Firefox build declares websiteContent as optional data collection', () => {
    const out = fs.mkdtempSync(path.join(os.tmpdir(), 'atk-ff-'));
    // Run only the manifest rewrite step of the build on a copy.
    const src = fs.readFileSync(path.join(ROOT, 'scripts', 'build-store-package.sh'), 'utf8');
    const m = src.match(/node -e '([\s\S]*?)' "\$STAGING_DIR"/);
    assert.ok(m, 'manifest rewrite step not found in build script');
    fs.copyFileSync(path.join(ROOT, 'manifest.json'), path.join(out, 'manifest.json'));
    execFileSync(process.execPath, ['-e', m[1], out], { stdio: 'pipe' });
    const mf = JSON.parse(fs.readFileSync(path.join(out, 'manifest.json'), 'utf8'));
    assert.deepStrictEqual(mf.browser_specific_settings.gecko.data_collection_permissions,
      { required: ['none'], optional: ['websiteContent'] });
    const chromeMf = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
    assert.ok(!chromeMf.browser_specific_settings, 'Chrome manifest must not carry gecko settings');
  });

  console.log('\nTest Summary:');
  console.log('  Passed:', passed);
  console.log('  Failed:', failed);
  console.log('========================================');
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error('Harness failure:', e); process.exit(1); });
