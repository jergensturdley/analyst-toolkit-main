'use strict';
/**
 * SOC Analyst Toolkit - popup audit regression tests (docs/AUDIT-0.6.2.md,
 * UI-1 .. UI-15 plus the urlscan / unknown-category contracts).
 *
 * Loads the real popup.js through tests/popup_harness.js. Each test pins a
 * bug that reproduced on v0.6.2. Run with: node tests/verify_popup_audit.js
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { loadPopupToolkit } = require('./popup_harness.js');

const ROOT = path.join(__dirname, '..');
let passed = 0;
let failed = 0;

function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => {
      console.log('[PASS]', name);
      passed++;
    })
    .catch((e) => {
      console.error('[FAIL]', name);
      console.error('  ', e && e.message ? e.message : e);
      failed++;
    });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Build a fresh SOCToolkit inside an already-loaded harness context, after
// patching prototype methods. Returns the new instance once init settles.
async function freshInstance(kit, patch = {}, settleMs = 80) {
  const Cls = vm.runInContext('SOCToolkit', kit.globals);
  const saved = {};
  for (const [k, v] of Object.entries(patch)) {
    saved[k] = Cls.prototype[k];
    Cls.prototype[k] = v;
  }
  try {
    const inst = new Cls();
    await sleep(settleMs);
    return inst;
  } finally {
    for (const [k, v] of Object.entries(saved)) Cls.prototype[k] = v;
  }
}

const withNotes = (toolkit, fn) => {
  const notes = [];
  const original = toolkit.showNotification;
  toolkit.showNotification = (msg, type) => notes.push(String(msg) + (type ? ` (${type})` : ''));
  return Promise.resolve()
    .then(fn)
    .finally(() => { toolkit.showNotification = original; })
    .then(() => notes);
};

// Async throws from popup.js (e.g. inside init) count as failures instead of
// killing the run, so every regression still reports.
process.on('uncaughtException', (e) => {
  console.error('[FAIL] uncaught exception:', e && e.message ? e.message : e);
  failed++;
});
process.on('unhandledRejection', (e) => {
  console.error('[FAIL] unhandled rejection:', e && e.message ? e.message : e);
  failed++;
});

async function main() {
  console.log('=== SOC Analyst Toolkit - popup audit regression tests ===\n');

  const kit = await loadPopupToolkit(ROOT);
  const { toolkit, document, storage, globals } = kit;

  // ---------------------------------------------------------------- UI-1
  console.log('--- UI-1: init survives bad stored data ---');

  await test('UI-1 escapeHtml coerces non-strings instead of throwing', () => {
    assert.strictEqual(toolkit.escapeHtml(5), '5');
    assert.strictEqual(toolkit.escapeHtml(0), '0');
    assert.strictEqual(toolkit.escapeHtml(null), '');
    assert.strictEqual(toolkit.escapeHtml(undefined), '');
    assert.strictEqual(toolkit.escapeHtml(false), 'false');
    assert.strictEqual(toolkit.escapeHtml({ toString: () => '<b>' }), '&lt;b&gt;');
  });

  await test('UI-1 snippet with numeric name / object content does not kill init', async () => {
    const bad = await loadPopupToolkit(ROOT, {
      seed: {
        snippets: [{ name: 1, content: { a: 1 } }, 5, null, { name: { x: 1 }, content: ['l1', 'l2'] }],
        customOsintSources: [{ name: 'Intel', types: 'all', url: 'https://intel.example/?q={{IOC}}' }],
      },
    });
    const t = bad.toolkit;
    assert.strictEqual(t.snippets.length, 2, 'non-object entries dropped: ' + JSON.stringify(t.snippets));
    assert.strictEqual(t.snippets[0].name, '1');
    assert.strictEqual(t.snippets[0].content, '{"a":1}');
    assert.strictEqual(t.snippets[1].content, 'l1\nl2');
    assert.ok(bad.document.getElementById('osintSourcesList').innerHTML.includes('Intel'),
      'OSINT sources must still render after the bad snippet');
    assert.ok(bad.document.getElementById('snippetList').innerHTML.includes('snippet-item'),
      'snippet list must render');
    t.searchSnippets('l1'); // used to throw on non-string fields
  });

  await test('UI-1 snippet import coerces name/content and drops non-objects', async () => {
    const importFn = vm.runInContext('importSnippetsPreset', globals);
    storage.remove(['snippets']);
    importFn('internal', { merge: false });
    const input = document.__lastCreated;
    assert.ok(typeof input.onchange === 'function', 'file input onchange not wired');
    input.onchange({ target: { files: [{ __text: JSON.stringify([{ name: 42, content: { x: 1 } }, 'junk', 7]) }] } });
    await sleep(10);
    const stored = await new Promise((resolve) => storage.get(['snippets'], resolve));
    assert.strictEqual(stored.snippets.length, 1, JSON.stringify(stored.snippets));
    assert.strictEqual(stored.snippets[0].name, '42');
    assert.strictEqual(stored.snippets[0].content, '{"x":1}');
    storage.remove(['snippets']);
    toolkit.snippets = [];
  });

  await test('UI-1 a throwing init step is logged and the rest of init continues', async () => {
    const origErr = console.error;
    const logged = [];
    console.error = (...a) => logged.push(a.join(' '));
    let inst;
    try {
      inst = await freshInstance(kit, {
        displaySnippets() { throw new Error('boom'); },
        checkPendingAnalysis() { this.__pendingRan = true; },
      });
    } finally {
      console.error = origErr;
    }
    assert.strictEqual(inst.__pendingRan, true, 'pending analysis must still run');
    assert.ok(logged.some((l) => /render snippets/.test(l) && /boom/.test(l)), 'failure must be logged: ' + logged.join(' | '));
  });

  // ---------------------------------------------------------------- UI-2
  console.log('\n--- UI-2: TLDs load before pending analysis ---');

  await test('UI-2 context-menu analysis sees the full TLD list', async () => {
    const fullTlds = toolkit.tlds; // harness seeds the real tlds.js
    assert.ok(fullTlds.size > 100);
    const origSend = globals.chrome.runtime.sendMessage;
    globals.chrome.runtime.sendMessage = async (msg) => (msg && msg.action === 'getPendingAnalysis'
      ? { text: 'evil.xyz login.top a.online b.club c.com d.shop' }
      : null);
    let inst;
    try {
      inst = await freshInstance(kit, {
        // Stand-in for the dynamic import('./tlds.js'), which the vm cannot run.
        async loadTlds() { await sleep(5); this.tlds = fullTlds; },
      });
    } finally {
      globals.chrome.runtime.sendMessage = origSend;
    }
    const values = JSON.stringify((inst.lastIOCs || []).map((i) => i.value).sort());
    assert.strictEqual(values, JSON.stringify(['a.online', 'b.club', 'c.com', 'd.shop', 'evil.xyz', 'login.top']));
    document.getElementById('iocInput').value = '';
  });

  console.log('\nTest Summary:');
  console.log('  Passed:', passed);
  console.log('  Failed:', failed);
  console.log('========================================');
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => {
  console.error('Harness failure:', e);
  process.exit(1);
});
