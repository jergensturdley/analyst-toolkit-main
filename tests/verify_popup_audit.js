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


// Browser-like Worker for the vm sandbox, backed by a real worker_threads
// thread so terminate() really stops a runaway regex. Wraps the production
// worker file with a tiny self/postMessage shim.
function makeHarnessWorkerClass(root) {
  const { Worker: NodeWorker } = require('worker_threads');
  return class HarnessWorker {
    constructor(url) {
      HarnessWorker.created = (HarnessWorker.created || 0) + 1;
      const file = path.join(root, String(url).replace(/^.*\//, ''));
      const shim = "const { parentPort } = require('worker_threads');\n" +
        'const self = globalThis;\n' +
        'self.postMessage = (d) => parentPort.postMessage(d);\n' +
        "parentPort.on('message', (d) => { if (typeof self.onmessage === 'function') self.onmessage({ data: d }); });\n";
      this._w = new NodeWorker(shim + fs.readFileSync(file, 'utf8'), { eval: true });
      this._w.on('message', (d) => { if (this.onmessage) this.onmessage({ data: d }); });
      this._w.on('error', (e) => { if (this.onerror) this.onerror(e); });
      this.terminated = false;
    }
    postMessage(d) { this._w.postMessage(d); }
    terminate() { this.terminated = true; HarnessWorker.terminated = (HarnessWorker.terminated || 0) + 1; this._w.terminate(); }
  };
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

  // ---------------------------------------------------------------- UI-3 / UI-10
  console.log('\n--- UI-3 / UI-10: regex tester ---');

  await test('UI-3 regex_worker.js is listed in the build and package checks', () => {
    for (const f of ['scripts/build-store-package.sh', 'tests/verify_package.sh']) {
      assert.ok(fs.readFileSync(path.join(ROOT, f), 'utf8').includes('regex_worker.js'), f + ' must list regex_worker.js');
    }
    assert.ok(fs.existsSync(path.join(ROOT, 'regex_worker.js')), 'regex_worker.js missing');
  });

  const HarnessWorker = makeHarnessWorkerClass(ROOT);
  globals.Worker = HarnessWorker;
  const setRegex = (pattern, text, flags = 'g') => {
    document.getElementById('regexPatternInput').value = pattern;
    document.getElementById('regexFlagsInput').value = flags;
    document.getElementById('regexTextInput').value = text;
  };

  await test('UI-3 catastrophic pattern runs off-thread and reports a timeout', async () => {
    setRegex('(a+)+$', 'a'.repeat(40) + '!');
    let ticks = 0;
    const iv = setInterval(() => { ticks++; }, 20);
    const t0 = Date.now();
    await toolkit.runRegexTool();
    const elapsed = Date.now() - t0;
    clearInterval(iv);
    const out = document.getElementById('regexResults').innerHTML;
    assert.ok(/timed out/i.test(out), 'timeout row expected: ' + out);
    assert.ok(/timed out/i.test(document.getElementById('regexStatus').textContent));
    assert.ok(elapsed < 2000, 'must give up near the 500 ms budget, took ' + elapsed);
    assert.ok(ticks >= 10, 'main thread must stay responsive (timer ticks: ' + ticks + ')');
    assert.ok(HarnessWorker.terminated >= 1, 'the stuck worker must be terminated');
  });

  await test('UI-3 normal patterns still match through the worker', async () => {
    setRegex('(\\w+)@(\\w+\\.com)', 'foo@bar.com nope baz@qux.com');
    await toolkit.runRegexTool();
    const out = document.getElementById('regexResults').innerHTML;
    assert.ok(out.includes('foo@bar.com') && out.includes('baz@qux.com'), out);
    assert.strictEqual(document.getElementById('regexStatus').textContent, '2 matches');
  });

  await test('UI-3 huge test text is capped and the cap is announced', async () => {
    setRegex('b', 'a'.repeat(250000) + 'b');
    await toolkit.runRegexTool();
    const status = document.getElementById('regexStatus').textContent;
    assert.ok(/capped/.test(status), 'cap must be announced: ' + status);
    assert.ok(/^0 matches/.test(status), 'text past the cap is not searched: ' + status);
  });

  await test('UI-10 capture groups are escaped exactly once', async () => {
    setRegex('a(&)b', 'xa&by');
    await toolkit.runRegexTool();
    const out = document.getElementById('regexResults').innerHTML;
    assert.ok(out.includes('groups: &amp;'), 'group must render as &amp;: ' + out);
    assert.ok(!out.includes('&amp;amp;'), 'double escape: ' + out);
  });

  toolkit._terminateRegexWorker();
  delete globals.Worker;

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
