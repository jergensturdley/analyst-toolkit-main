'use strict';
/**
 * UI polish regressions:
 *   - Cases card: after "Save as new" (and Open) the list marks the case the
 *     header names as (open), not the previously open one.
 * Run with: node tests/verify_uipolish_feat.js
 */

const assert = require('assert');
const path = require('path');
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
      console.error('  ', e && e.stack ? e.stack : e);
      failed++;
    });
}

// Ids of the rows the Cases list marks (open), parsed from the rendered HTML.
function openRows(doc) {
  const html = doc.getElementById('casesList').innerHTML;
  const ids = [];
  for (const m of html.matchAll(/data-case-row="([^"]+)"[\s\S]*?(?=data-case-row="|$)/g)) {
    if (m[0].includes('<b>(open)</b>')) ids.push(m[1]);
  }
  return ids;
}

async function main() {
  console.log('--- Cases: open marker follows the open case ---');

  await test('Save as new: list marks the new case (open), header names it, old case unmarked', async () => {
    const t = await loadPopupToolkit(ROOT);
    const tk = t.toolkit;
    const doc = t.document;
    doc.getElementById('iocInput').value = '8.8.8.8 evil.com';
    tk.analyzeIOCs();
    doc.getElementById('caseNameInput').value = 'Old';
    const a = await tk._casesSave(false);
    assert.deepStrictEqual(openRows(doc), [a.id], 'first save marks its case');

    doc.getElementById('iocInput').value = '1.1.1.1 other.example';
    tk.analyzeIOCs();
    doc.getElementById('caseNameInput').value = 'New';
    const b = await tk._casesSave(true);
    assert.notStrictEqual(a.id, b.id);
    assert.strictEqual(tk._activeCaseId, b.id, 'open-case id moves to the new case');
    assert.strictEqual(doc.getElementById('casesActiveLabel').textContent, 'Open: New');
    assert.deepStrictEqual(openRows(doc), [b.id], 'list marks only the new case (open)');

    // Later events land on the new case, not the old one.
    const oldEvents = tk._cases.find((c) => c.id === a.id).events.length;
    tk.analyzeIOCs();
    await new Promise((r) => setTimeout(r, 20));
    assert.strictEqual(tk._cases.find((c) => c.id === a.id).events.length, oldEvents, 'old case untouched');
    assert.strictEqual(tk._cases.find((c) => c.id === b.id).events.slice(-1)[0].type, 'analyzed');
    assert.deepStrictEqual(openRows(doc), [b.id], 'still marks the new case after re-render');
  });

  await test('Save as new with the same name keeps both and marks the new one', async () => {
    const t = await loadPopupToolkit(ROOT);
    const tk = t.toolkit;
    const doc = t.document;
    doc.getElementById('iocInput').value = '8.8.8.8';
    tk.analyzeIOCs();
    doc.getElementById('caseNameInput').value = 'Same';
    const a = await tk._casesSave(false);
    const b = await tk._casesSave(true);
    assert.notStrictEqual(a.id, b.id);
    assert.strictEqual(tk._cases.length, 2);
    assert.ok(doc.getElementById('casesActiveLabel').textContent.startsWith('Open: Same ('), doc.getElementById('casesActiveLabel').textContent);
    assert.deepStrictEqual(openRows(doc), [b.id]);
  });

  await test('Open another case moves the (open) marker; clear removes it', async () => {
    const t = await loadPopupToolkit(ROOT);
    const tk = t.toolkit;
    const doc = t.document;
    doc.getElementById('iocInput').value = '8.8.8.8';
    tk.analyzeIOCs();
    doc.getElementById('caseNameInput').value = 'A';
    const a = await tk._casesSave(false);
    doc.getElementById('caseNameInput').value = 'B';
    const b = await tk._casesSave(true);
    assert.deepStrictEqual(openRows(doc), [b.id]);
    assert.ok(tk._casesOpen(a.id));
    assert.strictEqual(tk._activeCaseId, a.id);
    assert.deepStrictEqual(openRows(doc), [a.id], 'opening A marks A');
    tk.clearIOCs();
    assert.strictEqual(tk._activeCaseId, null);
    assert.deepStrictEqual(openRows(doc), [], 'clear unmarks every case');
  });

  console.log(`\nUI polish: ${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
}

main().catch((e) => { console.error(e); process.exit(1); });
