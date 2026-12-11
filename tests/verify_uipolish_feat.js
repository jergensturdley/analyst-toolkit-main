'use strict';
/**
 * UI polish regressions:
 *   - Cases card: after "Save as new" (and Open) the list marks the case the
 *     header names as (open), not the previously open one.
 *   - Side panel / narrow widths: the CSS that keeps known-good rows and the
 *     bulk actions bar from overflowing horizontally is present.
 * Run with: node tests/verify_uipolish_feat.js
 */

const assert = require('assert');
const fs = require('fs');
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

// Pull one CSS rule body for an exact selector out of popup.html.
function ruleBody(css, selector) {
  const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const m = new RegExp(`(?:^|[}\\s])${esc}\\s*\\{([^}]*)\\}`, 'm').exec(css);
  return m ? m[1] : null;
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

  console.log('--- Side panel: narrow-width overflow CSS ---');
  const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');
  const css = Array.from(html.matchAll(/<style[^>]*>([\s\S]*?)<\/style>/g)).map((m) => m[1]).join('\n');

  await test('bulk actions bar and footer wrap instead of overflowing', () => {
    const footer = ruleBody(css, '.ioc-footer');
    assert.ok(footer && /display:\s*flex/.test(footer), 'footer is flex');
    const wrapFooter = /\.ioc-footer\s*\{[^}]*flex-wrap:\s*wrap/.test(css);
    assert.ok(wrapFooter, '.ioc-footer flex-wrap: wrap');
    assert.ok(/\.ioc-footer \.ioc-bulk-actions\s*\{[^}]*flex-wrap:\s*wrap[^}]*min-width:\s*0/.test(css), '.ioc-bulk-actions flex-wrap: wrap + min-width: 0');
  });

  await test('IOC rows: content column shrinks and the value/badge line wraps', () => {
    assert.ok(/\.ioc-item > div\s*\{[^}]*min-width:\s*0/.test(css), '.ioc-item > div min-width: 0');
    assert.ok(/\.ioc-item > div > div:first-child\s*\{[^}]*flex-wrap:\s*wrap/.test(css), 'row header line wraps');
    assert.ok(/body\.panel \.ioc-item \.ioc-value\s*\{[^}]*flex-basis:\s*100%/.test(css), 'side panel: value on its own line');
    assert.ok(/@media \(max-width: 600px\)\s*\{\s*\.ioc-item \.ioc-value\s*\{[^}]*flex-basis:\s*100%/.test(css), 'narrow windows: value on its own line');
  });

  await test('known-good reason ellipsizes within the panel width', () => {
    const block = /<!-- allowlist -->\s*<style>([\s\S]*?)<\/style>/.exec(html);
    assert.ok(block, 'allowlist style block present');
    const reason = ruleBody(block[1], '.known-good-reason');
    assert.ok(reason, '.known-good-reason rule');
    for (const decl of [/text-overflow:\s*ellipsis/, /white-space:\s*nowrap/, /overflow:\s*hidden/, /min-width:\s*0/, /flex:\s*0 1 auto/]) {
      assert.ok(decl.test(reason), `.known-good-reason ${decl}`);
    }
    assert.ok(/body\.panel \.known-good-reason\s*\{\s*max-width:\s*100%/.test(block[1]), 'side panel: reason capped at row width');
  });

  await test('row markup still matches the selectors the CSS targets', () => {
    const src = fs.readFileSync(path.join(ROOT, 'popup.js'), 'utf8');
    // .ioc-item > div > div:first-child is the value/badges/actions line.
    assert.ok(/<div class="ioc-item\$\{knownGood \? ' known-good' : ''\}"[^>]*>\s*<input type="checkbox" class="ioc-select"[^>]*\/>\s*<div style="flex: 1;">\s*<div style="display: flex;[^"]*">\s*<div class="ioc-value"/.test(src), 'row structure unchanged');
    assert.ok(/<div class="ioc-footer">[\s\S]*?<div class="ioc-bulk-actions">[\s\S]*?id="openVTSelectedBtn"/.test(html), 'footer structure unchanged');
  });

  console.log(`\nUI polish: ${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
}

main().catch((e) => { console.error(e); process.exit(1); });
