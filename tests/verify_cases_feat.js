'use strict';
/**
 * Named investigations (cases): unit tests for features/investigations.js
 * (SocCases) plus popup integration through tests/popup_harness.js.
 * Run with: node tests/verify_cases_feat.js
 */

const assert = require('assert');
const path = require('path');
const { loadPopupToolkit } = require('./popup_harness.js');
const SocCases = require('../features/investigations.js');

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

const IOCS = [
  { type: 'IPv4', category: 'ip', value: '8.8.8.8' },
  { type: 'Domain', category: 'domain', value: 'evil.com' },
  { type: 'URL', category: 'url', value: 's3://bucket/x', tags: ['cloud-storage'] },
];

function enrichMap() {
  return new Map([
    ['8.8.8.8', { type: 'ip', result: { summary: { verdict: 'malicious', riskScore: 87 }, sources: [{ provider: 'abuseipdb', displayName: 'AbuseIPDB', status: 'success', data: { big: 'x'.repeat(5000) } }] } }],
    ['not-in-case.com', { type: 'domain', result: { summary: { verdict: 'clean', riskScore: 0 }, sources: [] } }],
  ]);
}

async function settle(ms = 20) { await new Promise((r) => setTimeout(r, ms)); }

async function main() {
  console.log('--- SocCases unit ---');

  await test('createCase: fields, IOC coercion, enrichment summary limited to case IOCs, created event', () => {
    const c = SocCases.createCase({ name: '  Phish   wave ', input: 'raw text', includeInput: true, iocs: IOCS.concat([{ value: '8.8.8.8', category: 'ip' }, null, { value: '' }]), enrichment: enrichMap(), notes: 'n', tags: 'a, b, a,', now: 1000 });
    assert.strictEqual(c.name, 'Phish wave');
    assert.strictEqual(c.createdAt, 1000);
    assert.strictEqual(c.input, 'raw text');
    assert.strictEqual(c.inputSaved, true);
    assert.deepStrictEqual(c.iocs.map((i) => i.value), ['8.8.8.8', 'evil.com', 's3://bucket/x']);
    assert.deepStrictEqual(c.iocs[2].tags, ['cloud-storage']);
    assert.deepStrictEqual(c.tags, ['a', 'b']);
    assert.deepStrictEqual(Object.keys(c.enrichment), ['8.8.8.8']);
    // `fact` is the provider-attributed statement the UI shows (features/evidence.js);
    // this AbuseIPDB payload carries no score, so it says "no data".
    assert.deepStrictEqual(c.enrichment['8.8.8.8'], { type: 'ip', verdict: 'malicious', riskScore: 87, sources: [{ provider: 'abuseipdb', displayName: 'AbuseIPDB', status: 'success', fact: 'no data' }] });
    assert.deepStrictEqual(c.events.map((e) => e.type), ['created']);
  });

  await test('createCase: input dropped unless includeInput (privacy default)', () => {
    const c = SocCases.createCase({ name: 'x', input: 'secret paste', iocs: IOCS, now: 1 });
    assert.strictEqual(c.input, '');
    assert.strictEqual(c.inputSaved, false);
  });

  await test('CRUD: upsert, rename, duplicate, remove/restore, touch', () => {
    let cases = [];
    const a = SocCases.createCase({ name: 'A', iocs: IOCS, now: 1 });
    let r = SocCases.upsert(cases, a); assert.ok(r.ok); cases = r.cases;
    r = SocCases.rename(cases, a.id, '  Renamed ', 5); assert.ok(r.ok); cases = r.cases;
    assert.strictEqual(cases[0].name, 'Renamed');
    assert.strictEqual(cases[0].events.slice(-1)[0].type, 'renamed');
    assert.strictEqual(SocCases.rename(cases, a.id, '   ', 6).ok, false, 'empty name rejected');
    const d = SocCases.duplicate(cases, a.id, 10); assert.ok(d.ok); cases = d.cases;
    assert.strictEqual(cases.length, 2);
    assert.notStrictEqual(d.copy.id, a.id);
    assert.strictEqual(d.copy.name, 'Renamed copy');
    assert.deepStrictEqual(d.copy.iocs, cases.find((c) => c.id === a.id).iocs);
    assert.strictEqual(cases[0].id, d.copy.id, 'newest first');
    const rem = SocCases.remove(cases, a.id);
    assert.strictEqual(rem.cases.length, 1);
    assert.strictEqual(rem.removed.name, 'Renamed');
    r = SocCases.restore(rem.cases, rem.removed); assert.ok(r.ok);
    assert.strictEqual(r.cases.length, 2);
    r = SocCases.touch(r.cases, a.id, 'exported', 20, 'JSON');
    assert.strictEqual(SocCases.findCase(r.cases, a.id).events.slice(-1)[0].type, 'exported');
  });

  await test('updateCase keeps id/createdAt/timeline and logs updated + enriched', () => {
    const a = SocCases.createCase({ name: 'A', iocs: IOCS, now: 1 });
    const u = SocCases.updateCase(a, { name: 'A', iocs: IOCS, enrichment: enrichMap(), now: 50 });
    assert.strictEqual(u.id, a.id);
    assert.strictEqual(u.createdAt, 1);
    assert.strictEqual(u.updatedAt, 50);
    assert.deepStrictEqual(u.events.map((e) => e.type), ['created', 'updated', 'enriched']);
  });

  await test('compare: shared / only-in-A / only-in-B, case-insensitive for domains, copyable text', () => {
    const a = SocCases.createCase({ name: 'A', iocs: [{ value: 'Evil.com', category: 'domain' }, { value: '1.1.1.1', category: 'ip' }], now: 1 });
    const b = SocCases.createCase({ name: 'B', iocs: [{ value: 'evil.com', category: 'domain' }, { value: 'CVE-2021-44228', category: 'cve' }], now: 1 });
    const r = SocCases.compare(a, b);
    assert.deepStrictEqual(r.shared.map((i) => i.value), ['Evil.com']);
    assert.deepStrictEqual(r.onlyA.map((i) => i.value), ['1.1.1.1']);
    assert.deepStrictEqual(r.onlyB.map((i) => i.value), ['CVE-2021-44228']);
    const text = SocCases.formatComparison(r, 'A', 'B');
    assert.ok(/## Shared \(1\)\nEvil\.com/.test(text), text);
    assert.ok(/## Only in A \(1\)\n1\.1\.1\.1/.test(text));
    assert.ok(/## Only in B \(1\)\nCVE-2021-44228/.test(text));
  });

  await test('import: round-trips an export with a fresh id and imported event', () => {
    const a = SocCases.createCase({ name: 'A', input: 'x', includeInput: true, iocs: IOCS, enrichment: enrichMap(), notes: 'note', tags: ['t'], now: 1 });
    const json = SocCases.exportCase(a, 2);
    const r = SocCases.parseImport(json, { now: 3, existing: [a] });
    assert.ok(r.ok, r.error);
    assert.notStrictEqual(r.case.id, a.id);
    assert.strictEqual(r.case.name, 'A (2)', 'name made unique');
    assert.deepStrictEqual(r.case.iocs, a.iocs);
    assert.deepStrictEqual(r.case.enrichment, a.enrichment);
    assert.strictEqual(r.case.notes, 'note');
    assert.strictEqual(r.case.input, 'x');
    assert.strictEqual(r.case.events.slice(-1)[0].type, 'imported');
  });

  await test('import: validation rejects bad JSON, wrong format, arrays, empty cases, oversize', () => {
    assert.strictEqual(SocCases.parseImport('{nope').ok, false);
    assert.strictEqual(SocCases.parseImport('').ok, false);
    assert.strictEqual(SocCases.parseImport('[1,2]').ok, false);
    assert.strictEqual(SocCases.parseImport(JSON.stringify({ format: 'other', case: { name: 'x' } })).ok, false);
    assert.strictEqual(SocCases.parseImport(JSON.stringify({ foo: 1 })).ok, false);
    const big = JSON.stringify({ name: 'big', input: 'x'.repeat(SocCases.LIMITS.maxImportBytes) });
    const r = SocCases.parseImport(big);
    assert.strictEqual(r.ok, false);
    assert.ok(/too large/.test(r.error));
  });

  await test('import: coerces hostile field types to strings and drops junk', () => {
    const raw = {
      name: 12345,
      createdAt: 'yesterday',
      input: { evil: true },
      notes: ['x'],
      tags: [1, { a: 1 }, 'ok', 'y'.repeat(500)],
      iocs: [{ value: 42, category: 'IP', type: null }, 'string', { value: { x: 1 } }, { value: 'a.com', category: 'domain', tags: [{}, 'k'] }],
      enrichment: { 'a.com': { type: 'domain', verdict: { bad: 1 }, riskScore: 'NaN', sources: [{ provider: 7 }, 'x'] }, 'other.com': { verdict: 'x' } },
      events: [{ type: 'created', at: 5 }, { type: '<script>', at: 1 }, 'x'],
    };
    const r = SocCases.parseImport(JSON.stringify(raw), { now: 99 });
    assert.ok(r.ok, r.error);
    const c = r.case;
    assert.strictEqual(c.name, '12345');
    assert.strictEqual(c.createdAt, 99);
    assert.strictEqual(c.input, '');
    assert.strictEqual(c.notes, '');
    assert.deepStrictEqual(c.tags, ['1', 'ok', 'y'.repeat(40)]);
    assert.deepStrictEqual(c.iocs, [{ type: 'ip', value: '42', category: 'ip' }, { type: 'domain', value: 'a.com', category: 'domain', tags: ['k'] }]);
    assert.deepStrictEqual(Object.keys(c.enrichment), ['a.com']);
    assert.strictEqual(c.enrichment['a.com'].verdict, 'unknown');
    assert.strictEqual(c.enrichment['a.com'].riskScore, null);
    assert.deepStrictEqual(c.enrichment['a.com'].sources, [{ provider: '7', displayName: '', status: '' }]);
    assert.deepStrictEqual(c.events.map((e) => e.type), ['created', 'imported']);
  });

  await test('caps: case count and total bytes refuse with a clear message', () => {
    let cases = [];
    for (let i = 0; i < SocCases.LIMITS.maxCases; i++) {
      const r = SocCases.upsert(cases, SocCases.createCase({ name: 'c' + i, iocs: IOCS, now: i + 1, id: 'id' + i }));
      assert.ok(r.ok, r.error);
      cases = r.cases;
    }
    const over = SocCases.upsert(cases, SocCases.createCase({ name: 'one too many', iocs: IOCS, now: 999 }));
    assert.strictEqual(over.ok, false);
    assert.ok(/Case limit reached \(50\)/.test(over.error), over.error);
    assert.strictEqual(over.cases, cases, 'list unchanged');
    // Replacing an existing case at the cap is still allowed.
    assert.ok(SocCases.upsert(cases, Object.assign({}, cases[0], { notes: 'edit' })).ok);

    const fat = [];
    for (let i = 0; i < 12; i++) fat.push(SocCases.createCase({ name: 'f' + i, input: 'z'.repeat(190000), includeInput: true, iocs: IOCS, now: i + 1, id: 'f' + i }));
    const bytes = SocCases.upsert(fat.slice(0, 11), fat[11]);
    assert.strictEqual(bytes.ok, false);
    assert.ok(/storage is full/.test(bytes.error), bytes.error);
  });

  await test('normalizeStore tolerates garbage and duplicate ids', () => {
    assert.deepStrictEqual(SocCases.normalizeStore(undefined), []);
    assert.deepStrictEqual(SocCases.normalizeStore('x'), []);
    const a = SocCases.createCase({ name: 'A', iocs: IOCS, now: 1, id: 'same' });
    const out = SocCases.normalizeStore({ version: 1, cases: [a, a, null, 7, {}] });
    assert.strictEqual(out.length, 1);
  });

  console.log('--- Cases popup integration ---');

  await test('popup.html loads features/investigations.js before triage_prompt.js; SocCases global present', async () => {
    const html = require('fs').readFileSync(path.join(ROOT, 'popup.html'), 'utf8');
    assert.ok((html.indexOf('<script src="features/investigations.js"></script>') > 0 && html.indexOf('<script src="features/investigations.js"></script>') < html.indexOf('<script src="triage_prompt.js"></script>')));
    const t = await loadPopupToolkit(ROOT);
    assert.ok(t.globals.SocCases && typeof t.globals.SocCases.createCase === 'function');
    assert.ok(Array.isArray(t.toolkit._cases));
  });

  await test('save -> clear -> restore yields the same input, results and enrichment', async () => {
    const t = await loadPopupToolkit(ROOT);
    const tk = t.toolkit;
    const input = t.document.getElementById('iocInput');
    input.value = 'Beacon to 8.8.8.8 and evil.com, see hxxp://bad[.]example/x and d41d8cd98f00b204e9800998ecf8427e';
    tk.analyzeIOCs();
    const before = JSON.parse(JSON.stringify(tk.lastIOCs));
    assert.ok(before.length >= 3, 'extracted ' + before.length);
    tk._recordEnrichment('ip', '8.8.8.8', { summary: { verdict: 'malicious', riskScore: 90 }, sources: [{ provider: 'vt', status: 'success' }] });
    clearTimeout(tk._caseEnrichTimer);
    t.document.getElementById('caseNameInput').value = 'Beacon case';
    t.document.getElementById('caseNotesInput').value = 'first look';
    t.document.getElementById('caseTagsInput').value = 'beacon, p2';
    const saved = await tk._casesSave(false);
    assert.ok(saved, 'saved');
    const stored = (await t.storage.get('investigations')).investigations;
    assert.strictEqual(stored.version, 1);
    assert.strictEqual(stored.cases.length, 1);
    assert.strictEqual(stored.cases[0].inputSaved, true);

    tk.clearIOCs();
    tk.enrichmentByIoc.clear();
    assert.strictEqual(input.value, '');
    assert.strictEqual(tk.lastIOCs, null);
    assert.strictEqual(tk._activeCaseId, null, 'clear closes the case');

    // Fresh popup instance reading the same storage.
    const t2 = await loadPopupToolkit(ROOT, { seed: { investigations: stored } });
    await settle();
    assert.strictEqual(t2.toolkit._cases.length, 1);
    assert.ok(t2.toolkit._casesOpen(stored.cases[0].id));
    assert.strictEqual(t2.document.getElementById('iocInput').value, 'Beacon to 8.8.8.8 and evil.com, see hxxp://bad[.]example/x and d41d8cd98f00b204e9800998ecf8427e');
    assert.deepStrictEqual(JSON.parse(JSON.stringify(t2.toolkit.lastIOCs)), before);
    assert.strictEqual(t2.toolkit.enrichmentByIoc.get('8.8.8.8').result.summary.verdict, 'malicious');
    assert.strictEqual(t2.document.getElementById('caseNotesInput').value, 'first look');
    assert.strictEqual(t2.document.getElementById('caseTagsInput').value, 'beacon, p2');
    // Re-analysing the restored input extracts the same IOCs.
    t2.toolkit.analyzeIOCs();
    assert.deepStrictEqual(JSON.parse(JSON.stringify(t2.toolkit.lastIOCs)), before);
    await settle();
    const events = [...t2.toolkit._cases[0].events.map((e) => e.type)];
    assert.deepStrictEqual(events, ['created', 'analyzed']);
  });

  await test('privacy: with Remember pasted input off, cases save IOCs only by default', async () => {
    const t = await loadPopupToolkit(ROOT, { seed: { socSettings: { rememberInput: false } } });
    await settle();
    const tk = t.toolkit;
    assert.strictEqual(tk.rememberInput, false);
    t.document.getElementById('iocInput').value = 'secret context 8.8.8.8';
    tk.analyzeIOCs();
    const c = await tk._casesSave(false);
    assert.ok(c);
    assert.strictEqual(c.input, '');
    assert.strictEqual(c.inputSaved, false);
    assert.strictEqual(t.document.getElementById('caseInputHint').hidden, false, 'hint shown');
    const raw = JSON.stringify((await t.storage.get('investigations')).investigations);
    assert.ok(!raw.includes('secret context'), 'raw input not stored');
    // Opting in explicitly keeps it.
    t.document.getElementById('caseIncludeInput').checked = true;
    tk._caseIncludeTouched = true;
    const c2 = await tk._casesSave(true);
    assert.strictEqual(c2.input, 'secret context 8.8.8.8');
  });

  await test('delete shows an undo toast; undo restores the case', async () => {
    const t = await loadPopupToolkit(ROOT);
    const tk = t.toolkit;
    t.document.getElementById('iocInput').value = '8.8.8.8';
    tk.analyzeIOCs();
    const c = await tk._casesSave(false);
    assert.ok(await tk._casesDelete(c.id));
    assert.strictEqual(tk._cases.length, 0);
    assert.strictEqual(tk._activeCaseId, null);
    assert.ok(tk._caseUndo && tk._caseUndo.removed.id === c.id, 'undo armed');
    assert.ok(await tk._casesUndoDelete());
    assert.strictEqual(tk._cases.length, 1);
    assert.strictEqual((await t.storage.get('investigations')).investigations.cases[0].id, c.id);
    tk._casesDismissUndo();
  });

  await test('rename, duplicate, export (download + exported event), import, compare', async () => {
    const t = await loadPopupToolkit(ROOT);
    const tk = t.toolkit;
    const doc = t.document;
    doc.getElementById('iocInput').value = '8.8.8.8 evil.com';
    tk.analyzeIOCs();
    doc.getElementById('caseNameInput').value = 'A';
    const a = await tk._casesSave(false);
    doc.getElementById('iocInput').value = 'evil.com 1.1.1.1';
    tk.analyzeIOCs();
    doc.getElementById('caseNameInput').value = 'B';
    const b = await tk._casesSave(true);
    assert.notStrictEqual(a.id, b.id);
    assert.ok(await tk._casesRename(a.id, 'Alpha'));
    assert.strictEqual(tk._cases.find((c) => c.id === a.id).name, 'Alpha');
    const copy = await tk._casesDuplicate(a.id);
    assert.strictEqual(copy.name, 'Alpha copy');

    let downloaded = null;
    const origCreate = doc.createElement;
    doc.createElement = (tag) => { const e = origCreate(tag); if (tag === 'a') e.click = () => { downloaded = e.download; }; return e; };
    const json = await tk._casesExport(a.id);
    doc.createElement = origCreate;
    assert.ok(/^case-alpha-\d{4}-\d\d-\d\d\.json$/.test(downloaded), String(downloaded));
    assert.strictEqual(JSON.parse(json).format, 'soc-toolkit-case');
    assert.strictEqual(tk._cases.find((c) => c.id === a.id).events.slice(-1)[0].type, 'exported');

    const imported = await tk._casesImportText(json);
    assert.ok(imported);
    assert.strictEqual(imported.name, 'Alpha (2)');
    assert.strictEqual(tk._cases.length, 4);
    assert.strictEqual(await tk._casesImportText('not json'), null);

    doc.getElementById('caseCompareA').value = a.id;
    doc.getElementById('caseCompareB').value = b.id;
    const cmp = tk._casesCompareSelected();
    const vals = (list) => JSON.stringify(list.map((i) => i.value));
    assert.strictEqual(vals(cmp.result.shared), '["evil.com"]');
    assert.strictEqual(vals(cmp.result.onlyA), '["8.8.8.8"]');
    assert.strictEqual(vals(cmp.result.onlyB), '["1.1.1.1"]');
    assert.strictEqual(doc.getElementById('caseCompareOutput').textContent, cmp.text);
    assert.strictEqual(doc.getElementById('caseCompareCopyBtn').hidden, false);
  });

  await test('enrichment of the open case is folded in with one enriched event', async () => {
    const t = await loadPopupToolkit(ROOT);
    const tk = t.toolkit;
    t.document.getElementById('iocInput').value = '8.8.8.8 evil.com';
    tk.analyzeIOCs();
    await tk._casesSave(false);
    tk._recordEnrichment('ip', '8.8.8.8', { summary: { verdict: 'suspicious', riskScore: 40 }, sources: [] });
    tk._recordEnrichment('domain', 'evil.com', { summary: { verdict: 'clean', riskScore: 0 }, sources: [] });
    clearTimeout(tk._caseEnrichTimer);
    await tk._casesFlushEnriched();
    const c = tk._cases[0];
    assert.strictEqual(c.enrichment['8.8.8.8'].verdict, 'suspicious');
    assert.strictEqual(c.enrichment['evil.com'].verdict, 'clean');
    assert.strictEqual(c.events.map((e) => e.type).join(','), 'created,enriched');
    assert.strictEqual(c.events[1].detail, '2 results');
  });

  await test('storage lastError on save is reported and the in-memory list is unchanged', async () => {
    const t = await loadPopupToolkit(ROOT);
    const tk = t.toolkit;
    const chrome = t.globals.chrome;
    const notes = [];
    tk.showNotification = (m, type) => notes.push([m, type]);
    t.document.getElementById('iocInput').value = '8.8.8.8';
    tk.analyzeIOCs();
    chrome.storage.local.set = (obj, cb) => { chrome.runtime.lastError = { message: 'QUOTA_BYTES quota exceeded' }; cb(); chrome.runtime.lastError = null; };
    const origWarn = console.warn; console.warn = () => {};
    const c = await tk._casesSave(false);
    console.warn = origWarn;
    assert.strictEqual(c, null);
    assert.strictEqual(tk._cases.length, 0);
    assert.ok(notes.some(([m, type]) => type === 'error' && /Failed to save the case: QUOTA_BYTES/.test(m)), JSON.stringify(notes));
  });

  await test('cap at 50 cases surfaces a clear message from the popup', async () => {
    const seedCases = [];
    for (let i = 0; i < 50; i++) seedCases.push(SocCases.createCase({ name: 'c' + i, iocs: IOCS, now: i + 1, id: 'seed' + i }));
    const t = await loadPopupToolkit(ROOT, { seed: { investigations: SocCases.toStore(seedCases) } });
    await settle();
    const tk = t.toolkit;
    const notes = [];
    tk.showNotification = (m, type) => notes.push([m, type]);
    t.document.getElementById('iocInput').value = '8.8.8.8';
    tk.analyzeIOCs();
    assert.strictEqual(await tk._casesSave(true), null);
    assert.ok(notes.some(([m, type]) => type === 'error' && /Case limit reached \(50\)/.test(m)), JSON.stringify(notes));
    assert.strictEqual(t.document.getElementById('casesCount').textContent, '(50/50)');
  });

  await test('case list rendering escapes names, tags, notes and timeline details', async () => {
    const evil = '<img src=x onerror=alert(1)>';
    const c = SocCases.createCase({ name: evil, iocs: IOCS, notes: evil, tags: [evil], now: 1, id: 'x"><b' });
    const t = await loadPopupToolkit(ROOT, { seed: { investigations: SocCases.toStore([c]) } });
    await settle();
    t.toolkit._casesToggleTimeline(c.id);
    const html = t.document.getElementById('casesList').innerHTML;
    assert.ok(!html.includes('<img'), 'no raw tag');
    assert.ok(html.includes('&lt;img'), 'escaped');
    assert.ok(!html.includes('x"><b'), 'id escaped in attributes');
    assert.ok(/case-timeline/.test(html));
    const opts = t.document.getElementById('caseCompareA').innerHTML;
    assert.ok(!opts.includes('<img'));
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
