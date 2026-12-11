'use strict';
/**
 * SOC Analyst Toolkit - custom OSINT placeholders, per-source type picker and
 * recommended source pack (features/osint_templates.js + popup glue).
 * Run with: node tests/verify_osint_feat.js
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { loadPopupToolkit } = require('./popup_harness.js');
const T = require('../features/osint_templates.js');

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

const url = (tpl, v, c) => {
  const r = T.expand(tpl, v, c);
  assert.ok(r.ok, `${tpl} / ${v}: ${r.error}`);
  return r.url;
};

async function withNotes(toolkit, fn) {
  const notes = [];
  const orig = toolkit.showNotification;
  toolkit.showNotification = (m, type) => notes.push(`${type}:${m}`);
  try { await fn(); } finally { toolkit.showNotification = orig; }
  return notes;
}

// Values from the vm realm have foreign prototypes; compare as JSON.
const sameJson = (a, b, msg) => assert.strictEqual(JSON.stringify(a), JSON.stringify(b), msg);

function checkbox(type) {
  return { dataset: { osintType: type }, checked: true };
}

async function main() {
  console.log('=== SOC Analyst Toolkit - OSINT template feature tests ===');
  console.log('\n--- expansion ---');

  await test('{{IOC}} is URL-encoded (unchanged behaviour)', () => {
    assert.strictEqual(url('https://x.example/q={{IOC}}', 'a b/c?d', 'url'), 'https://x.example/q=a%20b%2Fc%3Fd');
  });

  await test('{{IOC_B64}} is unpadded base64url of the UTF-8 value', () => {
    assert.strictEqual(url('https://x.example/{{IOC_B64}}', '???', 'domain'), 'https://x.example/Pz8_');
    assert.strictEqual(url('https://x.example/{{IOC_B64}}', 'a?', 'domain'), 'https://x.example/YT8');
    assert.strictEqual(url('https://x.example/{{IOC_B64}}', 'ü', 'domain'), 'https://x.example/w7w');
  });

  await test('{{IOC_DEFANGED}}, {{IOC_LOWER}}, {{TYPE}}', () => {
    assert.strictEqual(url('https://x.example/?d={{IOC_DEFANGED}}', 'http://Evil.com', 'url'),
      'https://x.example/?d=' + encodeURIComponent('hxxp://Evil[.]com'));
    assert.strictEqual(url('https://x.example/{{IOC_LOWER}}', 'AS13335', 'asn'), 'https://x.example/as13335');
    assert.strictEqual(url('https://x.example/{{TYPE}}/{{IOC}}', '1.2.3.4', 'ip'), 'https://x.example/ip/1.2.3.4');
  });

  await test('{{DOMAIN}} / {{IP}} / {{FILENAME}} derive from the IOC; missing value skips the source', () => {
    assert.strictEqual(url('https://x.example/{{DOMAIN}}', 'https://Sub.Evil.com/a?b', 'url'), 'https://x.example/sub.evil.com');
    assert.strictEqual(url('https://x.example/{{DOMAIN}}', 'evil.com', 'domain'), 'https://x.example/evil.com');
    assert.strictEqual(url('https://x.example/{{IP}}', 'http://10.1.2.3:8080/x', 'url'), 'https://x.example/10.1.2.3');
    assert.strictEqual(url('https://x.example/{{IP}}', '10.1.2.3:445', 'network'), 'https://x.example/10.1.2.3');
    assert.strictEqual(url('https://x.example/?q={{FILENAME}}', 'C:\\Windows\\System32\\certutil.exe', 'file'), 'https://x.example/?q=certutil.exe');
    for (const [tpl, v, c] of [['https://x.example/{{DOMAIN}}', 'abc', 'hash'], ['https://x.example/{{IP}}', 'evil.com', 'domain'],
      ['https://x.example/{{DOMAIN}}', 'http://1.2.3.4/', 'url'], ['https://x.example/{{FILENAME}}', '1.2.3.4', 'ip']]) {
      const r = T.expand(tpl, v, c);
      assert.strictEqual(r.ok, false, tpl + ' ' + v);
      assert.strictEqual(T.buildUrl(tpl, v, c), '', 'buildUrl skips ' + tpl);
    }
  });

  await test('{{IOC_RAW}} is inserted as-is in path/query', () => {
    assert.strictEqual(url('https://x.example/s?q={{IOC_RAW}}', 'a&b=c', 'url'), 'https://x.example/s?q=a&b=c');
  });

  await test('placeholders in the host are rejected on save; raw values cannot move the host', () => {
    for (const tpl of ['https://{{IOC_RAW}}.example/', 'https://x.example{{IOC_RAW}}', 'https://u{{IOC}}@x.example/', 'https://x.example:{{IOC}}/']) {
      const r = T.validateTemplate(tpl);
      assert.strictEqual(r.ok, false, tpl);
      assert.ok(/after the host/.test(r.error), r.error);
    }
    for (const v of ['@evil.com', '//evil.com/', '\\\\evil.com', '/../@evil.com', 'x#@evil.com']) {
      const out = T.buildUrl('https://x.example/{{IOC_RAW}}', v, 'url');
      if (out) assert.strictEqual(new URL(out).hostname, 'x.example', `${v} -> ${out}`);
    }
  });

  await test('unknown and missing placeholders are rejected with a clear message', () => {
    const r = T.validateTemplate('https://x.example/{{IOC}}/{{HASH}}/{{ioc}}');
    assert.strictEqual(r.ok, false);
    assert.ok(r.error.includes('{{HASH}}') && r.error.includes('{{ioc}}') && /Unknown placeholder/.test(r.error), r.error);
    assert.ok(r.error.includes('{{IOC_B64}}'), 'lists allowed placeholders: ' + r.error);
    assert.ok(/placeholder/.test(T.validateTemplate('https://x.example/static').error));
    assert.ok(/https/.test(T.validateTemplate('http://x.example/{{IOC}}').error));
    assert.strictEqual(T.validateTemplate('https://x.example/{{IOC_B64}}').ok, true, '{{IOC}} itself is optional now');
  });

  await test('a value containing {{...}} is never re-expanded', () => {
    assert.strictEqual(url('https://x.example/?q={{IOC_RAW}}', '{{IOC_B64}}', 'url'), 'https://x.example/?q={{IOC_B64}}');
  });

  console.log('\n--- types + migration ---');

  await test('matchesType: all/missing/legacy string/array', () => {
    assert.ok(T.matchesType('all', 'onion') && T.matchesType(undefined, 'ip') && T.matchesType('', 'ip'));
    assert.ok(T.matchesType('ip', 'ip') && !T.matchesType('ip', 'domain'));
    assert.ok(T.matchesType(['asn', 'cwe'], 'cwe') && !T.matchesType(['asn', 'cwe'], 'ip'));
    assert.ok(T.matchesType([], 'ip'), 'empty array = all');
  });

  await test('normalizeTypes: none/all -> "all", one -> string, many -> array', () => {
    assert.strictEqual(T.normalizeTypes([]), 'all');
    assert.strictEqual(T.normalizeTypes(['ip', 'all']), 'all');
    assert.strictEqual(T.normalizeTypes(['onion']), 'onion');
    assert.deepStrictEqual(T.normalizeTypes(['ip', 'asn', 'ip']), ['ip', 'asn']);
  });

  await test('picker offers every extracted category, including the new ones', () => {
    const src = fs.readFileSync(path.join(ROOT, 'popup.js'), 'utf8');
    const cats = new Set(Array.from(src.matchAll(/category: '([a-z]+)'/g), (m) => m[1]));
    for (const c of cats) assert.ok(T.CATEGORY_SET.has(c), 'missing ' + c);
    for (const c of ['file', 'registry', 'host', 'cloud', 'fingerprint', 'onion', 'asn', 'cwe', 'guid', 'token', 'useragent', 'network']) {
      assert.ok(T.CATEGORY_SET.has(c), c);
    }
  });

  await test('migration: stored sources keep url/name/types; missing types -> all', () => {
    const legacy = { name: 'Intel', types: 'ip', url: 'https://intel.example/?q={{IOC}}' };
    assert.deepStrictEqual(T.migrateSource(legacy), legacy);
    assert.strictEqual(T.migrateSource({ name: 'X', url: 'https://x.example/{{IOC}}' }).types, 'all');
    assert.strictEqual(T.migrateSource({ name: 'X', types: 7, url: 'https://x.example/{{IOC}}' }).types, 'all');
  });

  await test('legacy template with extra literal {{...}} still links via {{IOC}} only', () => {
    assert.strictEqual(T.buildUrl('https://x.example/{{IOC}}#{{note}}', 'a b', 'domain'), 'https://x.example/a%20b#{{note}}');
  });

  console.log('\n--- recommended pack ---');

  await test('recommended sources: https, valid, typed, and not duplicating built-in names', async () => {
    const { toolkit } = await loadPopupToolkit(ROOT);
    const samples = { domain: 'example.com', ip: '8.8.8.8', cve: 'CVE-2021-44228', asn: 'AS13335', hash: '44d88612fea8a8f36de82e1278abb02f', file: 'C:\\Windows\\System32\\certutil.exe' };
    const builtinNames = new Set();
    for (const [c, v] of Object.entries(samples)) toolkit.generateOSINTLinks(v, c).forEach((l) => builtinNames.add(l.name));
    for (const r of T.RECOMMENDED) {
      assert.ok(r.url.startsWith('https://'), r.url);
      assert.ok(T.validateTemplate(r.url).ok, r.name);
      assert.ok(!builtinNames.has(r.name), 'duplicate name ' + r.name);
      for (const c of r.types) {
        assert.ok(T.CATEGORY_SET.has(c), c);
        assert.ok(T.expand(r.url, samples[c], c).ok, `${r.name} for ${c}`);
      }
    }
  });

  await test('mergeRecommended adds once and skips existing name/url', () => {
    const first = T.mergeRecommended([{ name: 'triage', types: 'all', url: 'https://mine.example/{{IOC}}' }]);
    assert.strictEqual(first.added, T.RECOMMENDED.length - 1, 'name match is case-insensitive');
    assert.strictEqual(T.mergeRecommended(first.list).added, 0);
  });

  console.log('\n--- popup integration ---');

  await test('popup.html loads the module before triage_prompt.js; marked blocks present', () => {
    const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');
    assert.ok((html.indexOf('<script src="features/osint_templates.js"></script>') > 0 && html.indexOf('<script src="features/osint_templates.js"></script>') < html.indexOf('<script src="triage_prompt.js"></script>')));
    assert.ok(html.includes('id="osintTypesPicker"') && html.includes('id="osintAddRecommendedBtn"'));
    assert.strictEqual((html.match(/<!-- f-osint -->/g) || []).length, (html.match(/<!-- end f-osint -->/g) || []).length);
  });

  await test('legacy stored sources load and link exactly as before', async () => {
    const { toolkit } = await loadPopupToolkit(ROOT, { seed: { customOsintSources: [
      { name: 'IPOnly', types: 'ip', url: 'https://intel.example/?q={{IOC}}' },
      { name: 'NoTypes', url: 'https://all.example/{{IOC}}' },
    ] } });
    const ip = toolkit.generateOSINTLinks('1.2.3.4', 'ip').filter((l) => l.custom);
    sameJson(ip.map((l) => l.url), ['https://intel.example/?q=1.2.3.4', 'https://all.example/1.2.3.4']);
    const dom = toolkit.generateOSINTLinks('evil.com', 'domain').filter((l) => l.custom);
    sameJson(dom.map((l) => l.name), ['NoTypes']);
  });

  await test('per-source type list limits links to matching IOCs; placeholders expand', async () => {
    const { toolkit } = await loadPopupToolkit(ROOT, { seed: { customOsintSources: [
      { name: 'Net', types: ['asn', 'network'], url: 'https://net.example/{{IOC_LOWER}}' },
      { name: 'Dom', types: 'all', url: 'https://dom.example/{{DOMAIN}}' },
    ] } });
    const asn = toolkit.generateOSINTLinks('AS13335', 'asn').filter((l) => l.custom);
    sameJson(asn.map((l) => l.url), ['https://net.example/as13335']);
    const u = toolkit.generateOSINTLinks('https://bad.example/x', 'url').filter((l) => l.custom);
    sameJson(u.map((l) => l.url), ['https://dom.example/bad.example'], 'Net hidden, Dom expands');
    assert.strictEqual(toolkit.generateOSINTLinks('44d88612fea8a8f36de82e1278abb02f', 'hash').filter((l) => l.custom).length, 0,
      'no DOMAIN for a hash -> skipped');
  });

  await test('settings list shows a readable type label for array types', async () => {
    const k = await loadPopupToolkit(ROOT, { seed: { customOsintSources: [
      { name: 'Net', types: ['asn', 'network'], url: 'https://net.example/{{IOC}}' },
    ] } });
    assert.ok(k.document.getElementById('osintSourcesList').innerHTML.includes('asn, network'));
  });

  await test('editor: picker renders checked types; save stores picker selection', async () => {
    const { toolkit, document, storage } = await loadPopupToolkit(ROOT);
    toolkit.showOsintEditor({ name: 'N', types: ['onion', 'cwe'], url: 'https://n.example/{{IOC}}' }, null);
    const html = document.getElementById('osintTypesPicker').innerHTML;
    assert.ok(/data-osint-type="onion" checked/.test(html) && /data-osint-type="cwe" checked/.test(html), html.slice(0, 200));
    assert.ok(!/data-osint-type="ip" checked/.test(html));
    toolkit.showOsintEditor();
    assert.ok(!/ checked/.test(document.getElementById('osintTypesPicker').innerHTML), 'new source: nothing checked = all');

    document.getElementById('osintNameInput').value = 'Onion tool';
    document.getElementById('osintUrlInput').value = 'https://o.example/{{IOC_B64}}';
    document.getElementById('osintEditor').dataset.editIndex = '';
    document.getElementById('osintTypesPicker').__setQuerySelectorAll('input[data-osint-type]:checked', [checkbox('onion'), checkbox('fingerprint')]);
    await withNotes(toolkit, () => toolkit.saveCustomOsintSource());
    sameJson(toolkit.customOsintSources.map((s) => s.types), [['onion', 'fingerprint']]);
    const stored = await new Promise((r) => storage.get(['customOsintSources'], r));
    sameJson(stored.customOsintSources[0].types, ['onion', 'fingerprint']);
  });

  await test('editor: unknown placeholder and host placeholder are refused with the reason', async () => {
    const { toolkit, document } = await loadPopupToolkit(ROOT);
    document.getElementById('osintNameInput').value = 'Bad';
    document.getElementById('osintEditor').dataset.editIndex = '';
    document.getElementById('osintUrlInput').value = 'https://x.example/{{IOC}}/{{SHA256}}';
    let notes = await withNotes(toolkit, () => toolkit.saveCustomOsintSource());
    assert.strictEqual(toolkit.customOsintSources.length, 0);
    assert.ok(/error:Unknown placeholder \{\{SHA256\}\}/.test(notes.join('|')), notes.join('|'));
    document.getElementById('osintUrlInput').value = 'https://{{IOC_RAW}}/';
    notes = await withNotes(toolkit, () => toolkit.saveCustomOsintSource());
    assert.strictEqual(toolkit.customOsintSources.length, 0);
    assert.ok(/after the host/.test(notes.join('|')), notes.join('|'));
  });

  await test('"Add recommended" button adds the pack once and persists it', async () => {
    const { toolkit, document, storage } = await loadPopupToolkit(ROOT);
    const btn = document.getElementById('osintAddRecommendedBtn');
    assert.strictEqual(typeof btn._listeners.click, 'function', 'button wired');
    await withNotes(toolkit, () => btn._listeners.click());
    assert.strictEqual(toolkit.customOsintSources.length, T.RECOMMENDED.length);
    const stored = await new Promise((r) => storage.get(['customOsintSources'], r));
    assert.strictEqual(stored.customOsintSources.length, T.RECOMMENDED.length);
    const notes = await withNotes(toolkit, () => toolkit.addRecommendedOsintSources());
    assert.strictEqual(toolkit.customOsintSources.length, T.RECOMMENDED.length);
    assert.ok(/already/.test(notes.join('|')));
    const otx = toolkit.generateOSINTLinks('8.8.8.8', 'ip').find((l) => l.name === 'AlienVault OTX');
    assert.strictEqual(otx && otx.url, 'https://otx.alienvault.com/indicator/ip/8.8.8.8');
  });

  console.log('\n========================================');
  console.log('Test Summary:');
  console.log(`  Passed: ${passed}`);
  console.log(`  Failed: ${failed}`);
  console.log('========================================');
  if (failed) process.exit(1);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
