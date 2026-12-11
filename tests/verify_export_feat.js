'use strict';
/**
 * SOC Analyst Toolkit - STIX 2.1 / MISP / enriched export tests
 * (features/export_formats.js + the popup.js f-export glue).
 *
 * Pure-unit tests require() the module; integration tests load the real
 * popup.js through tests/popup_harness.js. Run: node tests/verify_export_feat.js
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { loadPopupToolkit } = require('./popup_harness.js');
const X = require('../features/export_formats.js');

const ROOT = path.join(__dirname, '..');
let passed = 0;
let failed = 0;

function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => { console.log('[PASS]', name); passed++; })
    .catch((e) => { console.error('[FAIL]', name); console.error('  ', e && e.message ? e.message : e); failed++; });
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const CUSTOM_PROP = /^[a-z0-9_]{3,250}$/;
const STIX_TYPES = new Set(['ipv4-addr', 'ipv6-addr', 'domain-name', 'url', 'email-addr', 'file', 'windows-registry-key',
  'network-traffic', 'x509-certificate', 'autonomous-system', 'mac-addr']);
// One comparison: <object-type>:<path> = <'string'|int>. Path steps are
// identifiers, dotted, with quoted keys allowed (hashes.'SHA-256').
const COMPARISON = /^([a-z0-9-]+):([a-z_][a-z0-9_]*(?:\.(?:[a-z_][a-z0-9_]*|'[^']+'))*) = ('(?:[^'\\]|\\['\\])*'|\d+)$/;

function checkPattern(p) {
  assert.ok(p.startsWith('[') && p.endsWith(']'), 'pattern not bracketed: ' + p);
  const body = p.slice(1, -1);
  // Split on AND outside string literals.
  const parts = [];
  let cur = '';
  let inStr = false;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (inStr && ch === '\\') { cur += ch + body[++i]; continue; }
    if (ch === "'") inStr = !inStr;
    if (!inStr && body.startsWith(' AND ', i)) { parts.push(cur); cur = ''; i += 4; continue; }
    cur += ch;
  }
  assert.ok(!inStr, 'unterminated string literal: ' + p);
  parts.push(cur);
  const types = new Set();
  for (const c of parts) {
    const m = COMPARISON.exec(c);
    assert.ok(m, `bad comparison "${c}" in ${p}`);
    assert.ok(STIX_TYPES.has(m[1]), 'unknown object type ' + m[1]);
    types.add(m[1]);
  }
  assert.strictEqual(types.size, 1, 'AND comparisons must share one object type: ' + p);
}

const ENRICH_MAL = {
  summary: { verdict: 'malicious', riskScore: 92, confidence: 0.9, tags: ['tor'] },
  sources: [
    { provider: 'virustotal', displayName: 'VirusTotal', status: 'success', data: { malicious: 12, suspicious: 0 } },
    { provider: 'abuseipdb', displayName: 'AbuseIPDB', status: 'success', data: { abuseConfidenceScore: 50 } },
    { provider: 'ipinfo', displayName: 'IPinfo', status: 'error', data: null },
  ],
};
const ENRICH_SUS = { summary: { verdict: 'suspicious', riskScore: 45 }, sources: [{ provider: 'urlscan', displayName: 'urlscan.io', status: 'success', data: { verdict: 'suspicious' } }] };
const ENRICH_CLEAN = { summary: { verdict: 'clean', riskScore: 0 }, sources: [{ provider: 'virustotal', displayName: 'VirusTotal', status: 'success', data: { malicious: 0 } }] };

const SAMPLE = [
  { value: '1.2.3.4', type: 'IPv4', category: 'ip', enrichment: ENRICH_MAL },
  { value: '2001:db8::1', type: 'IPv6', category: 'ip' },
  { value: 'evil.example', type: 'Domain', category: 'domain', enrichment: ENRICH_SUS },
  { value: "http://x.example/a'b\\c", type: 'URL', category: 'url' },
  { value: 'bad@evil.example', type: 'Email', category: 'email', enrichment: ENRICH_CLEAN },
  { value: 'd41d8cd98f00b204e9800998ecf8427e', type: 'MD5', category: 'hash' },
  { value: 'da39a3ee5e6b4b0d3255bfef95601890afd80709', type: 'SHA1', category: 'hash' },
  { value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', type: 'SHA256', category: 'hash' },
  { value: 'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e', type: 'SHA512', category: 'hash' },
  { value: 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', type: 'Registry Key', category: 'registry' },
  { value: 'payload.exe', type: 'Filename', category: 'file' },
  { value: 'C:\\Users\\Public\\it\'s.dll', type: 'Windows Path', category: 'file' },
  { value: '10.0.0.5:4444', type: 'IP:Port', category: 'network' },
  { value: 'a9993e364706816aba3e25717850c26c9cd0d89d', type: 'Cert Thumbprint', category: 'fingerprint' },
  { value: 'AS13335', type: 'ASN', category: 'asn' },
  { value: '00-1A-2B-3C-4D-5E', type: 'MAC', category: 'mac' },
  { value: 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq', type: 'Bitcoin', category: 'crypto' },
  { value: 'CVE-2024-3094', type: 'CVE', category: 'cve' },
  { value: 'T1059.001', type: 'MITRE', category: 'mitre' },
  { value: 'e7d705a3286e19ea42f587b344ee6865', type: 'JA3', category: 'fingerprint' },
];

async function main() {
  console.log('\n--- STIX 2.1 patterns ---');

  await test('stixPattern maps every supported type to the right object path', () => {
    const p = (i) => X.stixPattern(SAMPLE[i]);
    assert.strictEqual(p(0), "[ipv4-addr:value = '1.2.3.4']");
    assert.strictEqual(p(1), "[ipv6-addr:value = '2001:db8::1']");
    assert.strictEqual(p(2), "[domain-name:value = 'evil.example']");
    assert.strictEqual(p(4), "[email-addr:value = 'bad@evil.example']");
    assert.strictEqual(p(5), "[file:hashes.'MD5' = 'd41d8cd98f00b204e9800998ecf8427e']");
    assert.ok(p(6).startsWith("[file:hashes.'SHA-1' = "));
    assert.ok(p(7).startsWith("[file:hashes.'SHA-256' = "));
    assert.ok(p(8).startsWith("[file:hashes.'SHA-512' = "));
    assert.strictEqual(p(10), "[file:name = 'payload.exe']");
    assert.strictEqual(p(12), "[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '10.0.0.5' AND network-traffic:dst_port = 4444]");
    assert.strictEqual(p(13), "[x509-certificate:hashes.'SHA-1' = 'a9993e364706816aba3e25717850c26c9cd0d89d']");
    assert.strictEqual(p(14), '[autonomous-system:number = 13335]');
    assert.strictEqual(p(15), "[mac-addr:value = '00:1a:2b:3c:4d:5e']");
  });

  await test('registry keys expand the hive and escape backslashes', () => {
    assert.strictEqual(X.stixPattern(SAMPLE[9]),
      "[windows-registry-key:key = 'HKEY_LOCAL_MACHINE\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run']");
  });

  await test('quotes and backslashes in literals are escaped', () => {
    assert.strictEqual(X.stixPattern(SAMPLE[3]), "[url:value = 'http://x.example/a\\'b\\\\c']");
    assert.strictEqual(X.stixPattern(SAMPLE[11]),
      "[file:name = 'it\\'s.dll' AND file:parent_directory_ref.path = 'C:\\\\Users\\\\Public']");
    assert.strictEqual(X.stixString("a'\\"), "'a\\'\\\\'");
  });

  await test('types without a sane pattern return null', () => {
    for (const i of [16, 17, 18, 19]) assert.strictEqual(X.stixPattern(SAMPLE[i]), null, SAMPLE[i].type);
  });

  await test('every produced pattern passes the grammar sanity check', () => {
    for (const ioc of SAMPLE) {
      const p = X.stixPattern(ioc);
      if (p) checkPattern(p);
    }
  });

  console.log('\n--- STIX 2.1 bundle ---');
  const bundle = X.buildStixBundle(SAMPLE);
  const objects = bundle.objects;
  const indicators = objects.filter((o) => o.type === 'indicator');

  await test('bundle envelope: type, bundle--uuid id, no spec_version', () => {
    assert.strictEqual(bundle.type, 'bundle');
    assert.ok(/^bundle--/.test(bundle.id) && UUID.test(bundle.id.slice(8)), bundle.id);
    assert.ok(!('spec_version' in bundle), 'STIX 2.1 bundles carry no spec_version');
  });

  await test('every object has spec_version 2.1, <type>--<uuid> id and RFC3339 timestamps', () => {
    const ids = new Set();
    for (const o of objects) {
      assert.strictEqual(o.spec_version, '2.1', o.id);
      assert.ok(o.id.startsWith(o.type + '--') && UUID.test(o.id.slice(o.type.length + 2)), o.id);
      assert.ok(TS.test(o.created) && TS.test(o.modified), o.id);
      assert.ok(!ids.has(o.id), 'duplicate id ' + o.id);
      ids.add(o.id);
    }
  });

  await test('indicators carry the required fields and valid patterns', () => {
    assert.strictEqual(indicators.length, 16);
    const identity = objects.find((o) => o.type === 'identity');
    for (const ind of indicators) {
      assert.ok(/^indicator--/.test(ind.id) && UUID.test(ind.id.slice(11)), ind.id);
      for (const k of ['type', 'spec_version', 'id', 'created', 'modified', 'pattern', 'pattern_type', 'valid_from']) {
        assert.ok(ind[k] !== undefined, `${ind.id} missing ${k}`);
      }
      assert.strictEqual(ind.pattern_type, 'stix');
      assert.ok(TS.test(ind.valid_from));
      assert.strictEqual(ind.created_by_ref, identity.id);
      assert.ok(Array.isArray(ind.indicator_types) && ind.indicator_types.length === 1);
      checkPattern(ind.pattern);
      for (const k of Object.keys(ind)) if (k.startsWith('x_')) assert.ok(CUSTOM_PROP.test(k), k);
    }
  });

  // The toolkit does not classify IOCs: indicator_types is always 'unknown'
  // and the merged verdict/riskScore never reach the export.
  await test('indicator_types stay unknown (no verdict of our own)', () => {
    for (const ind of indicators) assert.deepStrictEqual(ind.indicator_types, ['unknown'], ind.name);
  });

  await test('x_soc_enrichment carries attributed per-source facts, no verdict or score', () => {
    const ind = indicators.find((i) => i.name.endsWith(': 1.2.3.4'));
    const e = ind.x_soc_enrichment;
    assert.ok(!('verdict' in e) && !('risk_score' in e), 'no merged verdict/score');
    assert.deepStrictEqual(e.sources.map((s) => [s.name, s.fact]),
      [['VirusTotal', '12/12 engines flagged'], ['AbuseIPDB', '50% abuse confidence'], ['IPinfo', 'lookup failed']]);
    assert.ok(!('confidence' in ind), 'no confidence derived from a merged score');
    assert.deepStrictEqual(ind.labels, ['tor']);
    assert.ok(/VirusTotal: 12\/12 engines flagged; AbuseIPDB: 50% abuse confidence/.test(ind.description), ind.description);
    assert.ok(!/verdict|risk|score=/.test(ind.description), ind.description);
    const plain = indicators.find((i) => i.name.endsWith(': 2001:db8::1'));
    assert.ok(!('x_soc_enrichment' in plain), 'no enrichment property without data');
  });

  await test('skipped types are listed in a note with object_refs', () => {
    const note = objects.find((o) => o.type === 'note');
    assert.ok(note, 'note missing');
    assert.ok(Array.isArray(note.object_refs) && note.object_refs.length > 0);
    for (const v of ['Bitcoin', 'CVE-2024-3094', 'T1059.001', 'JA3']) assert.ok(note.content.includes(v), v);
    const none = X.buildStixBundle([{ value: 'CVE-2024-1', type: 'CVE', category: 'cve' }]);
    const n2 = none.objects.find((o) => o.type === 'note');
    assert.strictEqual(n2.object_refs[0], none.objects[0].id, 'falls back to the identity');
    assert.ok(!X.buildStixBundle([SAMPLE[0]]).objects.some((o) => o.type === 'note'));
  });

  await test('ids come from crypto.randomUUID (fresh per export)', () => {
    const a = X.buildStixBundle([SAMPLE[0]]);
    const b = X.buildStixBundle([SAMPLE[0]]);
    assert.notStrictEqual(a.objects[1].id, b.objects[1].id);
    assert.ok(/^[0-9a-f-]{36}$/.test(a.objects[1].id.slice(11)) && a.objects[1].id[25] === '4', 'v4 uuid');
  });

  console.log('\n--- MISP ---');
  const ev = X.buildMispEvent(SAMPLE, { now: Date.UTC(2026, 11, 10) }).Event;
  const attr = (v) => ev.Attribute.find((a) => a.value === v);

  await test('MISP attribute types and categories', () => {
    const want = {
      '1.2.3.4': 'ip-dst', '2001:db8::1': 'ip-dst', 'evil.example': 'domain', 'bad@evil.example': 'email-src',
      d41d8cd98f00b204e9800998ecf8427e: 'md5', da39a3ee5e6b4b0d3255bfef95601890afd80709: 'sha1',
      'payload.exe': 'filename', 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run': 'regkey',
      '10.0.0.5|4444': 'ip-dst|port', AS13335: 'AS', bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq: 'btc',
      e7d705a3286e19ea42f587b344ee6865: 'ja3-fingerprint-md5', 'CVE-2024-3094': 'vulnerability',
      a9993e364706816aba3e25717850c26c9cd0d89d: 'x509-fingerprint-sha1', 'T1059.001': 'text',
    };
    for (const [v, t] of Object.entries(want)) assert.strictEqual((attr(v) || {}).type, t, v);
    assert.strictEqual(attr('1.2.3.4').category, 'Network activity');
    assert.strictEqual(attr('d41d8cd98f00b204e9800998ecf8427e').category, 'Payload delivery');
    assert.strictEqual(attr('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855').type, 'sha256');
    assert.strictEqual(ev.Attribute.length, SAMPLE.length, 'MISP keeps every row');
  });

  await test('MISP leaves to_ids to the analyst (always false, no verdict to derive it from)', () => {
    for (const a of ev.Attribute) assert.strictEqual(a.to_ids, false, a.value);
  });

  await test('MISP comment carries the attributed facts; event envelope is valid', () => {
    assert.ok(/VirusTotal: 12\/12 engines flagged; AbuseIPDB: 50% abuse confidence/.test(attr('1.2.3.4').comment), attr('1.2.3.4').comment);
    assert.ok(!/verdict|risk/.test(attr('1.2.3.4').comment), attr('1.2.3.4').comment);
    assert.strictEqual(ev.date, '2026-12-10');
    assert.strictEqual(ev.threat_level_id, '4', 'threat level undefined: the analyst sets it');
    assert.ok(UUID.test(ev.uuid) && ev.Attribute.every((a) => UUID.test(a.uuid)));
    assert.strictEqual(ev.published, false);
    assert.strictEqual(X.buildMispEvent([SAMPLE[1]]).Event.threat_level_id, '4');
  });

  console.log('\n--- CSV / JSON / MD + defang ---');

  await test('defaults: defang on for CSV/MD, off for JSON/STIX/MISP', () => {
    assert.deepStrictEqual(X.DEFAULT_DEFANG, { csv: true, md: true, json: false, stix: false, misp: false });
    assert.strictEqual(X.resolveDefang('stix', { stix: true }), true);
    assert.strictEqual(X.resolveDefang('csv', {}), true);
  });

  await test('CSV without enrichment keeps the legacy Value,Type shape', () => {
    const out = X.buildCsv([SAMPLE[1]], { defang: false });
    assert.strictEqual(out, 'Value,Type\n"2001:db8::1","IPv6"');
  });

  await test('CSV gains Evidence/Sources columns and defangs network values', () => {
    const out = X.buildCsv([SAMPLE[0], SAMPLE[5]], { defang: true });
    const lines = out.split('\n');
    assert.strictEqual(lines[0], 'Value,Type,Evidence,Sources');
    assert.strictEqual(lines[1], '"1[.]2[.]3[.]4","IPv4","VT 12/12; AbuseIPDB 50%","VirusTotal: 12/12 engines flagged; AbuseIPDB: 50% abuse confidence; IPinfo: lookup failed"');
    assert.strictEqual(lines[2], '"d41d8cd98f00b204e9800998ecf8427e","MD5","",""');
  });

  await test('JSON adds evidence/sources only when enriched', () => {
    const rows = JSON.parse(X.buildJson([SAMPLE[0], SAMPLE[1]]));
    assert.strictEqual(rows[0].value, '1.2.3.4');
    assert.strictEqual(rows[0].evidence, 'VT 12/12; AbuseIPDB 50%');
    assert.ok(!('verdict' in rows[0]) && !('score' in rows[0]));
    assert.strictEqual(rows[0].sources.length, 3);
    assert.strictEqual(rows[0].sources[0].fact, '12/12 engines flagged');
    assert.deepStrictEqual(Object.keys(rows[1]), ['value', 'type', 'category']);
  });

  await test('context labels travel in every format (no known_good field)', () => {
    const ctx = { label: 'CDN', detail: 'Akamai (akamaized.net)', lowPriority: false };
    const row = { value: 'a1.akamaized.net', type: 'Domain', category: 'domain', context: ctx };
    const csv = X.buildCsv([row, SAMPLE[1]], { defang: false }).split('\n');
    assert.strictEqual(csv[0], 'Value,Type,Context');
    assert.strictEqual(csv[1], '"a1.akamaized.net","Domain","CDN (Akamai (akamaized.net))"');
    assert.strictEqual(csv[2], '"2001:db8::1","IPv6",""');
    assert.deepStrictEqual(JSON.parse(X.buildJson([row]))[0].context, ctx);
    const ind = X.buildStixBundle([row]).objects[1];
    assert.deepStrictEqual(ind.x_soc_context, { label: 'CDN', detail: 'Akamai (akamaized.net)', low_priority: false });
    assert.ok(X.buildMispEvent([row]).Event.Attribute[0].comment.includes('[CDN (Akamai (akamaized.net))]'));
    assert.ok(X.buildMarkdown([row]).includes('[CDN (Akamai (akamaized.net))]'));
    for (const out of [csv.join('\n'), X.buildJson([row]), JSON.stringify(X.buildStixBundle([row])), JSON.stringify(X.buildMispEvent([row]))]) {
      assert.ok(!/known.?good/i.test(out), 'no known_good in exports');
    }
  });

  await test('Markdown appends the attributed facts and defangs URLs/emails', () => {
    const out = X.buildMarkdown([SAMPLE[0], SAMPLE[4], SAMPLE[3]], { defang: true });
    assert.ok(out.includes('- **IPv4**: 1[.]2[.]3[.]4 | VT 12/12; AbuseIPDB 50%'), out);
    assert.ok(out.includes('bad[at]evil[.]example'), out);
    assert.ok(out.includes('hxxp://x[.]example'), out);
  });

  await test('STIX defang only touches names/notes, never the pattern', () => {
    const b = X.buildStixBundle([SAMPLE[0]], { defang: true });
    assert.strictEqual(b.objects[1].pattern, "[ipv4-addr:value = '1.2.3.4']");
    assert.ok(b.objects[1].name.endsWith('1[.]2[.]3[.]4'));
    const m = X.buildMispEvent([SAMPLE[0]], { defang: true }).Event.Attribute[0];
    assert.strictEqual(m.value, '1[.]2[.]3[.]4');
  });

  console.log('\n--- popup integration ---');
  const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');

  await test('popup.html loads the module before triage_prompt.js and lists the formats', () => {
    assert.ok((html.indexOf('<script src="features/export_formats.js"></script>') > 0 && html.indexOf('<script src="features/export_formats.js"></script>') < html.indexOf('<script src="triage_prompt.js"></script>')));
    const menu = html.slice(html.indexOf('<div id="exportMenu">'), html.indexOf('<span class="menu-group-label">Filter</span>'));
    assert.ok(menu.includes('data-export="stix"') && menu.includes('data-export="misp"'));
    for (const f of ['csv', 'md', 'json', 'stix', 'misp']) assert.ok(menu.includes(`data-defang-format="${f}"`), f);
    assert.ok(menu.includes('<!-- f-export -->') && menu.includes('<!-- end f-export -->'));
  });

  const ctx = await loadPopupToolkit(ROOT, { seed: { socSettings: { theme: 'ember', exportOptions: { defang: { misp: true } } } } });
  const { toolkit, globals, storage } = ctx;
  const exportRow = (value, type, category) => ({
    dataset: { type: category },
    getAttribute: (k) => (k === 'data-type' ? category : null),
    querySelector(sel) {
      if (sel === '.ioc-value') return { textContent: value };
      if (sel === '.ioc-type') return { textContent: type };
      return null;
    },
  });
  const capture = (fn) => {
    const OrigBlob = globals.Blob;
    const origNotify = toolkit.showNotification;
    let content = null;
    globals.Blob = class { constructor(parts) { content = parts.join(''); } };
    toolkit.showNotification = () => {};
    try { fn(); } finally { globals.Blob = OrigBlob; toolkit.showNotification = origNotify; }
    return content;
  };
  const getSettings = () => new Promise((r) => storage.get(['socSettings'], (res) => r(res.socSettings)));

  await test('saved per-format defang prefs load from socSettings.exportOptions', () => {
    assert.ok(globals.SocExport && typeof globals.SocExport.buildStixBundle === 'function', 'module loaded via popup.html');
    assert.strictEqual(toolkit._fexportDefang.misp, true);
    assert.strictEqual(toolkit._fexportDefang.csv, true);
    assert.strictEqual(toolkit._fexportDefang.stix, false);
  });

  await test('STIX export from rows fangs defanged values and carries enrichment', () => {
    toolkit.enrichmentByIoc.set('1.2.3.4', { type: 'ip', result: ENRICH_MAL });
    const out = capture(() => toolkit.exportIOCs('stix', [exportRow('1[.]2[.]3[.]4', 'IPv4', 'ip'), exportRow('CVE-2024-3094', 'CVE', 'cve')]));
    const b = JSON.parse(out);
    const ind = b.objects.find((o) => o.type === 'indicator');
    assert.strictEqual(ind.pattern, "[ipv4-addr:value = '1.2.3.4']");
    assert.strictEqual(ind.x_soc_enrichment.sources[0].fact, '12/12 engines flagged');
    assert.ok(b.objects.some((o) => o.type === 'note' && o.content.includes('CVE-2024-3094')));
  });

  await test('MISP export honours the saved defang pref; to_ids is left to the analyst', () => {
    const ev2 = JSON.parse(capture(() => toolkit.exportIOCs('misp', [exportRow('1.2.3.4', 'IPv4', 'ip')]))).Event;
    assert.strictEqual(ev2.Attribute[0].value, '1[.]2[.]3[.]4');
    assert.strictEqual(ev2.Attribute[0].to_ids, false);
  });

  await test('CSV export: enrichment columns, defang toggle persists in socSettings', async () => {
    const rows = [exportRow('1.2.3.4', 'IPv4', 'ip')];
    let out = capture(() => toolkit.exportIOCs('csv', rows));
    assert.ok(out.startsWith('Value,Type,Evidence,Sources\n"1[.]2[.]3[.]4","IPv4","VT 12/12; AbuseIPDB 50%"'), out);
    await toolkit._fexportSetDefang('csv', false);
    out = capture(() => toolkit.exportIOCs('csv', rows));
    assert.ok(out.includes('"1.2.3.4","IPv4","VT 12/12; AbuseIPDB 50%"'), out);
    const s = await getSettings();
    assert.strictEqual(s.exportOptions.defang.csv, false);
    assert.strictEqual(s.exportOptions.defang.misp, true, 'other prefs kept');
    assert.strictEqual(s.theme, 'ember', 'other socSettings keys kept');
  });

  await test('defang checkboxes reflect prefs and save on change', async () => {
    const box = globals.document.getElementById('exportDefangOptions');
    const mk = (fmt) => { const el = globals.document.createElement('input'); el.getAttribute = (k) => (k === 'data-defang-format' ? fmt : null); return el; };
    const inputs = ['csv', 'md', 'json', 'stix', 'misp'].map(mk);
    box.__setQuerySelectorAll('input[data-defang-format]', inputs);
    toolkit._fexportInit();
    await new Promise((r) => setTimeout(r, 10));
    assert.deepStrictEqual(inputs.map((i) => i.checked), [false, true, false, false, true]);
    let stopped = false;
    box._listeners.click({ stopPropagation: () => { stopped = true; } });
    assert.ok(stopped, 'checkbox clicks must not close the dropdown');
    inputs[3].checked = true;
    inputs[3]._listeners.change();
    await new Promise((r) => setTimeout(r, 10));
    assert.strictEqual((await getSettings()).exportOptions.defang.stix, true);
    assert.strictEqual(toolkit._fexportDefang.stix, true);
  });

  await test('md-links / obsidian exports keep their own paths', () => {
    const out = capture(() => toolkit.exportIOCs('obsidian', [exportRow('1.2.3.4', 'IPv4', 'ip')]));
    assert.ok(out.includes('# IOC Analysis Graph'));
  });

  console.log('\n========================================');
  console.log(`  Passed: ${passed}`);
  console.log(`  Failed: ${failed}`);
  console.log('========================================');
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
