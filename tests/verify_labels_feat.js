'use strict';
/**
 * SOC Analyst Toolkit - evidence and context labels.
 *
 *   - features/allowlist.js: every context label (Allowlist, Internal,
 *     Reserved, Vendor, Cloud, CDN, Shared hosting), which ones are
 *     low-priority, the CDN opt-in, and that the user allowlist wins.
 *   - features/evidence.js: attributed per-source facts, "no data".
 *   - popup.js (real code via tests/popup_harness.js): rows, the enrichment
 *     panel and toasts show attributed facts and never a risk score or a
 *     verdict of the toolkit's own; label badges and suppression in the UI.
 * Run with: node tests/verify_labels_feat.js
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { loadPopupToolkit } = require('./popup_harness.js');
const A = require('../features/allowlist.js');
const E = require('../features/evidence.js');
const Cases = require('../features/investigations.js');

const ROOT = path.join(__dirname, '..');
let passed = 0;
let failed = 0;

function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => { console.log('[PASS]', name); passed++; })
    .catch((e) => { console.error('[FAIL]', name); console.error('  ', e && e.message ? e.message : e); failed++; });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const ioc = (category, value, type) => ({ category, value, type: type || category });

// Strip tags so assertions see what the analyst reads.
const visible = (html) => String(html).replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
// Our own judgment words. Provider-attributed facts are checked separately.
const OWN_JUDGMENT = /\brisk\b|risk score|high risk|known-good|\bsafe\b|\bclean\b|\bbenign\b/i;

const ENRICHED = {
  ioc: '45.77.12.9',
  iocType: 'ip',
  summary: { verdict: 'malicious', riskScore: 92, confidence: 0.9, tags: ['vpn'] },
  sources: [
    { provider: 'virustotal', displayName: 'VirusTotal', status: 'success', data: { last_analysis_stats: { malicious: 12, suspicious: 1, harmless: 50, undetected: 7 } } },
    { provider: 'abuseipdb', displayName: 'AbuseIPDB', status: 'success', data: { abuseConfidenceScore: 85, totalReports: 31 } },
    { provider: 'scamalytics', displayName: 'Scamalytics', status: 'error', errorCode: 'API_KEY_MISSING', errorMessage: 'Scamalytics username and API key not set' },
    { provider: 'ipaddressto', displayName: 'IPAddress.to', status: 'no_data', data: null },
  ],
};

const URL_ENRICHED = {
  ioc: 'http://evil.example/a',
  iocType: 'url',
  summary: { verdict: 'malicious', riskScore: 85 },
  sources: [
    { provider: 'urlhaus', displayName: 'URLhaus', status: 'success', data: { queryStatus: 'ok', threat: 'malware_download', urlStatus: 'online' } },
    { provider: 'urlscan', displayName: 'urlscan.io', status: 'success', data: { verdict: 'malicious', score: 100, scanLink: 'https://urlscan.io/result/x/' } },
    { provider: 'phishtank', displayName: 'PhishTank', status: 'success', data: { inDatabase: false, verified: false } },
    { provider: 'virustotal', displayName: 'VirusTotal', status: 'success', data: { malicious: 9, suspicious: 0, harmless: 60, undetected: 1 } },
  ],
};

async function main() {
  // ------------------------------------------------------------ labels (unit)
  console.log('\n--- context labels ---');
  const c = A.compile({});
  const m = (cat, v, cfg) => (cfg ? A.compile(cfg) : c).match(ioc(cat, v));

  await test('each label: Internal, Reserved, Vendor, Cloud, CDN, Shared hosting, Allowlist', () => {
    const cases = [
      ['ip', '10.1.2.3', 'Internal', /private range 10\.0\.0\.0\/8/],
      ['ip', '100.64.0.1', 'Internal', /CGNAT/],
      ['ip', 'fd00::1', 'Internal', /unique-local/],
      ['domain', 'dc01.corp', 'Internal', /\.corp/],
      ['domain', 'localhost', 'Internal', /localhost/],
      ['ip', '192.0.2.7', 'Reserved', /documentation range 192\.0\.2\.0\/24/],
      ['ip', '127.0.0.1', 'Reserved', /loopback/],
      ['ip', '224.0.0.251', 'Reserved', /multicast/],
      ['ip', '2001:db8::1', 'Reserved', /documentation/],
      ['domain', 'update.microsoft.com', 'Vendor', /^Microsoft \(microsoft\.com\)$/],
      ['domain', 'www.apple.com', 'Vendor', /^Apple/],
      ['domain', 'fonts.gstatic.com', 'Vendor', /^Google/],
      ['domain', 'amazonaws.com', 'Cloud', /^AWS/],
      ['domain', 'portal.azure.com', 'Cloud', /Azure/],
      ['domain', 'a248.e.akamai.net', 'CDN', /^Akamai \(akamai\.net\)$/],
      ['domain', 'd111111abcdef8.cloudfront.net', 'CDN', /CloudFront/],
      ['domain', 'global.fastly.net', 'CDN', /Fastly/],
      ['domain', 'cdnjs.cloudflare.com', 'CDN', /cdnjs/],
      ['domain', 'cdn.jsdelivr.net', 'CDN', /jsDelivr/],
      ['domain', 'unpkg.com', 'CDN', /unpkg/],
      ['domain', 'x.azureedge.net', 'CDN', /Azure CDN/],
      ['domain', 'z.b-cdn.net', 'CDN', /Bunny/],
      ['domain', 'wpc.edgecastcdn.net', 'CDN', /Edgecast/],
      ['url', 'https://cdn.jsdelivr.net/npm/x/dist/x.js', 'CDN', /jsDelivr/],
      ['domain', 'evil.github.io', 'Shared hosting', /^github\.io$/],
      ['domain', 'x.pages.dev', 'Shared hosting', /pages\.dev/],
      ['url', 'https://bucket.s3.amazonaws.com/p.exe', 'Shared hosting', /amazonaws\.com/],
      ['domain', 'storage.googleapis.com', 'Shared hosting', /storage\.googleapis\.com/],
    ];
    for (const [cat, v, label, detail] of cases) {
      const hit = m(cat, v);
      assert.ok(hit, `${v}: no label`);
      assert.strictEqual(hit.label, label, `${v}: ${hit.label}`);
      assert.ok(detail.test(hit.detail), `${v}: detail "${hit.detail}"`);
      assert.strictEqual(hit.reason, `${label}: ${hit.detail}`);
    }
    const user = m('domain', 'hr.acme.example', { entries: '# corp\n*.acme.example' });
    assert.strictEqual(user.label, 'Allowlist');
    assert.strictEqual(user.detail, '*.acme.example (line 2)');
    assert.strictEqual(user.lowPriority, true);
    assert.strictEqual(m('ip', '45.77.12.9'), null, 'public IP: no label');
    assert.strictEqual(m('domain', 'evil-c2.xyz'), null, 'unknown domain: no label');
  });

  await test('low-priority set: Allowlist, Internal, Reserved, Vendor, Cloud', () => {
    for (const [cat, v] of [['ip', '10.0.0.1'], ['ip', '192.0.2.1'], ['domain', 'nas.lan'], ['domain', 'microsoft.com'], ['domain', 'amazonaws.com']]) {
      assert.strictEqual(m(cat, v).lowPriority, true, v);
      assert.strictEqual(c.isLowPriority(ioc(cat, v)), true, v);
    }
  });

  await test('CDN hosts are labelled but NOT low-priority by default', () => {
    assert.strictEqual(A.DEFAULTS.cdnLowPriority, false);
    for (const v of ['a1.akamaized.net', 'd1.cloudfront.net', 'cdn.jsdelivr.net']) {
      const hit = m('domain', v);
      assert.strictEqual(hit.label, 'CDN', v);
      assert.strictEqual(hit.lowPriority, false, v);
    }
  });

  await test('"Treat CDN hosts as low-priority" makes bare CDN names low-priority, never CDN URLs', () => {
    const on = A.compile({ cdnLowPriority: true });
    assert.strictEqual(on.config.cdnLowPriority, true);
    assert.strictEqual(on.match(ioc('domain', 'a1.akamaized.net')).lowPriority, true);
    assert.strictEqual(on.match(ioc('url', 'https://a1.akamaized.net/payload.exe')).label, 'CDN');
    assert.strictEqual(on.match(ioc('url', 'https://a1.akamaized.net/payload.exe')).lowPriority, false, 'payload URL on a CDN stays');
  });

  await test('shared hosting is never low-priority, whatever the toggles', () => {
    for (const cfg of [{}, { cdnLowPriority: true }, { builtins: { majorInfra: true } }]) {
      for (const v of ['evil.github.io', 'x.workers.dev', 'abc.ngrok-free.app', 'x.duckdns.org']) {
        const hit = A.compile(cfg).match(ioc('domain', v));
        assert.strictEqual(hit.label, 'Shared hosting', v);
        assert.strictEqual(hit.lowPriority, false, v);
      }
    }
  });

  await test('the user allowlist wins over every built-in label', () => {
    const cfg = { entries: 'evil.github.io\na1.akamaized.net\nupdate.microsoft.com\n10.0.0.0/8', cdnLowPriority: false };
    for (const [cat, v] of [['domain', 'evil.github.io'], ['domain', 'a1.akamaized.net'], ['domain', 'update.microsoft.com'], ['ip', '10.1.1.1']]) {
      const hit = m(cat, v, cfg);
      assert.strictEqual(hit.label, 'Allowlist', v);
      assert.strictEqual(hit.source, 'user', v);
      assert.strictEqual(hit.lowPriority, true, v);
    }
  });

  await test('stored config keys stay backward compatible (old settings load, new key defaults off)', () => {
    const old = { version: 1, enabled: true, builtins: { privateIps: true, localNames: false, majorInfra: true }, entries: 'a.example', hideKnownGood: true, includeKnownGood: true, graphKnownGood: false };
    const n = A.normalizeConfig(old);
    assert.strictEqual(n.hideKnownGood, true);
    assert.strictEqual(n.includeKnownGood, true);
    assert.strictEqual(n.graphKnownGood, false);
    assert.strictEqual(n.builtins.localNames, false);
    assert.strictEqual(n.cdnLowPriority, false, 'new key defaults to off');
    assert.strictEqual(A.STORAGE_KEY, 'allowlist');
  });

  // ------------------------------------------------------------ evidence (unit)
  console.log('\n--- evidence ---');

  await test('per-source facts are attributed, in each provider\'s own terms', () => {
    assert.strictEqual(E.factsLine(ENRICHED), 'VT 12/70 · AbuseIPDB 85% · IPAddress.to: no data');
    assert.strictEqual(E.factsLine(ENRICHED, { includeFailures: true }), 'VT 12/70 · AbuseIPDB 85% · IPAddress.to: no data · Scamalytics: no API key');
    assert.strictEqual(E.factsLine(URL_ENRICHED), 'URLhaus: listed · urlscan: malicious verdict · PhishTank: not listed · VT 9/70');
    assert.strictEqual(E.factsFor(URL_ENRICHED)[0].fact, 'listed (malware_download, online)', 'full fact keeps the detail');
    const facts = E.factsFor(ENRICHED);
    assert.strictEqual(facts[1].fact, '85% abuse confidence, 31 reports');
    assert.strictEqual(E.factsLine({ sources: [] }), 'no data');
    assert.strictEqual(E.factsLine(null), 'no data');
  });

  await test('more providers: MalwareBazaar, crt.sh, RDAP, DNS, Scamalytics, URLhaus not listed', () => {
    const f = (provider, data, status = 'success') => E.sourceFact({ provider, status, data }).text;
    assert.strictEqual(f('malwarebazaar', { signature: 'AgentTesla' }), 'MalwareBazaar: AgentTesla');
    assert.strictEqual(f('malwarebazaar', null, 'no_data'), 'MalwareBazaar: not found');
    assert.strictEqual(f('crtsh', { subdomains: ['a', 'b'] }), 'crt.sh: 2 names');
    assert.strictEqual(f('rdap', { ageDays: 3, registered: '2026-12-08T00:00:00Z' }), 'RDAP: 3 days old');
    assert.strictEqual(E.sourceFact({ provider: 'rdap', status: 'success', data: { ageDays: 3 } }).fact, 'registered 3 days ago');
    assert.strictEqual(f('dns', { a: ['1.2.3.4'], aaaa: [] }), 'DNS: 1 address');
    assert.strictEqual(f('scamalytics', { score: 87, risk: 'high' }), 'Scamalytics 87/100 (high)');
    assert.strictEqual(f('urlhaus', { queryStatus: 'not_found', threat: null }, 'no_data'), 'URLhaus: not listed');
    assert.strictEqual(f('virustotal', { last_analysis_stats: null }), 'VT: no data');
  });

  await test('saved cases keep each source fact; restored results render it', () => {
    const sum = Cases.summarizeEnrichment(new Map([['45.77.12.9', { type: 'ip', result: ENRICHED }]]));
    assert.deepStrictEqual(sum['45.77.12.9'].sources.map((s) => s.fact),
      ['12/70 engines flagged', '85% abuse confidence, 31 reports', 'no API key', 'no data']);
    const back = Cases.enrichmentToResults(sum).get('45.77.12.9');
    assert.strictEqual(E.factsLine(back.result), 'VT 12/70 · AbuseIPDB 85% · IPAddress.to: no data');
  });

  // ------------------------------------------------------------ popup
  console.log('\n--- popup integration ---');
  const kit = await loadPopupToolkit(ROOT);
  const { toolkit, document, globals } = kit;

  function captureList() {
    const results = document.getElementById('iocResults');
    const listEl = { innerHTML: '', dataset: {}, addEventListener() {} };
    results.__setQuerySelector('.ioc-list', listEl);
    document.__setQuerySelector('.ioc-list', listEl);
    results.__setQuerySelector('.ioc-count', { textContent: '' });
    document.__setQuerySelector('.ioc-count', { textContent: '' });
    return listEl;
  }
  function rowHtml(listHtml, value) {
    const i = listHtml.indexOf(`data-value="${value}"`);
    if (i === -1) return null;
    const start = listHtml.lastIndexOf('<div class="ioc-item', i);
    const next = listHtml.indexOf('<div class="ioc-item', i);
    return listHtml.slice(start, next === -1 ? undefined : next);
  }

  await test('evidence-module script loads before export_formats and investigations', () => {
    const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');
    const ev = html.indexOf('<script src="features/evidence.js"></script>');
    assert.ok(ev > 0 && ev < html.indexOf('<script src="features/export_formats.js"></script>'));
    assert.ok(ev < html.indexOf('<script src="features/investigations.js"></script>'));
    assert.ok(typeof globals.SocEvidence === 'object');
    assert.ok(!/enrichmentRiskFill|enrichmentRiskScore|Risk Score/.test(html), 'risk bar markup removed');
  });

  await test('row: attributed facts line, no risk score column, no verdict chip of our own', () => {
    const html = toolkit._renderRowStatusCellInner({ type: 'ip', result: ENRICHED });
    assert.ok(/class="row-status-chip evidence"/.test(html), html);
    assert.ok(visible(html).includes('VT 12/70 · AbuseIPDB 85% · IPAddress.to: no data'), html);
    assert.ok(!/row-risk|Risk score|malicious|suspicious/.test(html), html);
    assert.ok(!OWN_JUDGMENT.test(visible(html)) && !/title="[^"]*risk/i.test(html), html);
    const summary = toolkit._renderRowEnrichmentSummary({ type: 'ip', result: ENRICHED });
    assert.ok(/summary-fact">12\/70 engines flagged</.test(summary), summary);
    assert.ok(/summary-fact">no API key</.test(summary), summary);
    assert.ok(!OWN_JUDGMENT.test(visible(summary)), summary);
  });

  await test('enrichment panel: per-source facts, source count badge, no risk bar or merged verdict', () => {
    const panel = document.getElementById('enrichmentDetailPanel');
    panel.scrollIntoView = () => {};
    toolkit.showEnrichmentPanel(ENRICHED);
    const badge = document.getElementById('enrichmentVerdictBadge');
    assert.strictEqual(badge.textContent, '2/4 sources answered');
    assert.strictEqual(badge.className, 'enrichment-verdict-badge unknown', 'neutral styling');
    const facts = document.getElementById('enrichmentFacts').innerHTML;
    assert.ok(/VirusTotal<\/span><span class="enrichment-fact-text">12\/70 engines flagged/.test(facts), facts);
    assert.ok(/AbuseIPDB<\/span><span class="enrichment-fact-text">85% abuse confidence, 31 reports/.test(facts), facts);
    assert.ok(/IPAddress\.to<\/span><span class="enrichment-fact-text">no data/.test(facts), facts);
    assert.ok(!OWN_JUDGMENT.test(visible(facts) + ' ' + badge.textContent), facts);
    assert.ok(!/malicious/.test(badge.textContent));
  });

  await test('toasts: attributed facts instead of "(risk: N)"', async () => {
    const notes = [];
    const origNote = toolkit.showNotification;
    const origSend = globals.chrome.runtime.sendMessage;
    const origConsent = toolkit._ensureConsent;
    toolkit.showNotification = (msg) => notes.push(String(msg));
    toolkit._ensureConsent = async () => true;
    toolkit.applyAgentResultToGraph = () => {};
    toolkit.showEnrichmentPanel = () => {};
    try {
      globals.chrome.runtime.sendMessage = (msg, cb) => { cb(msg.iocType === 'url' ? URL_ENRICHED : ENRICHED); };
      await toolkit.triggerIpEnrichment('45.77.12.9', 'n1');
      await toolkit.triggerHashEnrichment('a'.repeat(64), 'n2');
      await toolkit.triggerUrlEnrichment('http://evil.example/a', 'n3');
    } finally {
      toolkit.showNotification = origNote;
      globals.chrome.runtime.sendMessage = origSend;
      toolkit._ensureConsent = origConsent;
      delete toolkit.applyAgentResultToGraph;
      delete toolkit.showEnrichmentPanel;
    }
    const done = notes.filter((n) => /enriched/.test(n));
    assert.deepStrictEqual(done, [
      'IP enriched: VT 12/70 · AbuseIPDB 85% · IPAddress.to: no data',
      'Hash enriched: VT 12/70 · AbuseIPDB 85% · IPAddress.to: no data',
      'URL enriched: URLhaus: listed · urlscan: malicious verdict · PhishTank: not listed · +1',
    ]);
    for (const n of done) assert.ok(!/risk|verdict:/.test(n), n);
  });

  await test('rows: neutral label badge + detail; only low-priority rows are muted', async () => {
    await toolkit._allowlistSave({ entries: '*.acme-corp.com', cdnLowPriority: false });
    const listEl = captureList();
    toolkit.enableGraph = false;
    toolkit.autoEnrich = false;
    document.getElementById('iocInput').value = 'beacon 45.77.12.9 and 10.1.1.5, hr.acme-corp.com, a1.akamaized.net, evil.github.io, update.microsoft.com, 192.0.2.44';
    toolkit.analyzeIOCs();
    const html = listEl.innerHTML;
    const want = {
      '10.1.1.5': ['Internal', true], 'hr.acme-corp.com': ['Allowlist', true], 'a1.akamaized.net': ['CDN', false],
      'evil.github.io': ['Shared hosting', false], 'update.microsoft.com': ['Vendor', true], '192.0.2.44': ['Reserved', true],
    };
    for (const [v, [label, low]] of Object.entries(want)) {
      const row = rowHtml(html, v);
      assert.ok(row, v);
      assert.ok(new RegExp(`class="context-badge" data-label="${label}"[^>]*>${label}</span>`).test(row), `${v}: ${label} badge`);
      assert.strictEqual(/class="ioc-item low-priority"/.test(row), low, `${v}: low-priority=${low}`);
      assert.ok(!/known-good/.test(row), v);
    }
    assert.ok(/title="Vendor: Microsoft \(microsoft\.com\) \(low-priority\)"/.test(rowHtml(html, 'update.microsoft.com')), 'detail in the tooltip');
    assert.ok(/context only, not suppressed/.test(rowHtml(html, 'a1.akamaized.net')), 'CDN tooltip says context only');
    assert.ok(/allowlist-add-btn/.test(rowHtml(html, 'a1.akamaized.net')), 'context-only rows can still be allowlisted');
    assert.ok(!/context-badge/.test(rowHtml(html, '45.77.12.9')), 'unlabelled public IP');
    assert.strictEqual(document.getElementById('allowlistHideToggle').textContent, 'Hide low-priority (4)');
  });

  await test('CDN and shared hosting stay in enrichment and the graph by default; the CDN toggle moves CDN out', async () => {
    const list = [ioc('domain', 'a1.akamaized.net', 'Domain'), ioc('domain', 'evil.github.io', 'Domain'), ioc('domain', 'update.microsoft.com', 'Domain')];
    await toolkit._allowlistSave({ cdnLowPriority: false });
    assert.deepStrictEqual(Array.from(toolkit.groupEnrichableByType(list).domain), ['a1.akamaized.net', 'evil.github.io']);
    assert.deepStrictEqual(toolkit._allowlistGraphIocs(list).map((i) => i.value), ['a1.akamaized.net', 'evil.github.io']);
    // Settings checkbox wiring.
    const cb = document.getElementById('allowlistCdnLowPriority');
    await cb._listeners.change({ target: { checked: true } });
    await sleep(10);
    assert.strictEqual(toolkit._allowlistConfig().cdnLowPriority, true);
    assert.strictEqual((await kit.storage.get(['allowlist'])).allowlist.cdnLowPriority, true);
    assert.strictEqual(cb.checked, true);
    assert.deepStrictEqual(Array.from(toolkit.groupEnrichableByType(list).domain), ['evil.github.io']);
    assert.deepStrictEqual(toolkit._allowlistGraphIocs(list).map((i) => i.value), ['evil.github.io'], 'shared hosting never leaves');
    await cb._listeners.change({ target: { checked: false } });
    await sleep(10);
    assert.strictEqual(toolkit._allowlistConfig().cdnLowPriority, false);
  });

  await test('settings card and header use the low-priority wording', () => {
    const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');
    const block = html.slice(html.indexOf('id="allowlistSection"'), html.indexOf('<!-- end allowlist -->'));
    for (const s of ['Treat CDN hosts as low-priority', 'Include low-priority in Copy All and exports', 'Show low-priority in the IOC graph']) {
      assert.ok(block.includes(s), s);
    }
    assert.ok(!/known-good/i.test(block), 'no known-good wording left');
    assert.ok(/<input type="checkbox" id="allowlistCdnLowPriority">/.test(block), 'CDN toggle defaults off');
  });

  await test('exports from rows carry the label (context), not known_good', () => {
    const blobs = [];
    const OrigBlob = globals.Blob;
    globals.Blob = class { constructor(parts) { blobs.push(parts.join('')); } };
    const row = (value, category, type) => {
      const r = document.createElement('div');
      r.classList.add('ioc-item');
      r.dataset.value = value;
      r.dataset.type = category;
      r.setAttribute('data-value', value);
      r.setAttribute('data-type', category);
      const v = document.createElement('div');
      v.textContent = value;
      const t = document.createElement('span');
      t.textContent = type;
      r.__setQuerySelector('.ioc-value', v);
      r.__setQuerySelector('.ioc-type', t);
      return r;
    };
    try {
      toolkit.exportIOCs('json', [row('a1.akamaized.net', 'domain', 'Domain')]);
    } finally {
      globals.Blob = OrigBlob;
    }
    const out = JSON.parse(blobs[0]);
    assert.deepStrictEqual(out[0].context, { label: 'CDN', detail: 'Akamai (akamaized.net)', lowPriority: false });
    assert.ok(!/known.?good/i.test(blobs[0]));
  });

  await test('no own-judgment strings in user-facing popup.html text', () => {
    const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8')
      .replace(/<style>[\s\S]*?<\/style>/g, '')
      .replace(/<script[\s\S]*?<\/script>/g, '')
      .replace(/<!--[\s\S]*?-->/g, '');
    const text = visible(html) + ' ' + [...html.matchAll(/(?:title|placeholder|aria-label)="([^"]*)"/g)].map((x) => x[1]).join(' ');
    assert.ok(!/\brisk score\b|\bhigh risk\b|known-good|\bverdicts?\b/i.test(text), (text.match(/.{40}(?:risk score|high risk|known-good|verdicts?).{40}/i) || [''])[0]);
  });

  console.log(`\nLabels and evidence: ${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
}

main().catch((e) => { console.error(e); process.exit(1); });
