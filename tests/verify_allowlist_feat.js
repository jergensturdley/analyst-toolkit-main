'use strict';
/**
 * SOC Analyst Toolkit - allowlist / low-priority suppression (features/allowlist.js).
 *
 * Pure-unit tests of the SocAllowlist matcher via require(), plus popup
 * integration through tests/popup_harness.js (real popup.js + the feature
 * module loaded the way popup.html loads it).
 * Run with: node tests/verify_allowlist_feat.js
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { loadPopupToolkit } = require('./popup_harness.js');
const A = require('../features/allowlist.js');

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

process.on('unhandledRejection', (e) => {
  console.error('[FAIL] unhandled rejection:', e && e.message ? e.message : e);
  failed++;
});

// Render IOC rows into a capturing list element; returns the list stub.
function captureList(document) {
  const results = document.getElementById('iocResults');
  const listEl = { innerHTML: '', dataset: {}, addEventListener() {} };
  results.__setQuerySelector('.ioc-list', listEl);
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

function makeRow(document, value, category, lowPriority) {
  const row = document.createElement('div');
  row.classList.add('ioc-item');
  if (lowPriority) row.classList.add('low-priority');
  row.dataset.value = value;
  row.dataset.type = category;
  row.setAttribute('data-value', value);
  row.setAttribute('data-type', category);
  const v = document.createElement('div');
  v.textContent = value;
  v.closest = (sel) => (sel === '.ioc-item' ? row : null);
  const t = document.createElement('span');
  t.textContent = category === 'ip' ? 'IPv4' : category;
  row.__setQuerySelector('.ioc-value', v);
  row.__setQuerySelector('.ioc-type', t);
  return { row, valueEl: v };
}

async function main() {
  console.log('=== SOC Analyst Toolkit - allowlist feature tests ===\n');

  // ------------------------------------------------------------ unit
  console.log('--- matcher unit tests ---');

  await test('IPv4 CIDR matching covers the range and nothing outside it', () => {
    assert.strictEqual(A.ipInCidr('10.20.255.1', '10.20.0.0/16'), true);
    assert.strictEqual(A.ipInCidr('10.21.0.1', '10.20.0.0/16'), false);
    assert.strictEqual(A.ipInCidr('8.8.8.8', '8.8.8.8/32'), true);
    assert.strictEqual(A.ipInCidr('1.2.3.4', '0.0.0.0/0'), true);
    assert.strictEqual(A.ipInCidr('1.2.3.4', '2001:db8::/32'), false, 'family mismatch');
    assert.strictEqual(A.parseCidr('10.0.0.0/33'), null);
  });

  await test('IPv6 CIDR matching handles :: compression and non-nibble prefixes', () => {
    assert.strictEqual(A.ipInCidr('2001:db8:1:ffff::1', '2001:db8:1::/48'), true);
    assert.strictEqual(A.ipInCidr('2001:db8:2::1', '2001:db8:1::/48'), false);
    assert.strictEqual(A.ipInCidr('2001:db8:8000::1', '2001:db8:8000::/33'), true);
    assert.strictEqual(A.ipInCidr('2001:db8:7fff::1', '2001:db8:8000::/33'), false);
  });

  await test('user list: exact IP, CIDR, IPv6 canonical form', () => {
    const c = A.compile({ entries: '8.8.8.8\n10.20.0.0/16\n2001:DB8:0:0::5\n2001:db8:1::/48' });
    assert.deepStrictEqual(c.errors, []);
    assert.ok(c.match(ioc('ip', '8.8.8.8')));
    assert.ok(!c.match(ioc('ip', '8.8.4.4')));
    assert.strictEqual(c.match(ioc('ip', '10.20.3.4')).source, 'user');
    assert.ok(c.match(ioc('ip', '2001:db8::5')), 'IPv6 compared canonically');
    assert.ok(c.match(ioc('ip', '2001:db8:1:2::9')));
  });

  await test('suffix *.domain matches the domain and subdomains on a label boundary only', () => {
    const c = A.compile({ entries: '*.corp.example', builtins: { majorInfra: false } });
    assert.ok(c.match(ioc('domain', 'corp.example')));
    assert.ok(c.match(ioc('domain', 'a.b.corp.example')));
    assert.ok(c.match(ioc('url', 'https://vpn.corp.example/login')), 'user domain entries cover URL hosts');
    assert.ok(c.match(ioc('email', 'it@corp.example')), 'and email domains');
    assert.ok(!c.match(ioc('domain', 'evilcorp.example')));
    assert.ok(!c.match(ioc('domain', 'corp.example.evil.com')));
  });

  await test('exact domain entry does not cover subdomains', () => {
    const c = A.compile({ entries: 'example.org' });
    assert.ok(c.match(ioc('domain', 'EXAMPLE.org')));
    assert.ok(!c.match(ioc('domain', 'cdn.example.org')));
  });

  await test('exact hash (case-insensitive) and URL entries', () => {
    const c = A.compile({ entries: 'D41D8CD98F00B204E9800998ECF8427E\nhttps://Good.example/Path/' });
    assert.ok(c.match(ioc('hash', 'd41d8cd98f00b204e9800998ecf8427e', 'MD5')));
    assert.ok(!c.match(ioc('hash', 'e41d8cd98f00b204e9800998ecf8427e', 'MD5')));
    assert.ok(c.match(ioc('url', 'https://good.example/Path')));
    assert.ok(!c.match(ioc('url', 'https://good.example/path/other')));
  });

  await test('type:value prefix restricts the entry to that IOC type', () => {
    const c = A.compile({ entries: 'domain:shared.example\nfile:C:\\Windows\\System32\\svchost.exe\nsha256:' + 'a'.repeat(64) });
    assert.deepStrictEqual(c.errors, []);
    assert.ok(c.match(ioc('domain', 'shared.example')));
    assert.ok(!c.match(ioc('url', 'https://shared.example/x')), 'domain: prefix must not match URLs');
    assert.ok(!c.match(ioc('email', 'a@shared.example')), 'or emails');
    assert.ok(c.match(ioc('file', 'c:\\windows\\system32\\svchost.exe', 'Windows Path')));
    assert.ok(c.match(ioc('hash', 'A'.repeat(64), 'SHA256')));
    assert.ok(!c.match(ioc('hash', 'a'.repeat(64) + 'b'.repeat(64), 'SHA512')));
  });

  await test('IPv6 and URLs are not mistaken for a type: prefix', () => {
    const { rules, errors } = A.parseEntries('fe80::1\nhttps://x.example/a\nip:::1');
    assert.deepStrictEqual(errors, []);
    assert.deepStrictEqual(rules.map((r) => r.kind), ['ip', 'url', 'ip']);
    assert.strictEqual(rules[2].type, 'ip');
  });

  await test('comments, blank lines and bad lines are reported, not fatal', () => {
    const { rules, errors } = A.parseEntries('# header\n\nexample.com # inline\nnot a thing\n*.com');
    assert.strictEqual(rules.length, 1);
    assert.strictEqual(rules[0].value, 'example.com');
    assert.deepStrictEqual(errors.map((e) => e.line), [4, 5]);
  });

  await test('wildcards on shared/free hosting are refused; exact hosts there are allowed', () => {
    for (const s of ['github.io', 'pages.dev', 'workers.dev', 'blogspot.com', 'ngrok-free.app', 's3.amazonaws.com',
      'amazonaws.com', 'azurewebsites.net', 'firebaseapp.com', 'duckdns.org', 'trycloudflare.com', 'windows.net']) {
      const { rules, errors } = A.parseEntries('*.' + s);
      assert.strictEqual(rules.length, 0, '*.' + s + ' must be refused');
      assert.ok(/shared\/free hosting/.test(errors[0].reason), errors[0].reason);
    }
    const c = A.compile({ entries: 'myteam.github.io' });
    assert.ok(c.isLowPriority(ioc('domain', 'myteam.github.io')));
    // Other hosts there only get a context label, never low-priority.
    assert.ok(!c.isLowPriority(ioc('domain', 'evil.github.io')));
    assert.strictEqual(c.match(ioc('domain', 'evil.github.io')).label, 'Shared hosting');
  });

  await test('built-in private/reserved IPs mirror background isPrivateIP', () => {
    const c = A.compile({});
    for (const ip of ['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '127.0.0.1', '169.254.1.1',
      '100.64.0.1', '0.1.2.3', '192.0.2.5', '198.51.100.7', '203.0.113.9', '198.19.0.1', '224.0.0.251', '255.255.255.255',
      '::1', '::', 'fe80::1', 'fd00::1', 'ff02::1', '2001:db8::1', '::ffff:10.0.0.1']) {
      const m = c.match(ioc('ip', ip));
      assert.ok(m && m.source === 'privateIps', ip);
    }
    for (const ip of ['8.8.8.8', '172.32.0.1', '100.128.0.1', '2606:4700::1111']) {
      assert.strictEqual(c.match(ioc('ip', ip)), null, ip);
    }
    assert.ok(c.match(ioc('url', 'http://10.0.0.5:8080/admin')), 'URL with a private IP host');
    assert.ok(/192\.168\.0\.0\/16/.test(c.match(ioc('ip', '192.168.1.1')).reason));
  });

  await test('built-in table matches background.js NON_PUBLIC_IPV4 (copy kept in sync)', () => {
    const bg = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
    const block = /const NON_PUBLIC_IPV4 = \[([\s\S]*?)\]\.map/.exec(bg)[1];
    const bgRanges = [...block.matchAll(/\['([\d.]+)', (\d+)\]/g)].map((m) => `${m[1]}/${m[2]}`).sort();
    assert.deepStrictEqual(A.NON_PUBLIC_IPV4.map((r) => r.text).sort(), bgRanges);
  });

  await test('built-in local names: localhost, .local/.internal/.corp/.lan', () => {
    const c = A.compile({});
    for (const d of ['localhost', 'printer.local', 'db.internal', 'dc01.corp', 'nas.lan']) {
      assert.ok(c.match(ioc('domain', d)), d);
    }
    assert.ok(c.match(ioc('url', 'http://intranet.corp/x')));
    assert.strictEqual(c.match(ioc('domain', 'localcorp.com')), null);
    assert.strictEqual(c.match(ioc('domain', 'corp.evil.com')), null);
  });

  await test('built-in major infrastructure: registrable-domain suffix, bare domains only', () => {
    const c = A.compile({});
    // Akamai edge hosts (a1.akamaiedge.net) moved to the CDN list: labelled,
    // not low-priority by default (see verify_labels_feat.js).
    for (const d of ['microsoft.com', 'update.microsoft.com', 'ctldl.windowsupdate.com', 'www.google.com',
      'fonts.gstatic.com', 'cloudflare.com', 'amazonaws.com', 'github.com']) {
      const m = c.match(ioc('domain', d));
      assert.ok(m && m.source === 'majorInfra' && m.lowPriority, d);
    }
    // Look-alikes, payload URLs and emails are never suppressed by the built-in.
    for (const d of ['microsoft.com.evil.net', 'evilmicrosoft.com', 'trycloudflare.com']) {
      assert.strictEqual(c.match(ioc('domain', d)), null, d);
    }
    assert.ok(!c.isLowPriority(ioc('domain', 'x.trycloudflare.com')), 'tunnel host: context label only');
    assert.strictEqual(c.match(ioc('url', 'https://github.com/evil/repo/releases/download/x.exe')), null);
    assert.strictEqual(c.match(ioc('url', 'https://docs.google.com/forms/d/phish')), null);
    assert.strictEqual(c.match(ioc('email', 'attacker@google.com')), null);
  });

  await test('abusable hosts are excluded from the built-ins (S3 buckets, github.io, pages.dev ...)', () => {
    const c = A.compile({});
    for (const d of ['bucket.s3.amazonaws.com', 'ec2-1-2-3-4.compute-1.amazonaws.com', 'evil.github.io',
      'raw.githubusercontent.com', 'x.pages.dev', 'x.workers.dev', 'x.blogspot.com', 'x.ngrok-free.app',
      'x.azurewebsites.net', 'x.firebaseapp.com', 'x.duckdns.org', 'storage.googleapis.com']) {
      // Labelled "Shared hosting" for context, never low-priority.
      const m = c.match(ioc('domain', d));
      assert.ok(m && m.label === 'Shared hosting' && !m.lowPriority, d);
    }
    for (const e of A.MAJOR_INFRA) {
      assert.ok(!A.ABUSABLE_SUFFIXES.some((s) => e.domain === s && e.mode === 'suffix'), e.domain);
    }
  });

  await test('built-in toggles and master switch turn matching off', () => {
    assert.strictEqual(A.compile({ builtins: { privateIps: false } }).match(ioc('ip', '10.0.0.1')), null);
    assert.strictEqual(A.compile({ builtins: { localNames: false } }).match(ioc('domain', 'a.local')), null);
    assert.strictEqual(A.compile({ builtins: { majorInfra: false } }).match(ioc('domain', 'google.com')), null);
    assert.strictEqual(A.compile({ enabled: false, entries: '1.2.3.4' }).match(ioc('ip', '1.2.3.4')), null);
  });

  await test('import/export as text: merge dedupes, export round-trips', () => {
    const m = A.mergeEntries('a.example\n10.0.0.0/8', 'A.example\nb.example\n\nb.example');
    assert.strictEqual(m.added, 1);
    assert.strictEqual(m.entries, 'a.example\n10.0.0.0/8\nb.example');
    const text = A.exportText({ entries: m.entries });
    assert.ok(text.startsWith('#'));
    const back = A.parseEntries(text);
    assert.strictEqual(back.rules.length, 3);
    assert.deepStrictEqual(back.errors, []);
  });

  await test('entryForIoc writes a line that matches the IOC it came from', () => {
    const samples = [ioc('ip', '1.2.3.4', 'IPv4'), ioc('domain', 'Good.Example'), ioc('url', 'https://x.example/a'),
      ioc('hash', 'a'.repeat(32), 'MD5'), ioc('email', 'a@b.example'), ioc('file', 'C:\\tools\\a.exe', 'Windows Path'),
      ioc('cve', 'CVE-2024-1234', 'CVE')];
    for (const s of samples) {
      const line = A.entryForIoc(s);
      assert.ok(A.compile({ entries: line }).match(s), `${line} should match ${s.value}`);
    }
  });

  // ------------------------------------------------------- integration
  console.log('\n--- popup integration ---');

  const kit = await loadPopupToolkit(ROOT);
  const { toolkit, document, storage, globals } = kit;

  await test('popup.html loads features/allowlist.js right before triage_prompt.js', () => {
    const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');
    // Several feature modules share the slot before triage_prompt.js.
    const a = html.indexOf('<script src="features/allowlist.js"></script>');
    assert.ok(a > 0 && a < html.indexOf('<script src="triage_prompt.js"></script>'));
    assert.ok(typeof globals.SocAllowlist === 'object');
  });

  await test('analyze: low-priority rows are flagged (muted class, badge, reason), others are not', async () => {
    await toolkit._allowlistSave({ entries: '*.acme-corp.com' });
    const listEl = captureList(document);
    toolkit.enableGraph = false;
    toolkit.autoEnrich = false;
    document.getElementById('iocInput').value = 'beacon to 45.77.12.9 and 10.1.1.5, intranet hr.acme-corp.com, payload evil-c2.xyz';
    toolkit.analyzeIOCs();
    const html = listEl.innerHTML;
    const kg = rowHtml(html, '10.1.1.5');
    assert.ok(kg && /class="ioc-item low-priority"/.test(kg), 'private IP row is low-priority');
    assert.ok(/class="context-badge"[^>]*>Internal<\/span>/.test(kg) && /private range 10\.0\.0\.0\/8/.test(kg), 'Internal badge + detail');
    assert.ok(!/allowlist-add-btn/.test(kg), 'no add button on a low-priority row');
    const user = rowHtml(html, 'hr.acme-corp.com');
    assert.ok(user && /ioc-item low-priority/.test(user) && />Allowlist<\/span>/.test(user) && /\*\.acme-corp\.com \(line 1\)/.test(user), user);
    const bad = rowHtml(html, '45.77.12.9');
    assert.ok(bad && !/ioc-item low-priority|context-badge/.test(bad), 'public IP is not low-priority');
    assert.ok(/allowlist-add-btn/.test(bad), 'row action: add to allowlist');
    assert.ok(rowHtml(html, 'evil-c2.xyz') && !/ioc-item low-priority/.test(rowHtml(html, 'evil-c2.xyz')));
    assert.ok(toolkit.lastIOCs.some((i) => i.value === '10.1.1.5'), 'low-priority IOCs are not deleted');
    assert.strictEqual(document.getElementById('allowlistHideToggle').textContent, 'Hide low-priority (2)');
    assert.strictEqual(document.getElementById('allowlistHideToggle').hidden, false);
  });

  await test('reason text from the user list is HTML-escaped', async () => {
    await toolkit._allowlistSave({ entries: 'file:<img src=x onerror=alert(1)>' });
    const listEl = captureList(document);
    toolkit.displayIOCResults([ioc('file', '<img src=x onerror=alert(1)>', 'Filename')]);
    assert.ok(!/<img/.test(listEl.innerHTML), listEl.innerHTML.slice(0, 200));
    assert.ok(/context-badge/.test(listEl.innerHTML));
  });

  await test('auto-enrich: low-priority IOCs are not sent to agentEnrich', async () => {
    await toolkit._allowlistSave({ entries: '*.acme-corp.com\n' + 'b'.repeat(64) });
    storage.set({ socConsent: { enrichment: true } });
    const sent = [];
    const origSend = globals.chrome.runtime.sendMessage;
    globals.chrome.runtime.sendMessage = (msg, cb) => {
      if (msg && msg.action === 'agentEnrich') sent.push(msg.ioc);
      if (typeof cb === 'function') cb({ status: 'ok', summary: { verdict: 'clean' }, sources: [] });
      return Promise.resolve(null);
    };
    captureList(document);
    document.getElementById('enrichmentDetailPanel').scrollIntoView = () => {};
    toolkit.enableGraph = false;
    toolkit.autoEnrich = true;
    try {
      document.getElementById('iocInput').value = [
        '45.77.12.9', '192.168.0.10', 'evil-c2.xyz', 'hr.acme-corp.com', 'update.microsoft.com',
        'b'.repeat(64), 'c'.repeat(64), 'http://10.0.0.7/x',
      ].join('\n');
      toolkit.analyzeIOCs();
      await sleep(1500);
    } finally {
      globals.chrome.runtime.sendMessage = origSend;
      toolkit.autoEnrich = false;
      storage.remove(['socConsent']);
    }
    for (const v of ['192.168.0.10', 'hr.acme-corp.com', 'update.microsoft.com', 'b'.repeat(64), 'http://10.0.0.7/x']) {
      assert.ok(!sent.includes(v), `${v} must not be enriched (sent: ${sent.join(', ')})`);
    }
    for (const v of ['45.77.12.9', 'evil-c2.xyz', 'c'.repeat(64)]) {
      assert.ok(sent.includes(v), `${v} should be enriched (sent: ${sent.join(', ')})`);
    }
  });

  await test('bulk enrich funnel (groupEnrichableByType) skips low-priority IOCs', async () => {
    await toolkit._allowlistSave({ entries: '' });
    const groups = toolkit.groupEnrichableByType([ioc('ip', '10.0.0.1', 'IPv4'), ioc('ip', '1.1.1.1', 'IPv4'), ioc('domain', 'www.google.com')]);
    assert.deepStrictEqual(Array.from(groups.ip), ['1.1.1.1']);
    assert.strictEqual(groups.domain, undefined);
  });

  await test('graph excludes low-priority unless "Show low-priority in the graph" is on', async () => {
    const list = [ioc('ip', '10.0.0.1', 'IPv4'), ioc('ip', '1.1.1.1', 'IPv4')];
    assert.deepStrictEqual(toolkit._allowlistGraphIocs(list).map((i) => i.value), ['1.1.1.1']);
    // generateIOCGraph itself routes its input through the filter.
    const seen = [];
    const orig = toolkit._allowlistGraphIocs;
    toolkit._allowlistGraphIocs = (x) => { seen.push(x); throw new Error('stop'); };
    try { toolkit.generateIOCGraph(list); } catch (e) { if (e.message !== 'stop') throw e; } finally { toolkit._allowlistGraphIocs = orig; }
    assert.strictEqual(seen.length, 1);
    await toolkit._allowlistSave({ graphKnownGood: true });
    assert.strictEqual(toolkit._allowlistGraphIocs(list).length, 2);
    await toolkit._allowlistSave({ graphKnownGood: false });
  });

  await test('Copy All / per-type copy / export-all skip low-priority unless "include low-priority" is on', async () => {
    const a = makeRow(document, '10.0.0.1', 'ip', true);
    const b = makeRow(document, '45.77.12.9', 'ip', false);
    document.__setQuerySelectorAll('.ioc-item .ioc-value', [a.valueEl, b.valueEl]);
    document.__setQuerySelectorAll('.ioc-item', [a.row, b.row]);
    document.__setQuerySelectorAll('.ioc-item:not(.empty-state)', [a.row, b.row]);
    document.__setQuerySelectorAll('.ioc-item.low-priority', [a.row]);
    const copied = [];
    const origCopy = toolkit.copyToClipboard;
    toolkit.copyToClipboard = (t) => copied.push(t);
    const blobs = [];
    const OrigBlob = globals.Blob;
    globals.Blob = class { constructor(parts) { blobs.push(parts.join('')); } };
    try {
      toolkit.copyAllIOCs();
      toolkit.copyIOCsByType('ip');
      toolkit.exportIOCs('csv');
      assert.deepStrictEqual(copied, ['45.77.12.9', '45.77.12.9']);
      // CSV is defanged by default (f-export), so compare refanged text.
      const fang = (s) => String(s).replace(/\[\.\]/g, '.');
      assert.ok(!/10\.0\.0\.1/.test(fang(blobs[0])) && /45\.77\.12\.9/.test(fang(blobs[0])), blobs[0]);
      // Explicitly selected rows still export.
      toolkit.exportIOCs('csv', [a.row]);
      assert.ok(/10\.0\.0\.1/.test(fang(blobs[1])));
      await toolkit._allowlistSave({ includeKnownGood: true });
      copied.length = 0;
      toolkit.copyAllIOCs();
      assert.deepStrictEqual(copied, ['10.0.0.1\n45.77.12.9']);
    } finally {
      toolkit.copyToClipboard = origCopy;
      globals.Blob = OrigBlob;
      await toolkit._allowlistSave({ includeKnownGood: false });
      document.__setQuerySelectorAll('.ioc-item .ioc-value', []);
      document.__setQuerySelectorAll('.ioc-item', []);
      document.__setQuerySelectorAll('.ioc-item:not(.empty-state)', []);
      document.__setQuerySelectorAll('.ioc-item.low-priority', []);
    }
  });

  await test('Copy All with only low-priority rows explains why nothing was copied', async () => {
    const a = makeRow(document, '10.0.0.1', 'ip', true);
    document.__setQuerySelectorAll('.ioc-item .ioc-value', [a.valueEl]);
    document.__setQuerySelectorAll('.ioc-item.low-priority', [a.row]);
    const notes = [];
    const origNote = toolkit.showNotification;
    toolkit.showNotification = (m) => notes.push(m);
    try { toolkit.copyAllIOCs(); } finally {
      toolkit.showNotification = origNote;
      document.__setQuerySelectorAll('.ioc-item .ioc-value', []);
      document.__setQuerySelectorAll('.ioc-item.low-priority', []);
    }
    assert.ok(/only low-priority/.test(notes.join(' ')), notes.join(' | '));
  });

  await test('"Hide low-priority" toggle hides low-priority rows and persists', async () => {
    const a = makeRow(document, '10.0.0.1', 'ip', true);
    const b = makeRow(document, '45.77.12.9', 'ip', false);
    document.__setQuerySelectorAll('.ioc-item', [a.row, b.row]);
    const count = { textContent: '' };
    document.__setQuerySelector('.ioc-count', count);
    toolkit.activeFilter = 'all';
    toolkit.iocSearchQuery = '';
    try {
      toolkit.lastIOCs = null;
      await toolkit._allowlistToggleHide();
      toolkit.applyIOCFilter();
      assert.strictEqual(a.row.style.display, 'none');
      assert.strictEqual(b.row.style.display, '');
      assert.strictEqual(count.textContent, 'IOC Results [1]');
      const stored = await storage.get(['allowlist']);
      assert.strictEqual(stored.allowlist.hideKnownGood, true);
      assert.strictEqual(document.getElementById('allowlistHideToggle').getAttribute('aria-pressed'), 'true');
      await toolkit._allowlistToggleHide();
      toolkit.applyIOCFilter();
      assert.strictEqual(a.row.style.display, '');
    } finally {
      document.__setQuerySelectorAll('.ioc-item', []);
    }
  });

  await test('row action "Add to allowlist" appends the entry and re-marks results', async () => {
    await toolkit._allowlistSave({ entries: '# mine' });
    captureList(document);
    toolkit.enableGraph = false;
    toolkit.lastIOCs = [ioc('domain', 'evil-c2.xyz', 'Domain')];
    const { row } = makeRow(document, 'evil-c2[.]xyz', 'domain', false);
    await toolkit._allowlistAddFromRow(row);
    const stored = await storage.get(['allowlist']);
    assert.strictEqual(stored.allowlist.entries, '# mine\nevil-c2.xyz', 'fanged value added once');
    assert.ok(/class="ioc-item low-priority"/.test(document.getElementById('iocResults').querySelector('.ioc-list').innerHTML));
    await toolkit._allowlistAddFromRow(row);
    assert.strictEqual((await storage.get(['allowlist'])).allowlist.entries, '# mine\nevil-c2.xyz', 'no duplicate');
    toolkit.lastIOCs = null;
  });

  await test('settings card: built-in checkbox change is saved and applied', async () => {
    const cb = document.getElementById('allowlistBuiltinPrivateIps');
    assert.strictEqual(cb.checked, true, 'card synced from config');
    await cb._listeners.change({ target: { checked: false } });
    await sleep(10);
    assert.strictEqual(toolkit._allowlistMatch(ioc('ip', '10.0.0.1')), null);
    assert.strictEqual((await storage.get(['allowlist'])).allowlist.builtins.privateIps, false);
    await cb._listeners.change({ target: { checked: true } });
    await sleep(10);
    assert.ok(toolkit._allowlistMatch(ioc('ip', '10.0.0.1')));
  });

  await test('settings card: Save stores the textarea and lists bad lines', async () => {
    document.getElementById('allowlistEntries').value = 'good.example\nnot valid\n*.github.io';
    document.getElementById('allowlistSaveBtn')._listeners.click();
    await sleep(10);
    assert.strictEqual((await storage.get(['allowlist'])).allowlist.entries, 'good.example\nnot valid\n*.github.io');
    const errs = document.getElementById('allowlistErrors');
    assert.strictEqual(errs.hidden, false);
    assert.ok(/2 line\(s\) ignored/.test(errs.textContent) && /line 3/.test(errs.textContent), errs.textContent);
    assert.strictEqual(document.getElementById('allowlistStatus').textContent, '1 entry active');
  });

  await test('import merges text entries; export downloads the list as text', async () => {
    await toolkit._allowlistSave({ entries: 'a.example' });
    const added = await toolkit._allowlistImportText('a.example\nb.example\n10.9.0.0/16');
    assert.strictEqual(added, 2);
    assert.strictEqual(toolkit._allowlistConfig().entries, 'a.example\nb.example\n10.9.0.0/16');
    // File import path goes through FileReader.
    toolkit._allowlistImportFile({ size: 20, __text: 'c.example' });
    await sleep(10);
    assert.ok(/c\.example$/.test(toolkit._allowlistConfig().entries));
    const blobs = [];
    const OrigBlob = globals.Blob;
    globals.Blob = class { constructor(parts) { blobs.push(parts.join('')); } };
    try { toolkit._allowlistExport(); } finally { globals.Blob = OrigBlob; }
    assert.ok(/^# SOC Analyst Toolkit allowlist/.test(blobs[0]) && /10\.9\.0\.0\/16/.test(blobs[0]), blobs[0]);
    assert.ok(/^soc-allowlist-\d{4}-\d{2}-\d{2}\.txt$/.test(document.__lastCreated.download));
  });

  await test('stored config is loaded at startup (storage key `allowlist`)', async () => {
    const t = await loadPopupToolkit(ROOT, { seed: { allowlist: { entries: 'seeded.example', builtins: { majorInfra: false } } } });
    await sleep(20);
    assert.ok(t.toolkit._allowlistMatch(ioc('domain', 'seeded.example')));
    assert.strictEqual(t.toolkit._allowlistMatch(ioc('domain', 'google.com')), null);
    assert.strictEqual(t.document.getElementById('allowlistEntries').value, 'seeded.example');
    assert.strictEqual(t.document.getElementById('allowlistBuiltinMajorInfra').checked, false);
  });

  await test('bad stored config falls back to defaults without breaking init', async () => {
    const t = await loadPopupToolkit(ROOT, { seed: { allowlist: 'garbage' } });
    await sleep(20);
    assert.ok(t.toolkit._allowlistMatch(ioc('ip', '127.0.0.1')));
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
