'use strict';
// Regressions found while capturing the 0.7.0 store screenshots.
// Run with: node tests/verify_release_fixes.js
const assert = require('assert');
const path = require('path');
const { loadPopupToolkit } = require('./popup_harness.js');
const SocRedact = require('../features/redaction.js');

const ROOT = path.join(__dirname, '..');
let passed = 0;
let failed = 0;
async function test(name, fn) {
  try { await fn(); console.log('[PASS]', name); passed++; }
  catch (e) { console.error('[FAIL]', name); console.error('  ', e && e.message ? e.message : e); failed++; }
}

async function main() {
  const { toolkit } = await loadPopupToolkit(ROOT);
  // Arrays come from the vm realm; copy them so deepStrictEqual compares values.
  const ipv6 = (text) => [...toolkit.extractIOCs(text).filter((i) => i.type === 'IPv6').map((i) => i.value)];

  await test('code scope operators are not IPv6 (std::vector, ]::Method, a::b)', () => {
    assert.deepStrictEqual(ipv6('std::vector<int> a::b [Convert]::FromBase64String($x) [IO.Compression.CompressionMode]::Decompress'), []);
  });

  await test('S3 ARN triple colon does not yield an IPv6 fragment', () => {
    const r = toolkit.extractIOCs('arn:aws:s3:::acme-logs/x');
    assert.deepStrictEqual([...r.map((i) => i.type)], ['AWS ARN']);
  });

  await test('real IPv6 forms still extract', () => {
    const got = ipv6('::1 fe80::1%eth0 2001:db8::5 [2001:db8::1]:443 ::ffff:192.0.2.1 dead:beef::cafe src=fd00::1;');
    for (const v of ['::1', 'fe80::1%eth0', '2001:db8::5', '2001:db8::1', '::ffff:192.0.2.1', 'dead:beef::cafe', 'fd00::1']) {
      assert.ok(got.includes(v), `missing ${v} in ${JSON.stringify(got)}`);
    }
  });

  await test('command line analyzer does not list PowerShell ::Method calls as indicators', () => {
    const r = toolkit.analyzeCommandLine('powershell -c "[System.Convert]::FromBase64String($p); [IO.Compression.CompressionMode]::Decompress"');
    assert.ok(!r.iocs.some((i) => i.type === 'IPv6'), JSON.stringify(r.iocs));
  });

  await test('redaction: a NetBIOS domain is not replaced inside longer hostnames', () => {
    const s = SocRedact.createSession();
    const out = SocRedact.redactText(s, 'User: EXAMPLE\\j.doe\nC2: hxxps://update-check[.]example[.]net/x update-check.example.net example(.)org\nEXAMPLE alone; j.doe logged on');
    assert.ok(out.includes('update-check[.]example[.]net'), out);
    assert.ok(out.includes('update-check.example.net'), out);
    assert.ok(out.includes('example(.)org'), out);
    assert.ok(/\bHOST_\d+ alone/.test(out), out);
    assert.ok(/USER_\d+ logged on/.test(out), out);
  });

  await test('auto-analyze then Analyze does not look up the same indicators twice', async () => {
    const kit = await loadPopupToolkit(ROOT);
    const tk = kit.toolkit;
    const sent = [];
    kit.globals.chrome.runtime.sendMessage = (msg, cb) => {
      if (msg && msg.action === 'agentEnrich') {
        sent.push(`${msg.iocType}:${msg.ioc}`);
        setTimeout(() => cb && cb({ status: 'success', summary: {} }), 5);
        return undefined;
      }
      if (cb) cb({});
      return Promise.resolve({});
    };
    tk._ensureConsent = async () => true;
    tk.autoEnrich = true;
    tk.autoAnalyze = true;
    const input = kit.document.getElementById('iocInput');
    input.value = '8.8.4.4 evil-example.net 1.1.1.2';
    // Typing schedules a debounced auto-analyze; the button click then runs at once.
    input._listeners.input && input._listeners.input({ target: input });
    tk.analyzeIOCs();
    tk.analyzeIOCs(); // a second explicit run while the first lookups are in flight
    await new Promise((r) => setTimeout(r, 1700));
    const counts = sent.reduce((m, k) => ((m[k] = (m[k] || 0) + 1), m), {});
    assert.ok(sent.length > 0, 'expected lookups to be sent');
    for (const [k, n] of Object.entries(counts)) assert.strictEqual(n, 1, `${k} looked up ${n} times: ${JSON.stringify(sent)}`);
    // Re-analyzing after results arrived sends nothing new.
    const before = sent.length;
    tk.analyzeIOCs();
    await new Promise((r) => setTimeout(r, 100));
    assert.strictEqual(sent.length, before);
  });

  console.log('\nTest Summary:');
  console.log('  Passed:', passed);
  console.log('  Failed:', failed);
  console.log('========================================');
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error('Harness failure:', e); process.exit(1); });
