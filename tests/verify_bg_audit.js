/**
 * SOC Analyst Toolkit - background.js audit regressions (BG-1 .. BG-13,
 * docs/AUDIT-0.6.2.md). Loads the REAL background.js through
 * tests/background_harness.js; every test pins a bug fixed in WS bg.
 * Run with: node tests/verify_bg_audit.js
 */

const assert = require('assert');
const path = require('path');
const vm = require('vm');
const { loadBackgroundToolkit, jsonResponse } = require('./background_harness');

let passed = 0;
let failed = 0;

// Per-test deadline: a hung promise must report [FAIL], not let node exit
// silently with an empty event loop.
async function test(name, fn) {
  let timer;
  try {
    await Promise.race([
      fn(),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('test timed out (hung)')), 5000); }),
    ]);
    clearTimeout(timer);
    console.log('[PASS]', name);
    passed++;
  } catch (e) {
    clearTimeout(timer);
    console.error('[FAIL]', name);
    console.error('  ', e && e.message ? e.message : e);
    failed++;
  }
}

const root = path.join(__dirname, '..');

// Reach a top-level binding of background.js (function, const or class).
function grab(bg, name) {
  const val = vm.runInContext(`typeof ${name} !== 'undefined' ? ${name} : undefined`, bg.sandbox);
  if (val === undefined) throw new Error(`background.js has no ${name}`);
  return val;
}

function makeArea() {
  const data = {};
  return {
    get(keys, cb) {
      const out = {};
      if (keys === null || keys === undefined) Object.assign(out, data);
      else for (const k of Array.isArray(keys) ? keys : [keys]) if (k in data) out[k] = data[k];
      if (cb) { cb(out); return; }
      return Promise.resolve(out);
    },
    set(obj, cb) { Object.assign(data, obj); if (cb) { cb(); return; } return Promise.resolve(); },
    remove(keys, cb) { for (const k of Array.isArray(keys) ? keys : [keys]) delete data[k]; if (cb) { cb(); return; } return Promise.resolve(); },
    _data: data,
  };
}

function headerOf(opts, name) {
  const h = (opts && opts.headers) || {};
  const key = Object.keys(h).find((k) => k.toLowerCase() === name.toLowerCase());
  return key ? h[key] : undefined;
}

const vtIpBody = () => jsonResponse({ data: { attributes: { asn: 15169, as_owner: 'Google LLC', last_analysis_stats: { malicious: 0, harmless: 1 } } } });

(async () => {
  const bg = await loadBackgroundToolkit(root);
  const { storageData } = bg;
  const notifications = [];
  bg.sandbox.chrome.notifications.create = (opts) => { notifications.push(opts); };

  console.log('=== WS bg audit regressions ===\n');

  // ---------------------------------------------------------------- BG-2
  console.log('--- BG-2 fetchWithBackoff ---');

  await test('BG-2: VT 404 is not retried (one fetch) and reads as no_data', async () => {
    bg.resetState();
    bg.setFetchImpl(() => jsonResponse({}, { status: 404, statusText: 'Not Found' }));
    const res = await grab(bg, 'fetchVirusTotalIp')('8.8.8.8', 'k');
    assert.strictEqual(bg.fetchCalls.length, 1, 'fetches: ' + bg.fetchCalls.length);
    assert.strictEqual(res.errorCode, 'NO_DATA');
    assert.strictEqual(res.status, 'no_data');
  });

  await test('BG-2: 401 is not retried and maps to API_KEY_INVALID', async () => {
    bg.resetState();
    bg.setFetchImpl(() => jsonResponse({}, { status: 401 }));
    const res = await grab(bg, 'fetchVirusTotalIp')('8.8.8.8', 'k');
    assert.strictEqual(bg.fetchCalls.length, 1, 'fetches: ' + bg.fetchCalls.length);
    assert.strictEqual(res.errorCode, 'API_KEY_INVALID');
  });

  await test('BG-2: 503 then 200 is retried and succeeds', async () => {
    bg.resetState();
    let n = 0;
    bg.setFetchImpl(() => (++n === 1 ? jsonResponse({}, { status: 503 }) : vtIpBody()));
    const res = await grab(bg, 'fetchVirusTotalIp')('8.8.8.8', 'k');
    assert.strictEqual(bg.fetchCalls.length, 2);
    assert.strictEqual(res.status, 'success');
  });

  await test('BG-2: Retry-After capped at 60s and HTTP-date form accepted', () => {
    const parse = grab(bg, 'parseRetryAfter');
    const now = Date.parse('2026-01-01T00:00:00Z');
    assert.strictEqual(parse('5', now), 5000);
    assert.strictEqual(parse('3600', now), 60000, 'seconds form must be capped');
    assert.strictEqual(parse(new Date(now + 30000).toUTCString(), now), 30000, 'HTTP-date form');
    assert.strictEqual(parse(new Date(now + 3600000).toUTCString(), now), 60000, 'HTTP-date capped');
    assert.ok(Number.isNaN(parse('soon', now)));
  });

  await test('BG-2: a hung request times out with errorCode TIMEOUT', async () => {
    bg.resetState();
    bg.setFetchImpl(() => new Promise(() => {}));
    const res = await grab(bg, 'fetchVirusTotalIp')('8.8.8.8', 'k');
    assert.strictEqual(res.status, 'error');
    assert.strictEqual(res.errorCode, 'TIMEOUT');
  });

  // ---------------------------------------------------------------- BG-3
  console.log('\n--- BG-3 rate limiter ---');

  await test('BG-3: 10 concurrent VT calls make exactly 4 fetches', async () => {
    bg.resetState();
    bg.setFetchImpl(() => vtIpBody());
    const fetchVtIp = grab(bg, 'fetchVirusTotalIp');
    const results = await Promise.all(Array.from({ length: 10 }, (_, i) => fetchVtIp(`8.8.8.${i + 1}`, 'k')));
    assert.strictEqual(bg.fetchCalls.length, 4, 'fetches: ' + bg.fetchCalls.length);
    assert.strictEqual(results.filter((r) => r.errorCode === 'RATE_LIMIT_EXCEEDED').length, 6);
  });

  await test('BG-3: a thrown fetch still consumes its slot', async () => {
    bg.resetState();
    bg.setFetchImpl(() => jsonResponse({}, { status: 401 }));
    await grab(bg, 'fetchVirusTotalIp')('8.8.8.8', 'k');
    assert.strictEqual(vm.runInContext("(rateLimiter.requestLog.get('virustotal') || []).length", bg.sandbox), 1);
  });

  await test('BG-3: ipaddress.to charges two slots (lookup + score)', async () => {
    bg.resetState();
    bg.setFetchImpl(() => jsonResponse({ success: true }));
    await grab(bg, 'fetchIpAddressTo')('8.8.8.8');
    assert.strictEqual(bg.fetchCalls.length, 2);
    assert.strictEqual(vm.runInContext("(rateLimiter.requestLog.get('ipaddressto') || []).length", bg.sandbox), 2);
  });

  await test('BG-3: MalwareBazaar and crt.sh have limiter budgets', async () => {
    const limits = grab(bg, 'RATE_LIMITS');
    assert.ok(limits.malwarebazaar && limits.malwarebazaar.requests > 0, 'malwarebazaar budget');
    assert.ok(limits.crtsh && limits.crtsh.requests > 0, 'crtsh budget');
    bg.resetState();
    bg.exhaustRateLimit('crtsh', limits.crtsh.requests);
    bg.setFetchImpl(() => { throw new Error('no fetch when crt.sh budget is spent'); });
    const res = await grab(bg, 'fetchCRTsh')('example.com');
    assert.strictEqual(res.errorCode, 'RATE_LIMIT_EXCEEDED');
    assert.strictEqual(bg.fetchCalls.length, 0);
  });

  await test('BG-3: worker restart keeps the spent budget (local fallback)', async () => {
    const bg1 = await loadBackgroundToolkit(root);
    bg1.setFetchImpl(() => vtIpBody());
    const f1 = grab(bg1, 'fetchVirusTotalIp');
    for (let i = 0; i < 4; i++) await f1('8.8.8.8', 'k');
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(bg1.storageData.rateLimitLog, 'limiter log must be persisted');
    const bg2 = await loadBackgroundToolkit(root); // "restarted" worker
    Object.assign(bg2.storageData, JSON.parse(JSON.stringify(bg1.storageData)));
    bg2.setFetchImpl(() => vtIpBody());
    const res = await grab(bg2, 'fetchVirusTotalIp')('8.8.8.8', 'k');
    assert.strictEqual(res.errorCode, 'RATE_LIMIT_EXCEEDED');
    assert.strictEqual(bg2.fetchCalls.length, 0);
  });

  await test('BG-3: limiter state goes to chrome.storage.session when available', async () => {
    const bg3 = await loadBackgroundToolkit(root);
    const session = makeArea();
    session._data.rateLimitLog = { virustotal: [Date.now(), Date.now(), Date.now(), Date.now()] };
    bg3.sandbox.chrome.storage.session = session;
    bg3.setFetchImpl(() => vtIpBody());
    const res = await grab(bg3, 'fetchVirusTotalIp')('8.8.8.8', 'k');
    assert.strictEqual(res.errorCode, 'RATE_LIMIT_EXCEEDED', 'budget restored from session storage');
    assert.ok(!('rateLimitLog' in bg3.storageData), 'not written to local when session exists');
  });

  // ---------------------------------------------------------------- BG-1
  console.log('\n--- BG-1 caching of degraded aggregates ---');

  await test('BG-1: aggregate with a rate-limited source is cached <= 10 min, then expires', async () => {
    bg.resetState();
    storageData.virustotalApiKey = 'k';
    bg.exhaustRateLimit('virustotal', 4);
    bg.setFetchImpl((u) => {
      if (String(u).startsWith('https://crt.sh/')) return jsonResponse([{ name_value: 'a.example.org' }]);
      throw new Error('unexpected fetch ' + u);
    });
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.org' });
    assert.strictEqual(payload.status, 'success');
    const entry = storageData['agent2_domain_domain_example.org'];
    assert.ok(entry, 'partial aggregate cached');
    assert.ok(entry.cacheTtlMs && entry.cacheTtlMs <= 10 * 60 * 1000, 'short TTL, got ' + entry.cacheTtlMs);
    entry.timestamp -= 11 * 60 * 1000;
    const cached = await grab(bg, 'getCachedAgentResult')('domain', 'domain', 'example.org');
    assert.strictEqual(cached, null, 'partial result must expire after 10 min');
  });

  await test('BG-1: fully successful aggregate keeps the full TTL', async () => {
    bg.resetState();
    // crt.sh only: the stub answers every URL with crt.sh JSON.
    storageData.enrichmentProviders = { virustotal: false, rdap: false, dns: false };
    bg.setFetchImpl(() => jsonResponse([{ name_value: 'a.example.net' }]));
    await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.net' });
    const entry = storageData['agent2_domain_domain_example.net'];
    assert.ok(entry, 'cached');
    assert.ok(!entry.cacheTtlMs, 'no short-TTL override');
  });

  await test('BG-1: aggregate with no successful source is not cached', async () => {
    bg.resetState();
    storageData.enrichmentProviders = { virustotal: false };
    bg.setFetchImpl(() => { throw new Error('offline'); });
    await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.com' });
    assert.ok(!('agent2_domain_domain_example.com' in storageData));
  });

  // ---------------------------------------------------------------- BG-4
  console.log('\n--- BG-4 passiveDnsEnrich / asnEnrich validation ---');

  await test('BG-4: asnEnrich refuses a private IP with PRIVATE_IP and no fetch', async () => {
    bg.resetState();
    bg.setFetchImpl(() => { throw new Error('no fetch for private IPs'); });
    const { payload } = await bg.dispatch({ action: 'asnEnrich', ip: '10.0.0.5' });
    assert.strictEqual(payload.errorCode, 'PRIVATE_IP');
    assert.strictEqual(bg.fetchCalls.length, 0);
  });

  await test('BG-4: non-string / invalid input always gets a response', async () => {
    bg.resetState();
    const a = await bg.dispatch({ action: 'asnEnrich', ip: 12345 });
    assert.ok(a.payload, 'asnEnrich must respond, got ' + JSON.stringify(a));
    assert.strictEqual(a.payload.errorCode, 'INVALID_IOC');
    const b = await bg.dispatch({ action: 'passiveDnsEnrich', domain: { x: 1 } });
    assert.ok(b.payload && b.payload.errorCode === 'INVALID_IOC', JSON.stringify(b));
    const c = await bg.dispatch({ action: 'passiveDnsEnrich', domain: 'not a domain' });
    assert.ok(c.payload && c.payload.errorCode === 'INVALID_IOC', JSON.stringify(c));
    const d = await bg.dispatch({ action: 'asnEnrich' });
    assert.ok(d.payload && d.payload.errorCode === 'INVALID_IOC', JSON.stringify(d));
  });

  await test('BG-4: ipinfo fallback uses the stored token and the limiter', async () => {
    bg.resetState();
    storageData.ipinfoApiKey = 'ipinfo-token';
    let auth = null;
    bg.setFetchImpl((u, opts) => { auth = headerOf(opts, 'Authorization'); return jsonResponse({ org: 'AS13335 Cloudflare' }); });
    const { payload } = await bg.dispatch({ action: 'asnEnrich', ip: '1.1.1.1' });
    assert.strictEqual(payload.asn.number, 'AS13335');
    assert.strictEqual(auth, 'Bearer ipinfo-token');
    assert.strictEqual(vm.runInContext("(rateLimiter.requestLog.get('ipinfo') || []).length", bg.sandbox), 1);
    bg.resetState();
    bg.exhaustRateLimit('ipinfo', grab(bg, 'RATE_LIMITS').ipinfo.requests);
    bg.setFetchImpl(() => { throw new Error('no fetch when ipinfo budget is spent'); });
    const r2 = await bg.dispatch({ action: 'asnEnrich', ip: '1.1.1.1' });
    assert.strictEqual(r2.payload.fallback, 'web');
    assert.strictEqual(bg.fetchCalls.length, 0);
  });

  // ---------------------------------------------------------------- BG-5
  console.log('\n--- BG-5 abuse.ch Auth-Key ---');

  await test('BG-5: MalwareBazaar / URLhaus without a key are API_KEY_MISSING with no fetch', async () => {
    bg.resetState();
    bg.setFetchImpl(() => { throw new Error('no fetch without abuse.ch key'); });
    const mb = await grab(bg, 'fetchMalwareBazaar')('d41d8cd98f00b204e9800998ecf8427e');
    const uh = await grab(bg, 'fetchURLhaus')('https://evil.example/');
    for (const r of [mb, uh]) {
      assert.strictEqual(r.status, 'error');
      assert.strictEqual(r.errorCode, 'API_KEY_MISSING');
    }
    assert.strictEqual(bg.fetchCalls.length, 0);
  });

  await test('BG-5: MalwareBazaar and URLhaus send the Auth-Key header', async () => {
    bg.resetState();
    const seen = {};
    bg.setFetchImpl((u, opts) => {
      seen[new URL(String(u)).host] = headerOf(opts, 'Auth-Key');
      return String(u).includes('mb-api') ? jsonResponse({ query_status: 'file_is_unknown' }) : jsonResponse({ query_status: 'no_results' });
    });
    await grab(bg, 'fetchMalwareBazaar')('d41d8cd98f00b204e9800998ecf8427e', 'abuse-key');
    await grab(bg, 'fetchURLhaus')('https://evil.example/', 'abuse-key');
    assert.strictEqual(seen['mb-api.abuse.ch'], 'abuse-key');
    assert.strictEqual(seen['urlhaus-api.abuse.ch'], 'abuse-key');
  });

  await test('BG-5: hash agent reads abusechApiKey from storage', async () => {
    bg.resetState();
    storageData.abusechApiKey = 'stored-key';
    storageData.enrichmentProviders = { virustotal: false };
    let key = null;
    bg.setFetchImpl((u, opts) => { key = headerOf(opts, 'Auth-Key'); return jsonResponse({ query_status: 'file_is_unknown' }); });
    await bg.dispatch({ action: 'agentEnrich', iocType: 'md5', ioc: 'd41d8cd98f00b204e9800998ecf8427e' });
    assert.strictEqual(key, 'stored-key');
  });

  // ---------------------------------------------------------------- BG-6
  console.log('\n--- BG-6 clipboard context actions ---');

  const tabsApi = bg.sandbox.chrome.tabs;
  const scripting = bg.sandbox.chrome.scripting;
  function setupTabs({ reply, inject = 'ok', lastError = null }) {
    const sent = [];
    tabsApi.query = (q, cb) => cb([{ id: 99, url: 'https://active.example/' }]);
    scripting.executeScript = async () => { if (inject !== 'ok') throw new Error(inject); };
    tabsApi.sendMessage = (tabId, msg, cb) => {
      sent.push({ tabId, msg });
      if (lastError) bg.sandbox.chrome.runtime.lastError = { message: lastError };
      if (cb) cb(reply);
      bg.sandbox.chrome.runtime.lastError = null;
    };
    return sent;
  }
  const clickedTab = { id: 7, url: 'https://clicked.example/' };

  await test('BG-6: copy goes to the clicked tab and notifies success only after confirmation', async () => {
    notifications.length = 0;
    const sent = setupTabs({ reply: { success: true } });
    grab(bg, 'handleContextMenuClick')({ menuItemId: 'defang-iocs', selectionText: 'evil.com' }, clickedTab);
    await new Promise((r) => setTimeout(r, 20));
    assert.strictEqual(sent[0] && sent[0].tabId, 7, 'clicked tab, not the active one');
    assert.strictEqual(sent[0].msg.text, 'evil[.]com');
    assert.ok(notifications.some((n) => n.title === 'IOCs Defanged'), JSON.stringify(notifications));
  });

  await test('BG-6: failed injection (PDF viewer, store page) shows a failure notification', async () => {
    notifications.length = 0;
    const sent = setupTabs({ reply: { success: true }, inject: 'Cannot access contents of the page' });
    const ok = await grab(bg, 'defangAndCopy')('evil.com', clickedTab);
    assert.strictEqual(ok, false);
    assert.strictEqual(sent.length, 0);
    assert.ok(!notifications.some((n) => n.title === 'IOCs Defanged'), 'no false success');
    assert.ok(notifications.some((n) => /Copy Failed/.test(n.title)), JSON.stringify(notifications));
  });

  await test('BG-6: missing reply, {success:false} and lastError are all failures', async () => {
    for (const cfg of [{ reply: undefined }, { reply: { success: false, error: 'denied' } }, { reply: undefined, lastError: 'Receiving end does not exist' }]) {
      notifications.length = 0;
      setupTabs(cfg);
      const ok = await grab(bg, 'encodeBase64Text')('abc', clickedTab);
      assert.strictEqual(ok, false, JSON.stringify(cfg));
      assert.ok(!notifications.some((n) => n.title === 'Base64 Encoded'), 'no false success for ' + JSON.stringify(cfg));
    }
  });

  await test('BG-6: restricted pages (view-source:) are refused without injecting', async () => {
    notifications.length = 0;
    let injected = false;
    setupTabs({ reply: { success: true } });
    scripting.executeScript = async () => { injected = true; };
    const ok = await grab(bg, 'encodeHexText')('abc', { id: 3, url: 'view-source:https://x.example/' });
    assert.strictEqual(ok, false);
    assert.strictEqual(injected, false);
  });

  await test('BG-6: ensureContentScript throws instead of returning false', async () => {
    scripting.executeScript = async () => { throw new Error('nope'); };
    let threw = false;
    try { await grab(bg, 'ensureContentScript')(5); } catch (e) { threw = true; }
    assert.ok(threw);
  });

  // ---------------------------------------------------------------- BG-7
  console.log('\n--- BG-7 storage pruning ---');

  await test('BG-7: expired pdns_cache_ / asn_cache_ entries are pruned', () => {
    const plan = grab(bg, 'cacheKeysToPrune');
    const now = Date.now();
    const out = plan({
      'pdns_cache_old.com': { timestamp: now - 25 * 3600 * 1000, records: [] },
      'pdns_cache_new.com': { timestamp: now, records: [] },
      'asn_cache_1.1.1.1': { timestamp: now - 25 * 3600 * 1000, asn: {} },
      'socSettings': { timestamp: 0 },
    }, now);
    assert.ok(out.includes('pdns_cache_old.com') && out.includes('asn_cache_1.1.1.1'));
    assert.ok(!out.includes('pdns_cache_new.com') && !out.includes('socSettings'));
  });

  await test('BG-7: byte budget evicts oldest cache entries first', () => {
    const plan = grab(bg, 'cacheKeysToPrune');
    const now = Date.now();
    const big = 'x'.repeat(1000);
    const data = {};
    for (let i = 0; i < 10; i++) data[`agent2_ip_ip_8.8.8.${i}`] = { timestamp: now - i * 1000, blob: big };
    const limits = { maxAgentEntries: 1000, maxLookupEntries: 500, maxBytes: 5500, lookupTtlMs: 864e5 };
    const out = plan(data, now, limits);
    assert.strictEqual(out.length, 5, 'evicted: ' + out.length);
    assert.ok(out.includes('agent2_ip_ip_8.8.8.9') && !out.includes('agent2_ip_ip_8.8.8.0'));
  });

  await test('BG-7: writes do not read get(null) every time', async () => {
    bg.resetState();
    const area = bg.sandbox.chrome.storage.local;
    const origGet = area.get;
    let fullReads = 0;
    area.get = function (keys, cb) { if (keys === null) fullReads++; return origGet.call(this, keys, cb); };
    try {
      vm.runInContext('cachePruneState.lastRun = Date.now(); cachePruneState.writes = 0', bg.sandbox);
      const set = grab(bg, 'setCachedAgentResult');
      for (let i = 0; i < 5; i++) await set('ip', 'ip', `8.8.4.${i}`, { status: 'success' });
      assert.strictEqual(fullReads, 0, 'full reads: ' + fullReads);
    } finally {
      area.get = origGet;
    }
  });

  await test('BG-7: a failed set (lastError) is detected, pruned and retried', async () => {
    bg.resetState();
    const area = bg.sandbox.chrome.storage.local;
    const origSet = area.set;
    let calls = 0;
    area.set = function (obj, cb) {
      calls++;
      if (calls === 1) {
        bg.sandbox.chrome.runtime.lastError = { message: 'QUOTA_BYTES quota exceeded' };
        cb && cb();
        bg.sandbox.chrome.runtime.lastError = null;
        return;
      }
      return origSet.call(this, obj, cb);
    };
    try {
      storageData['pdns_cache_stale.com'] = { timestamp: 1, records: [] };
      const ok = await grab(bg, 'setCachedAgentResult')('ip', 'ip', '9.9.9.9', { status: 'success' });
      assert.strictEqual(ok, true);
      assert.ok('agent2_ip_ip_9.9.9.9' in storageData, 'retried write landed');
      assert.ok(!('pdns_cache_stale.com' in storageData), 'forced prune ran');
    } finally {
      area.set = origSet;
    }
  });

  // ---------------------------------------------------------------- BG-8
  console.log('\n--- BG-8 urlscan search, explicit submit ---');

  await test('BG-8: enrichment searches and never submits a scan; no hit offers canSubmit', async () => {
    bg.resetState();
    const methods = [];
    bg.setFetchImpl((u, opts) => {
      methods.push(`${(opts && opts.method) || 'GET'} ${u}`);
      return jsonResponse({ results: [], total: 0 });
    });
    const res = await grab(bg, 'fetchURLscan')('https://evil.example/login?a="b"', 'k');
    assert.ok(!methods.some((m) => m.startsWith('POST') || m.includes('/scan/')), methods.join('\n'));
    assert.ok(methods[0].includes('/api/v1/search/?q='), methods[0]);
    const q = decodeURIComponent(new URL(methods[0].slice(4)).searchParams.get('q'));
    assert.ok(q.includes('\\"b\\"'), 'quotes escaped in the phrase query: ' + q);
    assert.strictEqual(res.status, 'no_data');
    assert.strictEqual(res.canSubmit, true);
  });

  await test('BG-8: search hit reads the existing result (verdicts) by encoded uuid', async () => {
    bg.resetState();
    const urls = [];
    bg.setFetchImpl((u) => {
      urls.push(String(u));
      if (String(u).includes('/search/')) return jsonResponse({ results: [{ _id: 'ab/../c', task: { uuid: 'ab/../c' } }], total: 1 });
      return jsonResponse({ page: { domain: 'evil.example', ip: '203.0.114.9' }, verdicts: { overall: { score: 100, malicious: true, categories: ['phishing'] } } });
    });
    const res = await grab(bg, 'fetchURLscan')('https://evil.example/', 'k');
    assert.strictEqual(res.status, 'success');
    assert.strictEqual(res.data.verdict, 'malicious');
    assert.ok(urls[1].endsWith('/result/ab%2F..%2Fc/'), urls[1]);
  });

  await test('BG-8: urlscanSubmit action submits (unlisted) and polls the encoded uuid', async () => {
    bg.resetState();
    storageData.urlscanApiKey = 'k';
    storageData['agent2_url_url_https://evil.example/'] = { timestamp: Date.now(), status: 'success' };
    const calls = [];
    let polls = 0;
    bg.setFetchImpl((u, opts) => {
      calls.push({ u: String(u), opts });
      if (String(u).endsWith('/scan/')) return jsonResponse({ uuid: 'id?x=1' });
      if (++polls === 1) return jsonResponse({}, { status: 404 });
      return jsonResponse({ page: { domain: 'evil.example' }, verdicts: { overall: { score: 0, malicious: false } } });
    });
    const { payload } = await bg.dispatch({ action: 'urlscanSubmit', url: 'https://evil.example/' });
    assert.strictEqual(payload.status, 'success', JSON.stringify(payload));
    assert.strictEqual(JSON.parse(calls[0].opts.body).visibility, 'unlisted');
    assert.ok(calls.slice(1).every((c) => c.u.includes('/result/id%3Fx%3D1/')), calls.map((c) => c.u).join('\n'));
    assert.ok(!('agent2_url_url_https://evil.example/' in storageData), 'stale URL aggregate dropped');
  });

  await test('BG-8: urlscanSubmit validates the URL', async () => {
    bg.resetState();
    storageData.urlscanApiKey = 'k';
    const { payload } = await bg.dispatch({ action: 'urlscanSubmit', url: 'javascript:alert(1)' });
    assert.strictEqual(payload.errorCode, 'INVALID_IOC');
    assert.strictEqual(bg.fetchCalls.length, 0);
  });

  // ---------------------------------------------------------------- BG-9
  console.log('\n--- BG-9 floating window ---');

  await test('BG-9: window id survives a worker restart; toggle closes instead of opening a second', async () => {
    const b = await loadBackgroundToolkit(root);
    b.storageData.floatingWindowId = 42;
    const created = [];
    const removed = [];
    b.sandbox.chrome.windows.get = async (id) => ({ id });
    b.sandbox.chrome.windows.create = async (o) => { created.push(o); return { id: 43 }; };
    b.sandbox.chrome.windows.remove = async (id) => { removed.push(id); };
    const { payload } = await b.dispatch({ action: 'toggleFloat' });
    assert.strictEqual(payload.action, 'closed');
    assert.deepStrictEqual(removed, [42]);
    assert.strictEqual(created.length, 0);
    assert.ok(!('floatingWindowId' in b.storageData));
  });

  await test('BG-9: stale stored id (window gone) opens a new window and stores its id', async () => {
    const b = await loadBackgroundToolkit(root);
    b.storageData.floatingWindowId = 42;
    b.sandbox.chrome.windows.get = async () => { throw new Error('No window with id: 42'); };
    b.sandbox.chrome.windows.create = async () => ({ id: 77 });
    const { payload } = await b.dispatch({ action: 'toggleFloat' });
    assert.strictEqual(payload.action, 'opened');
    assert.strictEqual(b.storageData.floatingWindowId, 77);
  });

  await test('BG-9: top-level onRemoved clears the stored id (session storage when available)', async () => {
    const b = await loadBackgroundToolkit(root);
    const session = makeArea();
    b.sandbox.chrome.storage.session = session;
    b.sandbox.chrome.windows.create = async () => ({ id: 5 });
    await b.dispatch({ action: 'toggleFloat' });
    assert.strictEqual(session._data.floatingWindowId, 5);
    assert.strictEqual(b.listeners.windowRemoved.length, 1, 'one top-level listener, none added per toggle');
    b.listeners.windowRemoved[0](5);
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(!('floatingWindowId' in session._data));
  });

  // ---------------------------------------------------------------- BG-10
  console.log('\n--- BG-10 IP validation / normalization ---');

  await test('BG-10: isValidIP rejects URL-smuggled and malformed IPv6', () => {
    const v = grab(bg, 'isValidIP');
    for (const bad of ['2001:db8::1]@evil.com/x#', '[::1]', '::1/128', '1:2:3:4:5:6:7:8:9', '1::2::3', ':::', '12345::', 'gggg::1', '1.2.3.4:80', '::1#', '256.1.1.1', 42]) {
      assert.strictEqual(v(bad), false, 'should reject ' + bad);
    }
    for (const good of ['8.8.8.8', '::1', '::', '2001:db8::1', '1:2:3:4:5:6:7:8', '::ffff:1.2.3.4', 'fe80::1%eth0', '2606:4700:4700::1111']) {
      assert.strictEqual(v(good), true, 'should accept ' + good);
    }
  });

  await test('BG-10: isPrivateIP covers reserved, documentation, multicast and IPv6 special ranges', () => {
    const p = grab(bg, 'isPrivateIP');
    for (const ip of ['0.1.2.3', '100.64.0.1', '100.127.255.255', '127.5.5.5', '169.254.1.1', '192.0.0.8', '192.0.2.1', '198.18.0.1', '198.19.255.255', '198.51.100.7', '203.0.113.9', '224.0.0.1', '239.255.255.250', '240.0.0.1', '255.255.255.255', '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'febf::1', 'ff02::1', '2001:db8::1', '::ffff:8.8.8.8', '::ffff:10.0.0.1']) {
      assert.strictEqual(p(ip), true, 'should be non-public: ' + ip);
    }
    for (const ip of ['8.8.8.8', '100.63.255.255', '100.128.0.1', '198.20.0.1', '203.0.114.1', '2606:4700:4700::1111', 'fec0::1']) {
      assert.strictEqual(p(ip), false, 'should be public: ' + ip);
    }
  });

  await test('BG-10: IPv6 normalized (lowercase, RFC 5952) and hashes lowercased for cache keys', async () => {
    const n = grab(bg, 'normalizeIPv6');
    assert.strictEqual(n('2606:4700:4700:0000:0000:0000:0000:1111'), '2606:4700:4700::1111');
    assert.strictEqual(n('2001:0DB8:0:0:1:0:0:1'), '2001:db8::1:0:0:1');
    bg.resetState();
    storageData.enrichmentProviders = { ipinfo: false, abuseipdb: false, ipaddressto: false, scamalytics: false };
    storageData.virustotalApiKey = 'k';
    bg.setFetchImpl(() => vtIpBody());
    await bg.dispatch({ action: 'agentEnrich', iocType: 'ipv6', ioc: '2606:4700:4700:0:0:0:0:1111' });
    assert.ok('agent2_ip_ip_2606:4700:4700::1111' in storageData, Object.keys(storageData).join(','));
    bg.setFetchImpl(() => jsonResponse({ data: { attributes: { last_analysis_stats: { malicious: 0 } } } }));
    storageData.enrichmentProviders = { malwarebazaar: false };
    await bg.dispatch({ action: 'agentEnrich', iocType: 'md5', ioc: 'D41D8CD98F00B204E9800998ECF8427E' });
    assert.ok('agent2_hash_hash_d41d8cd98f00b204e9800998ecf8427e' in storageData, Object.keys(storageData).join(','));
  });

  // ---------------------------------------------------------------- BG-11
  console.log('\n--- BG-11 error taxonomy ---');

  await test('BG-11: crt.sh network failure is error/NETWORK_ERROR, not no_data', async () => {
    bg.resetState();
    bg.setFetchImpl(() => { throw new TypeError('Failed to fetch'); });
    const res = await grab(bg, 'fetchCRTsh')('example.com');
    assert.strictEqual(res.status, 'error');
    assert.strictEqual(res.errorCode, 'NETWORK_ERROR');
  });

  await test('BG-11: JSON parse failure is PARSE_ERROR', async () => {
    bg.resetState();
    bg.setFetchImpl(() => ({ ok: true, status: 200, headers: { get: () => null }, json: async () => { throw new SyntaxError('Unexpected token <'); } }));
    const res = await grab(bg, 'fetchVirusTotalIp')('8.8.8.8', 'k');
    assert.strictEqual(res.errorCode, 'PARSE_ERROR');
  });

  await test('BG-11: unsupported type has errorCode UNSUPPORTED_TYPE', async () => {
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'cve', ioc: 'CVE-2024-0001' });
    assert.strictEqual(payload.errorCode, 'UNSUPPORTED_TYPE');
  });

  await test('BG-11: missing keys are status error / API_KEY_MISSING for every keyed provider', async () => {
    bg.resetState();
    const res = await Promise.all([
      grab(bg, 'fetchURLscan')('https://a.example/', ''),
      grab(bg, 'fetchVirusTotalUrl')('https://a.example/', ''),
      grab(bg, 'fetchVirusTotalIp')('8.8.8.8', ''),
      grab(bg, 'fetchAbuseIPDB')('8.8.8.8', ''),
      grab(bg, 'fetchMalwareBazaar')('d41d8cd98f00b204e9800998ecf8427e', ''),
    ]);
    for (const r of res) {
      assert.strictEqual(r.status, 'error', r.provider + ' status ' + r.status);
      assert.strictEqual(r.errorCode, 'API_KEY_MISSING', r.provider);
    }
  });

  // ---------------------------------------------------------------- BG-12
  console.log('\n--- BG-12 transform helpers ---');

  await test('BG-12: base64 encode/decode is UTF-8 correct', () => {
    const enc = grab(bg, 'textToBase64');
    const dec = grab(bg, 'base64ToText');
    assert.strictEqual(enc('é€😀'), Buffer.from('é€😀', 'utf8').toString('base64'));
    assert.strictEqual(dec(Buffer.from('héllo €', 'utf8').toString('base64')), 'héllo €');
    assert.strictEqual(dec('aGk'), 'hi', 'missing padding accepted');
    assert.throws(() => dec('@@@@'));
  });

  await test('BG-12: hex encode/decode is UTF-8 correct and bad hex is an error', () => {
    const enc = grab(bg, 'textToHex');
    const dec = grab(bg, 'hexToText');
    assert.strictEqual(enc('é'), 'c3a9');
    assert.strictEqual(dec('c3 a9'), 'é');
    assert.strictEqual(dec('0x68 0x69'), 'hi');
    assert.throws(() => dec('zz'), /Invalid hex/);
    assert.throws(() => dec('abc'), /odd/);
  });

  await test('BG-12: decodeHexText on bad hex notifies an error and copies nothing', async () => {
    notifications.length = 0;
    const sent = setupTabs({ reply: { success: true } });
    const ok = await grab(bg, 'decodeHexText')('zz', clickedTab);
    assert.strictEqual(ok, false);
    assert.strictEqual(sent.length, 0);
    assert.ok(notifications.some((n) => n.title === 'Hex Error'));
  });

  // ---------------------------------------------------------------- BG-13
  console.log('\n--- BG-13 dead recipes ---');

  await test('BG-13: unused recipes removed', () => {
    const recipes = grab(bg, 'cyberchefRecipes');
    for (const k of ['morse-code', 'malware-extract-strings', 'malware-pe-imports', 'format-json-pretty']) {
      assert.ok(!(k in recipes), k + ' still present');
    }
  });

  await test('BG-13: unknown recipe key opens nothing (no recipe=undefined)', async () => {
    bg.resetState();
    notifications.length = 0;
    await grab(bg, 'openCyberChefRecipe')('text', 'does-not-exist');
    assert.strictEqual(bg.tabsCreated.length, 0);
    assert.ok(notifications.some((n) => /CyberChef/.test(n.title)));
  });

  await test('BG-13: every CyberChef recipe menu item opens a defined recipe', async () => {
    bg.menuCreated.length = 0;
    await bg.listeners.installed[0]({ reason: 'update' });
    const ids = bg.menuCreated.filter((id) => /^cyberchef-/.test(id) && !['cyberchef-recipes', 'cyberchef-malware', 'cyberchef-exif', 'cyberchef-formatting'].includes(id));
    assert.ok(ids.length > 10, 'menu ids captured: ' + ids.length);
    bg.resetState();
    for (const id of ids) grab(bg, 'handleContextMenuClick')({ menuItemId: id, selectionText: 'x' }, clickedTab);
    await new Promise((r) => setTimeout(r, 20));
    assert.strictEqual(bg.tabsCreated.length, ids.length);
    assert.ok(bg.tabsCreated.every((t) => !/recipe=undefined/.test(t.url)));
  });

  console.log('\nTest Summary:');
  console.log('  Passed:', passed);
  console.log('  Failed:', failed);
  console.log('========================================');
  process.exit(failed > 0 ? 1 : 0);
})().catch((err) => {
  console.error('verify_bg_audit crashed:', err);
  process.exit(1);
});
