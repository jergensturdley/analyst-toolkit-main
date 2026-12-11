'use strict';
/**
 * SOC Analyst Toolkit - f-enrich feature tests: MD5 file hashing
 * (features/md5.js), RDAP domain age and DNS-over-HTTPS enrichment
 * (background.js `// === f-enrich ===` block).
 *
 * Pure-unit tests require() the module; background tests run the real
 * background.js with a stubbed fetch; popup tests load the real popup.js.
 * Run with: node tests/verify_fenrich_feat.js
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');
const SocMD5 = require('../features/md5.js');
const { loadBackgroundToolkit, jsonResponse } = require('./background_harness.js');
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

const DAY = 24 * 60 * 60 * 1000;
const nodeMd5 = (buf) => nodeCrypto.createHash('md5').update(buf).digest('hex');

function rdapBody(name, registeredMsAgo) {
  return {
    objectClassName: 'domain',
    ldhName: name.toUpperCase(),
    status: ['client transfer prohibited', 'active'],
    events: [
      { eventAction: 'registration', eventDate: new Date(Date.now() - registeredMsAgo).toISOString() },
      { eventAction: 'expiration', eventDate: '2030-01-01T00:00:00Z' },
      { eventAction: 'last changed', eventDate: '2026-01-02T00:00:00Z' }
    ],
    entities: [
      { roles: ['registrar'], handle: '9999', vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Example Registrar, Inc.']]] },
      { roles: ['abuse'], vcardArray: ['vcard', [['fn', {}, 'text', 'Abuse desk']]] }
    ],
    nameservers: [{ ldhName: 'NS1.EXAMPLE.NET' }, { ldhName: 'ns2.example.net.' }]
  };
}

function dohBody(name, type, answers, status = 0) {
  const codes = { A: 1, AAAA: 28, MX: 15, NS: 2, TXT: 16 };
  return { Status: status, Question: [{ name, type: codes[type] }], Answer: answers };
}

// Route a stubbed fetch by host/path. `routes` maps a predicate to a handler.
function dohAnswers(name, type) {
  switch (type) {
    case 'A': return dohBody(name, 'A', [
      { name: `www.${name}`, type: 5, data: `${name}.` }, // CNAME must be filtered out
      { name, type: 1, data: '93.184.216.34' },
      { name, type: 1, data: '10.0.0.5' }
    ]);
    case 'AAAA': return dohBody(name, 'AAAA', [{ name, type: 28, data: '2606:2800:220:1:248:1893:25c8:1946' }]);
    case 'MX': return dohBody(name, 'MX', [{ name, type: 15, data: `10 mail.${name}.` }]);
    case 'NS': return dohBody(name, 'NS', [{ name, type: 2, data: 'ns1.example.net.' }]);
    case 'TXT': return dohBody(name, 'TXT', [{ name, type: 16, data: '"v=spf1 " "-all"' }]);
    default: return dohBody(name, type, []);
  }
}

(async () => {
  console.log('========================================');
  console.log('f-enrich feature tests');
  console.log('========================================');

  // ---------------------------------------------------------------- MD5
  await test('MD5: RFC 1321 appendix A.5 test suite', () => {
    const vectors = [
      ['', 'd41d8cd98f00b204e9800998ecf8427e'],
      ['a', '0cc175b9c0f1b6a831c399e269772661'],
      ['abc', '900150983cd24fb0d6963f7d28e17f72'],
      ['message digest', 'f96b697d7cb7938d525a2f31aaf161d0'],
      ['abcdefghijklmnopqrstuvwxyz', 'c3fcd3d76192e4007dfb496cca67e13b'],
      ['ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789', 'd174ab98d277d9f5a5611c2c9f419d9f'],
      ['12345678901234567890123456789012345678901234567890123456789012345678901234567890', '57edf4a22be3c955ac49da2e2107b67a']
    ];
    for (const [input, want] of vectors) assert.strictEqual(SocMD5.hash(input), want, `MD5("${input}")`);
  });

  await test('MD5: padding edge lengths 55/56/63/64/65 bytes match Node crypto', () => {
    for (const n of [55, 56, 57, 63, 64, 65, 119, 120, 128]) {
      const buf = nodeCrypto.randomBytes(n);
      assert.strictEqual(SocMD5.hash(new Uint8Array(buf)), nodeMd5(buf), `length ${n}`);
    }
  });

  await test('MD5: arbitrary update() splits equal a one-shot digest', () => {
    const buf = nodeCrypto.randomBytes(10007);
    const h = SocMD5.create();
    let off = 0;
    for (const step of [1, 63, 64, 65, 3, 1000, 4096]) { h.update(buf.subarray(off, off + step)); off += step; }
    h.update(buf.subarray(off));
    assert.strictEqual(h.digestHex(), nodeMd5(buf));
  });

  await test('MD5: chunked hashArrayBuffer over a 24 MB buffer matches Node crypto', async () => {
    const buf = nodeCrypto.randomBytes(24 * 1024 * 1024 + 37);
    const ab = buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length);
    let progressCalls = 0;
    const got = await SocMD5.hashArrayBuffer(ab, { chunkSize: 1048573, onProgress: () => { progressCalls++; } });
    assert.strictEqual(got, nodeMd5(buf));
    assert.ok(progressCalls > 20, 'progress reported per chunk');
  });

  await test('MD5: update() does not copy the input buffer (views only)', () => {
    // A subarray view must be hashed in place; hashing a view of a larger
    // buffer gives the digest of just the view.
    const big = nodeCrypto.randomBytes(4096);
    const view = new Uint8Array(big.buffer, big.byteOffset + 100, 1000);
    assert.strictEqual(SocMD5.hash(view), nodeMd5(big.subarray(100, 1100)));
  });

  // ---------------------------------------------------------- background
  const bg = await loadBackgroundToolkit(ROOT);
  const grab = (expr) => require('vm').runInContext(expr, bg.sandbox);
  const onlyNew = { virustotal: false, crtsh: false };

  function rdapAndDnsFetch(opts = {}) {
    const calls = [];
    bg.setFetchImpl((input, init) => {
      const url = String(input);
      calls.push({ url, init });
      const u = new URL(url);
      if (u.host === 'rdap.org') {
        const name = decodeURIComponent(u.pathname.replace('/domain/', ''));
        if (opts.rdap) return opts.rdap(name);
        return jsonResponse(rdapBody(name, 400 * DAY));
      }
      if (u.host === 'cloudflare-dns.com' || u.host === 'dns.google') {
        const name = u.searchParams.get('name');
        const type = u.searchParams.get('type');
        if (opts.doh) return opts.doh(u.host, name, type);
        return jsonResponse(dohAnswers(name, type));
      }
      throw new Error('unexpected fetch ' + url);
    });
    return calls;
  }

  await test('RDAP: parseRdapDomain extracts age, registrar, status, nameservers', () => {
    const now = Date.parse('2026-12-10T00:00:00Z');
    const data = grab('parseRdapDomain')({
      events: [{ eventAction: 'registration', eventDate: '2026-11-30T12:00:00Z' }],
      entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['fn', {}, 'text', 'NameCheap, Inc.']]] }],
      status: ['active'],
      nameservers: [{ ldhName: 'DNS1.REGISTRAR-SERVERS.COM' }]
    }, now);
    assert.strictEqual(data.ageDays, 9);
    assert.strictEqual(data.newlyRegistered, true);
    assert.strictEqual(data.registrar, 'NameCheap, Inc.');
    assert.deepStrictEqual(Array.from(data.status), ['active']);
    assert.deepStrictEqual(Array.from(data.nameservers), ['dns1.registrar-servers.com']);
    const old = grab('parseRdapDomain')({ events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }] }, now);
    assert.strictEqual(old.newlyRegistered, false);
    const none = grab('parseRdapDomain')({}, now);
    assert.strictEqual(none.ageDays, null);
    assert.strictEqual(none.newlyRegistered, false, 'unknown age is not flagged as new');
  });

  await test('RDAP: domain agent flags a 10-day-old domain as newly-registered', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, dns: false };
    const calls = rdapAndDnsFetch({ rdap: (name) => jsonResponse(rdapBody(name, 10 * DAY)) });
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'Fresh-Phish.com' });
    assert.strictEqual(payload.status, 'success');
    const rdap = payload.sources.find((s) => s.provider === 'rdap');
    assert.ok(rdap, 'rdap source present');
    assert.strictEqual(rdap.status, 'success');
    assert.strictEqual(rdap.data.ageDays, 10);
    assert.strictEqual(rdap.data.newlyRegistered, true);
    assert.strictEqual(rdap.data.registrar, 'Example Registrar, Inc.');
    assert.deepStrictEqual(Array.from(rdap.data.nameservers), ['ns1.example.net', 'ns2.example.net']);
    assert.ok(payload.summary.tags.includes('newly-registered'), 'summary tag');
    assert.strictEqual(payload.summary.newlyRegistered, true);
    assert.strictEqual(payload.summary.domainAgeDays, 10);
    assert.strictEqual(calls.length, 1);
    assert.strictEqual(calls[0].url, 'https://rdap.org/domain/fresh-phish.com', 'lowercased, rdap.org bootstrap');
    assert.strictEqual(calls[0].init.credentials, 'omit');
  });

  await test('RDAP: old domain is not flagged', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, dns: false };
    rdapAndDnsFetch();
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.com' });
    assert.ok(!payload.summary.tags.includes('newly-registered'));
    assert.strictEqual(payload.summary.newlyRegistered, false);
  });

  await test('RDAP: subdomain 404 walks up to the registered name', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, dns: false };
    const calls = rdapAndDnsFetch({
      rdap: (name) => (name === 'example.co.uk' ? jsonResponse(rdapBody(name, 900 * DAY)) : jsonResponse({ errorCode: 404 }, { status: 404 }))
    });
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'a.b.example.co.uk' });
    const rdap = payload.sources.find((s) => s.provider === 'rdap');
    assert.strictEqual(rdap.status, 'success');
    assert.strictEqual(rdap.data.queriedDomain, 'example.co.uk');
    assert.deepStrictEqual(calls.map((c) => c.url), [
      'https://rdap.org/domain/a.b.example.co.uk',
      'https://rdap.org/domain/b.example.co.uk',
      'https://rdap.org/domain/example.co.uk'
    ]);
  });

  await test('RDAP: no record anywhere is no_data (not an error)', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, dns: false };
    rdapAndDnsFetch({ rdap: () => jsonResponse({}, { status: 404 }) });
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'nic.io' });
    const rdap = payload.sources.find((s) => s.provider === 'rdap');
    assert.strictEqual(rdap.status, 'no_data');
    assert.strictEqual(rdap.errorCode, 'NO_DATA');
  });

  await test('RDAP: a 403 from the keyless service is not reported as API_KEY_INVALID', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, dns: false };
    rdapAndDnsFetch({ rdap: () => jsonResponse({}, { status: 403 }) });
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.info' });
    const rdap = payload.sources.find((s) => s.provider === 'rdap');
    assert.strictEqual(rdap.status, 'error');
    assert.strictEqual(rdap.errorCode, 'UNKNOWN_ERROR');
    assert.ok(/HTTP 403/.test(rdap.errorMessage), rdap.errorMessage);
  });

  await test('DNS: null MX "0 ." (RFC 7505) is kept, FQDN dots stripped', () => {
    const v = grab('dohRecordValue');
    assert.strictEqual(v('MX', '0 .'), '0 .');
    assert.strictEqual(v('MX', '10 mx.example.com.'), '10 mx.example.com');
    assert.strictEqual(v('NS', 'ns1.example.net.'), 'ns1.example.net');
    assert.strictEqual(v('TXT', 'unquoted text.'), 'unquoted text.', 'dns.google TXT kept verbatim');
  });

  await test('RDAP: non-object body is PARSE_ERROR and not cached', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, dns: false };
    rdapAndDnsFetch({ rdap: () => jsonResponse([1, 2, 3]) });
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.edu' });
    const rdap = payload.sources.find((s) => s.provider === 'rdap');
    assert.strictEqual(rdap.errorCode, 'PARSE_ERROR');
    assert.ok(!('agent2_rdap_domain_example.edu' in bg.storageData));
  });

  await test('RDAP: result is cached 7 days under its own key and reused', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, dns: false };
    const calls = rdapAndDnsFetch();
    await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.org' });
    const entry = bg.storageData['agent2_rdap_domain_example.org'];
    assert.ok(entry && entry.provider === 'rdap', 'per-source cache entry written');
    assert.ok(!entry.cacheTtlMs, 'full TTL (CACHE_TTL.domain = 7d)');
    assert.strictEqual(grab('cachedEntryTtl')(entry, 'domain'), 7 * DAY);
    // Drop the aggregate so only the per-source cache can serve.
    delete bg.storageData['agent2_domain_domain_example.org'];
    const before = calls.length;
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.org' });
    assert.strictEqual(calls.length, before, 'no second RDAP request');
    assert.strictEqual(payload.sources.find((s) => s.provider === 'rdap').cached, true);
  });

  await test('RDAP: own rate-limit bucket; exhausted budget makes no request', async () => {
    bg.resetState();
    assert.ok(bg.RATE_LIMITS.rdap, 'RATE_LIMITS.rdap exists');
    assert.ok(bg.RATE_LIMITS.dns, 'RATE_LIMITS.dns exists');
    bg.storageData.enrichmentProviders = { ...onlyNew, dns: false };
    const calls = rdapAndDnsFetch();
    bg.exhaustRateLimit('rdap', bg.RATE_LIMITS.rdap.requests);
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.net' });
    const rdap = payload.sources.find((s) => s.provider === 'rdap');
    assert.strictEqual(rdap.errorCode, 'RATE_LIMIT_EXCEEDED');
    assert.strictEqual(calls.length, 0);
  });

  await test('DNS: A/AAAA/MX/NS/TXT via Cloudflare DoH JSON, records normalized', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, rdap: false };
    const calls = rdapAndDnsFetch();
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.com' });
    const dns = payload.sources.find((s) => s.provider === 'dns');
    assert.strictEqual(dns.status, 'success');
    assert.deepStrictEqual(Array.from(dns.data.a), ['93.184.216.34', '10.0.0.5'], 'CNAME filtered out');
    assert.deepStrictEqual(Array.from(dns.data.aaaa), ['2606:2800:220:1:248:1893:25c8:1946']);
    assert.deepStrictEqual(Array.from(dns.data.mx), ['10 mail.example.com']);
    assert.deepStrictEqual(Array.from(dns.data.ns), ['ns1.example.net']);
    assert.deepStrictEqual(Array.from(dns.data.txt), ['v=spf1 -all'], 'TXT character-strings unquoted and joined');
    assert.strictEqual(dns.data.resolver, 'cloudflare-dns.com');
    assert.strictEqual(calls.length, 5, 'one query per record type');
    for (const c of calls) {
      assert.ok(c.url.startsWith('https://cloudflare-dns.com/dns-query?name=example.com&type='), c.url);
      assert.strictEqual(c.init.headers.accept, 'application/dns-json');
    }
    assert.strictEqual(payload.summary.currentIPs, 3);
    assert.ok(payload.summary.tags.includes('DNS:3'));
  });

  await test('DNS: resolved IPs become graph nodes linked to the domain; private IPs flagged', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, rdap: false };
    rdapAndDnsFetch();
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.com' });
    const ids = payload.nodes.map((n) => n.id);
    assert.ok(ids.includes('93.184.216.34') && ids.includes('10.0.0.5'), 'IP nodes present');
    for (const n of payload.nodes) assert.strictEqual(n.type, 'ip');
    const priv = payload.nodes.find((n) => n.id === '10.0.0.5');
    assert.strictEqual(priv.properties.private, true);
    assert.strictEqual(payload.nodes.find((n) => n.id === '93.184.216.34').properties.private, false);
    const edge = payload.edges.find((e) => e.to === '93.184.216.34');
    assert.strictEqual(edge.from, 'example.com');
    assert.strictEqual(edge.label, 'resolves-to');
    // Not auto-enriched: only DoH requests were made, and a private node
    // stays refused when the user clicks "Enrich IP".
    const { payload: ipRes } = await bg.dispatch({ action: 'agentEnrich', iocType: 'ip', ioc: '10.0.0.5' });
    assert.strictEqual(ipRes.errorCode, 'PRIVATE_IP');
  });

  await test('DNS: Cloudflare failure falls back to dns.google', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, rdap: false };
    const calls = rdapAndDnsFetch({
      doh: (host, name, type) => (host === 'cloudflare-dns.com'
        ? jsonResponse({}, { status: 400 })
        : jsonResponse(dohAnswers(name, type)))
    });
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.com' });
    const dns = payload.sources.find((s) => s.provider === 'dns');
    assert.strictEqual(dns.status, 'success');
    assert.strictEqual(dns.data.resolver, 'dns.google');
    assert.strictEqual(calls.filter((c) => c.url.startsWith('https://dns.google/resolve?')).length, 5);
  });

  await test('DNS: SERVFAIL rcode also falls back; both resolvers down -> NETWORK_ERROR', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, rdap: false };
    rdapAndDnsFetch({
      doh: (host, name, type) => (host === 'cloudflare-dns.com'
        ? jsonResponse(dohBody(name, type, [], 2))
        : jsonResponse(dohAnswers(name, type)))
    });
    let { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.com' });
    assert.strictEqual(payload.sources.find((s) => s.provider === 'dns').data.resolver, 'dns.google');

    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, rdap: false };
    rdapAndDnsFetch({ doh: () => { throw new TypeError('Failed to fetch'); } });
    ({ payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.com' }));
    assert.strictEqual(payload.status, 'error', 'no source succeeded');
    // runAgent returns the uncached aggregate; the DNS source carries the code.
    const dns = payload.sources.find((s) => s.provider === 'dns');
    assert.strictEqual(dns.status, 'error');
    assert.strictEqual(dns.errorCode, 'NETWORK_ERROR');
  });

  await test('DNS: NXDOMAIN is no_data, cached 1 hour', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, rdap: false };
    rdapAndDnsFetch({ doh: (host, name, type) => jsonResponse(dohBody(name, type, undefined, 3)) });
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'no-such-name-zz.com' });
    const dns = payload.sources.find((s) => s.provider === 'dns');
    assert.strictEqual(dns.status, 'no_data');
    assert.strictEqual(dns.data.nxdomain, true);
    assert.strictEqual(bg.storageData['agent2_dns_domain_no-such-name-zz.com'].cacheTtlMs, 60 * 60 * 1000);
  });

  await test('Provider toggles: rdap/dns disabled make no request', async () => {
    bg.resetState();
    bg.storageData.enrichmentProviders = { ...onlyNew, rdap: false, dns: false };
    const calls = rdapAndDnsFetch();
    const { payload } = await bg.dispatch({ action: 'agentEnrich', iocType: 'domain', ioc: 'example.com' });
    assert.strictEqual(calls.length, 0);
    assert.ok(!payload.sources.some((s) => s.provider === 'rdap' || s.provider === 'dns'));
  });

  await test('Manifest: host_permissions cover exactly the new hosts', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8'));
    for (const h of ['https://rdap.org/*', 'https://cloudflare-dns.com/*', 'https://dns.google/*']) {
      assert.ok(manifest.host_permissions.includes(h), `missing ${h}`);
    }
    const src = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
    const block = src.slice(src.indexOf('// === f-enrich ==='), src.indexOf('// === end f-enrich ==='));
    const hosts = new Set(Array.from(block.matchAll(/https:\/\/([a-z0-9.-]+)\//g), (m) => m[1]));
    for (const h of hosts) {
      if (h === 'rdap.verisign.com' || h === 'rdap.nominet.uk' || h === 'pubapi.registry.google') continue; // comment examples (redirect targets, CORS)
      assert.ok(manifest.host_permissions.includes(`https://${h}/*`), `fetch host ${h} not in host_permissions`);
    }
  });

  // --------------------------------------------------------------- popup
  await test('Popup: popup.html loads features/md5.js before triage_prompt.js', async () => {
    const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');
    assert.ok((html.indexOf('<script src="features/md5.js"></script>') > 0 && html.indexOf('<script src="features/md5.js"></script>') < html.indexOf('<script src="triage_prompt.js"></script>')));
    const { globals } = await loadPopupToolkit(ROOT);
    assert.strictEqual(require('vm').runInContext('typeof SocMD5', globals), 'object');
  });

  await test('Popup: file hashing shows MD5 with SHA-1/SHA-256 and copy-all includes it', async () => {
    const { toolkit, document, globals } = await loadPopupToolkit(ROOT);
    let copied = null;
    globals.navigator.clipboard.writeText = async (t) => { copied = t; };
    const buf = nodeCrypto.randomBytes(300000);
    toolkit.selectedFile = {
      name: 'sample.bin', size: buf.length, type: 'application/octet-stream',
      arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length)
    };
    await toolkit.hashSelectedFile();
    const out = document.getElementById('fileHashOutput').textContent;
    assert.ok(out.includes(`MD5:    ${nodeMd5(buf)}`), out);
    assert.ok(out.includes(`SHA1:   ${nodeCrypto.createHash('sha1').update(buf).digest('hex')}`), out);
    assert.ok(out.includes(`SHA256: ${nodeCrypto.createHash('sha256').update(buf).digest('hex')}`), out);
    toolkit.copyFileHashes();
    await new Promise((r) => setTimeout(r, 5));
    assert.ok(copied && copied.includes(nodeMd5(buf)), 'copy-all includes MD5');
  });

  await test('Popup: files over 500 MB get a size warning, smaller ones do not', async () => {
    const { toolkit, document } = await loadPopupToolkit(ROOT);
    const name = document.getElementById('selectedFileName');
    toolkit.handleFileSelection({ target: { files: [{ name: 'big.iso', size: 600 * 1024 * 1024 }] } });
    assert.ok(/500 MB/.test(name.textContent), name.textContent);
    toolkit.handleFileSelection({ target: { files: [{ name: 'small.txt', size: 1024 }] } });
    assert.ok(!/500 MB/.test(name.textContent), name.textContent);
  });

  await test('Popup: RDAP/DNS provider toggles persist to enrichmentProviders', async () => {
    const { document, storage } = await loadPopupToolkit(ROOT, { seed: { enrichmentProviders: { dns: false } } });
    const rdap = document.getElementById('providerToggle_rdap');
    const dns = document.getElementById('providerToggle_dns');
    assert.strictEqual(rdap.checked, true, 'default on');
    assert.strictEqual(dns.checked, false, 'restored off');
    rdap.checked = false;
    rdap._listeners.change();
    await new Promise((r) => setTimeout(r, 5));
    const saved = await storage.get(['enrichmentProviders']);
    assert.deepStrictEqual(saved.enrichmentProviders, { dns: false, rdap: false });
  });

  console.log('\nTest Summary:');
  console.log('  Passed:', passed);
  console.log('  Failed:', failed);
  console.log('========================================');
  process.exit(failed > 0 ? 1 : 0);
})().catch((err) => {
  console.error('verify_fenrich_feat crashed:', err);
  process.exit(1);
});
