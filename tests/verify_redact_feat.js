'use strict';
/**
 * f-redact: Ask AI redaction + prompt preview.
 * Unit tests for features/redaction.js (SocRedact) and popup integration via
 * tests/popup_harness.js. Run with: node tests/verify_redact_feat.js
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { loadPopupToolkit } = require('./popup_harness.js');
const R = require('../features/redaction.js');
const TP = require('../triage_prompt.js');

const ROOT = path.join(__dirname, '..');
let passed = 0;
let failed = 0;

function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => { console.log('[PASS]', name); passed++; })
    .catch((e) => { console.error('[FAIL]', name); console.error('  ', e.message); failed++; });
}

const red = (raw, opts, iocs) => R.redactAll(iocs || [], raw, opts);

// Test fixtures built from parts so no full credential sits in the source.
const AWS_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE';
const JWT = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'].join('.');
const BEARER = 'abcdefghijklmnop' + 'qrstuvwxyz012345';
const PRIV = '-----BEGIN RSA ' + 'PRIVATE KEY-----\nMIIEowIBAAKCAQEA7\n-----END RSA ' + 'PRIVATE KEY-----';
const GH = 'ghp_' + 'A'.repeat(36);
const OPENAI = 'sk-' + 'proj-' + 'b'.repeat(40);
const MD5 = 'd41d8cd98f00b204e9800998ecf8427e';
const SHA1 = 'da39a3ee5e6b4b0d3255bfef95601890afd80709';
const SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

async function unitTests() {
  console.log('--- SocRedact unit tests ---');

  await test('defaults: secrets/users/IPs/hosts on, emails off; storage key askAiRedaction', () => {
    assert.deepStrictEqual(R.normalizeOptions(null), { secrets: true, usernames: true, internalIps: true, internalHosts: true, emails: false });
    assert.deepStrictEqual(R.normalizeOptions({ emails: true, secrets: 'x' }).emails, true);
    assert.strictEqual(R.normalizeOptions({ secrets: 'x' }).secrets, true, 'non-boolean ignored');
    assert.strictEqual(R.STORAGE_KEY, 'askAiRedaction');
  });

  await test('usernames: User=, DOMAIN\\user, /home, /Users, C:\\Users', () => {
    const r = red('User=jdoe TargetUserName: "mary" CONTOSO\\bsmith /home/bob/.ssh /Users/carol/x C:\\Users\\asmith\\AppData\\a.exe', { internalHosts: false });
    for (const u of ['jdoe', 'mary', 'bsmith', 'bob', 'carol', 'asmith']) {
      assert.ok(!new RegExp('\\b' + u + '\\b').test(r.raw), `${u} leaked: ${r.raw}`);
    }
    assert.ok(r.raw.includes('User=USER_1'), r.raw);
    assert.ok(/CONTOSO\\USER_\d+ /.test(r.raw), 'domain kept when hosts toggle off: ' + r.raw);
    assert.ok(/C:\\Users\\USER_\d+\\AppData\\a\.exe/.test(r.raw), r.raw);
    assert.strictEqual(r.counts.usernames, 6);
  });

  await test('usernames: paths, registry, built-in accounts are not redacted', () => {
    const s = 'C:\\Windows\\System32\\cmd.exe HKLM\\Software\\Run NT AUTHORITY\\SYSTEM C:\\Users\\Public\\a.exe User=SYSTEM tools\\psexec.exe';
    const r = red(s);
    assert.strictEqual(r.raw, s);
    assert.strictEqual(r.mapping.length, 0, JSON.stringify(r.mapping));
  });

  await test('internal IPs: RFC1918, link-local, CGNAT, defanged, IPv6 ULA/link-local', () => {
    const r = red('a 10.1.2.3 b 172.16.0.9 c 192.168.1.10. d 169.254.3.4 e 100.64.1.1 f 10[.]9[.]8[.]7 g fe80::1ff:fe23:4567:890a h fd12:3456::1');
    assert.ok(!/\d+\.\d+\.\d+\.\d+|\[\.\]|fe80|fd12/.test(r.raw), r.raw);
    assert.strictEqual(r.counts.internalIps, 8);
    assert.ok(r.raw.includes('IP_3.'), 'sentence period kept: ' + r.raw);
  });

  await test('internal hostnames: .local/.corp/.lan/.internal and NetBIOS Hostname=', () => {
    const r = red('dc01.corp.local fs.corp printer.lan api.svc.internal Hostname=WS-FIN-01 ComputerName: "LAPTOP7"');
    for (const h of ['dc01', 'fs.corp', 'printer', 'api.svc', 'WS-FIN-01', 'LAPTOP7']) assert.ok(!r.raw.includes(h), `${h} leaked: ${r.raw}`);
    assert.strictEqual(r.counts.internalHosts, 6);
  });

  await test('emails: redacted only when enabled', () => {
    const off = red('from alice@contoso.com');
    assert.strictEqual(off.raw, 'from alice@contoso.com');
    assert.strictEqual(off.detected.emails, 1);
    const on = red('from alice@contoso.com and alice[@]contoso[.]com', { emails: true });
    assert.strictEqual(on.raw, 'from EMAIL_1 and EMAIL_1');
  });

  await test('secrets: AWS key, JWT, bearer, password=, api_key, private key, vendor keys', () => {
    const s = `k ${AWS_KEY} j ${JWT} Authorization: Bearer ${BEARER} password=Hunter2! api_key: "XyZ123abc456" ${GH} ${OPENAI}\n${PRIV}\nend`;
    const r = red(s);
    for (const v of [AWS_KEY, JWT, BEARER, 'Hunter2!', 'XyZ123abc456', GH, OPENAI, 'MIIEowIBAAKCAQEA7', 'PRIVATE KEY']) {
      assert.ok(!r.raw.includes(v), `secret leaked: ${v.slice(0, 8)}`);
    }
    assert.strictEqual(r.counts.secrets, 8);
    assert.ok(/password=SECRET_\d+/.test(r.raw) && /Bearer SECRET_\d+/.test(r.raw), 'key names kept');
    assert.ok(r.raw.endsWith('\nend'));
  });

  await test('secrets toggle off: nothing replaced but detections are counted (for the warning)', () => {
    const s = `token=${BEARER} ${AWS_KEY}`;
    const r = red(s, { secrets: false });
    assert.strictEqual(r.raw, s);
    assert.strictEqual(r.counts.secrets, 0);
    assert.strictEqual(r.detected.secrets, 2);
  });

  await test('no false redaction of public IOCs, hashes, CVEs or URLs', () => {
    const s = `8.8.8.8 1.1.1.1 172.32.0.1 100.128.0.1 192.169.0.1 evil.com http://evil.com/a?x=1 ` +
      `hxxp://bad[.]ru/p ${MD5} ${SHA1} ${SHA256} CVE-2024-3400 T1059.001 Host: evil.com Hostname=mail.google.com ` +
      'bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq 00:1A:2B:3C:4D:5E';
    const iocs = [
      { category: 'ip', value: '8.8.8.8' }, { category: 'domain', value: 'evil.com' }, { category: 'url', value: 'http://evil.com/a?x=1' },
      { category: 'hash', value: SHA256 }, { category: 'cve', value: 'CVE-2024-3400' },
    ];
    const r = red(s, { emails: true }, iocs);
    assert.strictEqual(r.raw, s);
    assert.deepStrictEqual(r.iocs.map((i) => i.value), iocs.map((i) => i.value));
    assert.strictEqual(r.mapping.length, 0, JSON.stringify(r.mapping));
  });

  await test('placeholders are consistent across IOC table and raw text', () => {
    const raw = 'User=CONTOSO\\jdoe on WS-FIN-01 from 10.1.2.3; later jdoe used ws-fin-01 again via 10.1.2.3';
    const iocs = [
      { category: 'ip', value: '10.1.2.3' }, { category: 'host', value: 'WS-FIN-01' },
      { category: 'identity', value: 'CONTOSO\\jdoe' }, { category: 'ip', value: '8.8.8.8' },
    ];
    const r = red(raw, {}, iocs);
    const ip = r.iocs[0].value;
    const host = r.iocs[1].value;
    assert.ok(/^IP_\d+$/.test(ip) && /^HOST_\d+$/.test(host), JSON.stringify(r.iocs));
    assert.strictEqual(r.raw.split(ip).length - 1, 2, 'IP placeholder twice in raw: ' + r.raw);
    assert.strictEqual(r.raw.split(host).length - 1, 2, 'host placeholder twice (case-insensitive): ' + r.raw);
    const user = r.iocs[2].value.split('\\')[1];
    assert.strictEqual(r.raw.split(user).length - 1, 2, 'literal pass reuses USER placeholder: ' + r.raw);
    assert.strictEqual(r.iocs[3].value, '8.8.8.8');
    assert.ok(r.iocs[0].redacted && !r.iocs[3].redacted);
    assert.deepStrictEqual(red(raw, {}, iocs), r, 'deterministic');
  });

  await test('embedded values: internal host in a URL, internal IP:port and CIDR', () => {
    const r = red('', {}, [
      { category: 'url', value: 'http://intranet.corp/login' },
      { category: 'network', value: '10.0.0.5:443' },
      { category: 'network', value: '192.168.0.0/16' },
    ]);
    assert.deepStrictEqual(r.iocs.map((i) => i.value), ['http://HOST_1/login', 'IP_1:443', 'IP_2/16']);
  });

  await test('prompt built from redacted data holds no originals and no lookup links for placeholders', () => {
    const raw = `User=jdoe 10.1.2.3 beacons to evil.com password=${'Pa55w0rd'}`;
    const iocs = [{ category: 'ip', value: '10.1.2.3' }, { category: 'domain', value: 'evil.com' }];
    const r = red(raw, {}, iocs);
    const { prompt } = TP.buildTriagePromptInfo(r.iocs, r.raw, '', { skipLinks: R.isPlaceholder });
    for (const v of ['jdoe', '10.1.2.3', '10[.]1[.]2[.]3', 'Pa55w0rd']) assert.ok(!prompt.includes(v), v + ' leaked');
    assert.ok(prompt.includes('evil[.]com'), 'public IOC kept, defanged');
    assert.ok(!prompt.includes('ip-address/IP_1'), 'no VT link for a placeholder');
    assert.ok(/\| `IP_1` \| — \|/.test(prompt), 'placeholder row has no links');
    for (const m of r.mapping) assert.ok(!prompt.includes(m.original), 'mapping original in prompt: ' + m.original);
  });
}

// ---------------------------------------------------------------- popup
async function integrationTests() {
  console.log('\n--- Ask AI preview integration ---');

  const html = fs.readFileSync(path.join(ROOT, 'popup.html'), 'utf8');

  await test('popup.html loads features/redaction.js right before triage_prompt.js; one marked block', () => {
    assert.ok((html.indexOf('<script src="features/redaction.js"></script>') > 0 && html.indexOf('<script src="features/redaction.js"></script>') < html.indexOf('<script src="triage_prompt.js"></script>')));
    assert.strictEqual(html.split('<!-- f-redact -->').length, 2);
    assert.strictEqual(html.split('<!-- end f-redact -->').length, 2);
    const block = html.slice(html.indexOf('<!-- f-redact -->'), html.indexOf('<!-- end f-redact -->'));
    for (const id of ['askAiPreviewModal', 'askAiPreviewText', 'askAiPreviewCopyBtn', 'askAiPreviewCopyOpenBtn', 'askAiPreviewCancelBtn', 'askAiRedactMapping', 'askAiRedactSecretAck', 'askAiRedactDefault_secrets']) {
      assert.ok(block.includes(`id="${id}"`), id);
    }
    assert.ok(/id="askAiPreviewText"[^>]*readonly/.test(block), 'preview textarea is readonly');
  });

  const setup = async (seed) => {
    const kit = await loadPopupToolkit(ROOT, { seed: Object.assign({ socConsent: { askAi: true } }, seed || {}) });
    vm.runInContext(fs.readFileSync(path.join(ROOT, 'triage_prompt.js'), 'utf8'), kit.globals, { filename: 'triage_prompt.js' });
    kit.copied = [];
    kit.globals.navigator.clipboard.writeText = async (t) => { kit.copied.push(t); };
    kit.notes = [];
    kit.toolkit.showNotification = (m) => kit.notes.push(m);
    kit.toolkit.lastIOCs = [
      { category: 'ip', value: '10.1.2.3', type: 'IPv4' },
      { category: 'domain', value: 'evil.com', type: 'Domain' },
      { category: 'email', value: 'alice@contoso.com', type: 'Email' },
    ];
    kit.toolkit.lastIOCInput = `User=jdoe on 10.1.2.3 contacted evil.com; mail alice@contoso.com; ${AWS_KEY}`;
    kit.el = (id) => kit.document.getElementById(id);
    kit.waitOpen = async () => {
      for (let i = 0; i < 200 && kit.el('askAiPreviewModal').style.display !== 'flex'; i++) await new Promise((r) => setTimeout(r, 1));
      assert.strictEqual(kit.el('askAiPreviewModal').style.display, 'flex', 'preview modal must open');
    };
    kit.click = (id) => kit.el(id)._listeners.click();
    return kit;
  };

  await test('Ask AI opens the preview first; nothing copied or opened until confirmed', async () => {
    const kit = await setup();
    const p = kit.toolkit.askAi();
    await kit.waitOpen();
    assert.strictEqual(kit.copied.length, 0, 'copied before confirm');
    assert.strictEqual(kit.tabCreates.length, 0, 'tab opened before confirm');
    const preview = kit.el('askAiPreviewText').value;
    assert.ok(preview.includes('IP_1') && preview.includes('USER_1') && preview.includes('SECRET_1'), preview.slice(0, 300));
    assert.ok(!preview.includes('jdoe') && !preview.includes('10[.]1[.]2[.]3') && !preview.includes(AWS_KEY));
    assert.ok(preview.includes('alice[@]contoso[.]com'), 'emails off by default, defanged');
    assert.ok(/Redacted: 1 secret, 1 user, 1 internal IP\./.test(kit.el('askAiPreviewSummary').textContent), kit.el('askAiPreviewSummary').textContent);
    kit.click('askAiPreviewCancelBtn');
    await p;
  });

  await test('Copy writes exactly the redacted preview text and does not open a tab', async () => {
    const kit = await setup();
    const p = kit.toolkit.askAi();
    await kit.waitOpen();
    const preview = kit.el('askAiPreviewText').value;
    kit.click('askAiPreviewCopyBtn');
    await p;
    assert.deepStrictEqual(kit.copied, [preview]);
    assert.strictEqual(kit.tabCreates.length, 0);
    assert.strictEqual(kit.el('askAiPreviewModal').style.display, 'none');
    assert.strictEqual(kit.el('askAiRedactMapping').innerHTML, '', 'mapping dropped on close');
  });

  await test('Copy & open copies the redacted prompt, then opens the configured chat', async () => {
    const kit = await setup();
    const p = kit.toolkit.askAi();
    await kit.waitOpen();
    kit.click('askAiPreviewCopyOpenBtn');
    await p;
    assert.strictEqual(kit.copied.length, 1);
    assert.ok(!kit.copied[0].includes('jdoe') && kit.copied[0].includes('USER_1'));
    assert.strictEqual(kit.tabCreates.length, 1);
    assert.strictEqual(kit.tabCreates[0].url, 'https://claude.ai/new');
  });

  await test('Cancel and Escape copy nothing and open nothing', async () => {
    const kit = await setup();
    let p = kit.toolkit.askAi();
    await kit.waitOpen();
    kit.click('askAiPreviewCloseBtn');
    await p;
    p = kit.toolkit.askAi();
    await kit.waitOpen();
    let stopped = false;
    kit.document._listeners.keydown({ key: 'Escape', preventDefault() {}, stopPropagation() { stopped = true; } });
    await p;
    assert.ok(stopped, 'Escape must not reach the global clear-on-Escape handler');
    assert.strictEqual(kit.copied.length, 0);
    assert.strictEqual(kit.tabCreates.length, 0);
  });

  await test('consent denied: no preview, nothing copied', async () => {
    const kit = await setup({ socConsent: {} });
    kit.toolkit._showConsentModal = async () => false;
    await kit.toolkit.askAi();
    assert.notStrictEqual(kit.el('askAiPreviewModal').style.display, 'flex');
    assert.strictEqual(kit.copied.length, 0);
  });

  await test('mapping table renders locally and escaped', async () => {
    const kit = await setup();
    kit.toolkit.lastIOCInput = 'password="<img src=x onerror=alert(1)>" User=jdoe';
    const p = kit.toolkit.askAi();
    await kit.waitOpen();
    const map = kit.el('askAiRedactMapping').innerHTML;
    assert.ok(map.includes('&lt;img src=x onerror=alert(1)&gt;') && !map.includes('<img'), map);
    assert.ok(map.includes('<code>jdoe</code>') && map.includes('<code>USER_1</code>'));
    assert.ok(!kit.el('askAiPreviewText').value.includes('onerror'), 'secret not in prompt');
    kit.click('askAiPreviewCancelBtn');
    await p;
  });

  await test('turning secrets off warns with a count and blocks copy until acknowledged', async () => {
    const kit = await setup();
    const p = kit.toolkit.askAi();
    await kit.waitOpen();
    const box = kit.el('askAiRedact_secrets');
    assert.strictEqual(box.checked, true, 'secrets on by default');
    assert.strictEqual(kit.el('askAiRedact_secretsCount').textContent, '(1 found)');
    box.checked = false;
    box._listeners.change();
    assert.strictEqual(kit.el('askAiRedactSecretWarning').style.display, 'block');
    assert.ok(/1 secret .* unredacted/.test(kit.el('askAiRedactSecretWarningText').textContent));
    assert.strictEqual(kit.el('askAiPreviewCopyBtn').disabled, true);
    assert.strictEqual(kit.el('askAiPreviewCopyOpenBtn').disabled, true);
    kit.click('askAiPreviewCopyBtn');
    assert.strictEqual(kit.copied.length, 0, 'disabled copy must not resolve');
    kit.el('askAiRedactSecretAck').checked = true;
    kit.el('askAiRedactSecretAck')._listeners.change();
    assert.strictEqual(kit.el('askAiPreviewCopyBtn').disabled, false);
    kit.click('askAiPreviewCopyBtn');
    await p;
    assert.ok(kit.copied[0].includes(AWS_KEY), 'acknowledged secret is sent');
    assert.ok(kit.copied[0].includes('USER_1'), 'other classes still redacted');
  });

  await test('toggling a class re-renders the preview (emails on)', async () => {
    const kit = await setup();
    const p = kit.toolkit.askAi();
    await kit.waitOpen();
    const box = kit.el('askAiRedact_emails');
    box.checked = true;
    box._listeners.change();
    const preview = kit.el('askAiPreviewText').value;
    assert.ok(preview.includes('EMAIL_1') && !preview.includes('alice'), 'email redacted after toggle');
    kit.click('askAiPreviewCopyBtn');
    await p;
    assert.strictEqual(kit.copied[0], preview);
  });

  await test('defaults come from storage askAiRedaction; Settings toggles save there', async () => {
    const kit = await setup({ askAiRedaction: { emails: true, usernames: false } });
    await new Promise((r) => setTimeout(r, 10));
    assert.strictEqual(kit.el('askAiRedactDefault_emails').checked, true);
    assert.strictEqual(kit.el('askAiRedactDefault_usernames').checked, false);
    const p = kit.toolkit.askAi();
    await kit.waitOpen();
    const preview = kit.el('askAiPreviewText').value;
    assert.ok(preview.includes('EMAIL_1') && preview.includes('jdoe'), 'stored defaults applied');
    kit.click('askAiPreviewCancelBtn');
    await p;
    const box = kit.el('askAiRedactDefault_internalIps');
    box.checked = false;
    await box._listeners.change();
    const stored = await new Promise((r) => kit.storage.get(['askAiRedaction'], r));
    assert.deepStrictEqual(JSON.parse(JSON.stringify(stored.askAiRedaction)), { secrets: true, usernames: false, internalIps: false, internalHosts: true, emails: true });
  });

  await test('live mode: context is refanged, internal values still redacted', async () => {
    const kit = await setup();
    kit.toolkit.askAiSendLive = true;
    kit.toolkit.lastIOCInput = 'beacon from 10[.]1[.]2[.]3 to evil[.]com';
    const p = kit.toolkit.askAi();
    await kit.waitOpen();
    kit.click('askAiPreviewCopyBtn');
    await p;
    assert.ok(kit.copied[0].includes('beacon from IP_1 to evil.com'), kit.copied[0].slice(0, 400));
  });
}

async function main() {
  console.log('=== SOC Analyst Toolkit - f-redact feature tests ===\n');
  await unitTests();
  await integrationTests();
  console.log('\n========================================');
  console.log('Test Summary:');
  console.log(`  Passed: ${passed}`);
  console.log(`  Failed: ${failed}`);
  console.log('========================================');
  if (failed > 0) process.exit(1);
}

// A never-settling await (e.g. a dialog nobody confirms) drains the event loop
// and would exit 0 without a summary; treat that as a failure.
let finished = false;
process.on('exit', (code) => {
  if (!finished && code === 0) { console.error('[FAIL] suite exited before finishing (pending promise)'); process.exitCode = 1; }
});
main().then(() => { finished = true; }).catch((e) => { console.error(e); process.exit(1); });
