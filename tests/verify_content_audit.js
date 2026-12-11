/**
 * SOC Analyst Toolkit - Content Script Audit Tests (CS-1, CS-2, CS-3, MF-1)
 *
 * Loads the REAL content.js into a Node vm sandbox with a minimal DOM stub
 * (elements, closed/open shadow roots, events with isTrusted) and a
 * chrome.runtime/storage stub, then drives it the way the page and the
 * background worker would.
 * Run with: node tests/verify_content_audit.js
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log('[PASS]', name);
    passed++;
  } catch (e) {
    console.error('[FAIL]', name);
    console.error('  ', e && e.message ? e.message : e);
    failed++;
  }
}

const tick = (ms = 0) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------- DOM stub --

function matches(el, selector) {
  if (!el || el.nodeType !== 1) return false;
  let m;
  if ((m = /^\.([\w-]+)$/.exec(selector))) return el.className.split(/\s+/).includes(m[1]);
  if ((m = /^#([\w-]+)$/.exec(selector))) return el.getAttribute('id') === m[1];
  if ((m = /^\[([\w-]+)\]$/.exec(selector))) return el.hasAttribute(m[1]);
  if (/^[a-z0-9]+$/i.test(selector)) return el.tagName === selector.toUpperCase();
  throw new Error('stub selector unsupported: ' + selector);
}

// Light-DOM traversal only: like a real browser, never descends into shadow roots.
function walk(node, out) {
  for (const c of node.childNodes) {
    out.push(c);
    walk(c, out);
  }
  return out;
}

class EventTargetStub {
  constructor() { this._listeners = []; }
  addEventListener(type, fn, opts) {
    const capture = opts === true || !!(opts && opts.capture);
    this._listeners.push({ type, fn, capture });
  }
  removeEventListener(type, fn) {
    this._listeners = this._listeners.filter((l) => !(l.type === type && l.fn === fn));
  }
  _fire(event) {
    for (const l of this._listeners.slice()) {
      if (l.type === event.type) l.fn.call(this, event);
    }
  }
  // Bubbles up through parentNode (and stops at a shadow root, as page
  // listeners would only see the retargeted host anyway).
  dispatchEvent(event) {
    event.target = event.target || this;
    let node = this;
    while (node) {
      if (node._fire) node._fire(event);
      node = node.parentNode;
    }
    return !event.defaultPrevented;
  }
}

class NodeStub extends EventTargetStub {
  constructor(doc) {
    super();
    this.ownerDocument = doc;
    this.childNodes = [];
    this.parentNode = null;
  }
  appendChild(child) {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }
  removeChild(child) {
    const i = this.childNodes.indexOf(child);
    if (i !== -1) this.childNodes.splice(i, 1);
    child.parentNode = null;
    return child;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(''); }
  set textContent(v) {
    this.childNodes = [];
    const t = new TextStub(this.ownerDocument, String(v));
    this.appendChild(t);
  }
  querySelectorAll(sel) { return walk(this, []).filter((n) => matches(n, sel)); }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  get isConnected() {
    let n = this;
    while (n) {
      if (n === this.ownerDocument) return true;
      n = n.parentNode || n.host || null;
    }
    return false;
  }
}

class TextStub extends NodeStub {
  constructor(doc, value) { super(doc); this.nodeType = 3; this.nodeValue = value; }
  get textContent() { return this.nodeValue; }
  set textContent(v) { this.nodeValue = String(v); }
}

class ShadowRootStub extends NodeStub {
  constructor(doc, host, mode) { super(doc); this.host = host; this.mode = mode; this.nodeType = 11; }
}

class ElementStub extends NodeStub {
  constructor(doc, tag) {
    super(doc);
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this._attrs = {};
    this.className = '';
    this.style = { cssText: '' };
    this._shadow = null;
    this.dataset = {};
    const self = this;
    this.classList = {
      add(c) { const s = new Set(self.className.split(/\s+/).filter(Boolean)); s.add(c); self.className = [...s].join(' '); },
      remove(c) { self.className = self.className.split(/\s+/).filter((x) => x && x !== c).join(' '); },
      contains(c) { return self.className.split(/\s+/).includes(c); },
    };
  }
  setAttribute(k, v) { this._attrs[k] = String(v); }
  getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; }
  hasAttribute(k) { return k in this._attrs; }
  get id() { return this.getAttribute('id') || ''; }
  set id(v) { this.setAttribute('id', v); }
  closest(sel) {
    let n = this;
    while (n && n.nodeType === 1) {
      if (matches(n, sel)) return n;
      n = n.parentNode;
    }
    return null;
  }
  attachShadow(init) {
    if (this._shadow) throw new Error('shadow already attached');
    this._shadow = new ShadowRootStub(this.ownerDocument, this, init && init.mode);
    this.ownerDocument._shadowRoots.push(this._shadow);
    return this._shadow;
  }
  get shadowRoot() { return this._shadow && this._shadow.mode === 'open' ? this._shadow : null; }
}

class DocumentStub extends NodeStub {
  constructor() {
    super(null);
    this.ownerDocument = this;
    this.nodeType = 9;
    this._shadowRoots = []; // test-only backdoor, NOT reachable from page code
    this.documentElement = new ElementStub(this, 'html');
    this.appendChild(this.documentElement);
    this.head = new ElementStub(this, 'head');
    this.body = new ElementStub(this, 'body');
    this.documentElement.appendChild(this.head);
    this.documentElement.appendChild(this.body);
  }
  createElement(tag) { return new ElementStub(this, tag); }
  createTextNode(v) { return new TextStub(this, v); }
  getElementById(id) { return this.querySelector('#' + id); }
}

function keyEvent({ code, key, trusted, ctrl = true, alt = true }) {
  return {
    type: 'keydown', code, key, ctrlKey: ctrl, altKey: alt, isTrusted: trusted,
    defaultPrevented: false, preventDefault() { this.defaultPrevented = true; },
  };
}

// ----------------------------------------------------------- loader --------

function loadContentScript({ initialStorage = {}, deferStorageGet = false, clipboard } = {}) {
  const src = fs.readFileSync(path.join(__dirname, '..', 'content.js'), 'utf8');
  const document = new DocumentStub();
  const data = JSON.parse(JSON.stringify(initialStorage));
  const msgListeners = [];
  const changeListeners = [];
  const pendingGets = [];
  const writes = [];
  const clip = clipboard || { written: [], writeText(t) { this.written.push(t); return Promise.resolve(); } };

  const local = {
    get(keys, cb) {
      const run = () => {
        const out = {};
        for (const k of Array.isArray(keys) ? keys : [keys]) {
          if (k in data) out[k] = JSON.parse(JSON.stringify(data[k]));
        }
        cb(out);
      };
      if (deferStorageGet) pendingGets.push(run); else Promise.resolve().then(run);
    },
    set(obj, cb) {
      writes.push(JSON.parse(JSON.stringify(obj)));
      Object.assign(data, JSON.parse(JSON.stringify(obj)));
      if (cb) Promise.resolve().then(cb);
    },
  };

  const window = {};
  const sandbox = {
    window,
    document,
    navigator: { clipboard: clip },
    console: { log() {}, warn() {}, error() {} },
    setTimeout, clearTimeout,
    requestAnimationFrame: (fn) => setTimeout(fn, 0),
    Promise,
    chrome: {
      runtime: { onMessage: { addListener: (fn) => msgListeners.push(fn) }, lastError: undefined },
      storage: { local, onChanged: { addListener: (fn) => changeListeners.push(fn) } },
    },
  };
  sandbox.window = Object.assign(window, sandbox);
  vm.createContext(sandbox);
  vm.runInContext(src, sandbox, { filename: 'content.js' });

  return {
    document, data, writes, clip,
    flushGets() { while (pendingGets.length) pendingGets.shift()(); },
    // Simulates chrome.tabs.sendMessage: resolves with the reply (or
    // 'NO_REPLY' if the listener closed the channel without answering).
    sendMessage(request, { waitMs = 20 } = {}) {
      let replied = false;
      let reply;
      let keepOpen = false;
      const sendResponse = (r) => { replied = true; reply = r; };
      for (const l of msgListeners) {
        if (l(request, {}, sendResponse) === true) keepOpen = true;
      }
      return {
        keepOpen,
        repliedSync: replied,
        result: tick(waitMs).then(() => (replied ? reply : 'NO_REPLY')),
        reply: () => (replied ? reply : 'NO_REPLY'),
      };
    },
    key(opts) { document.dispatchEvent(keyEvent(opts)); },
    shadowRoots() { return document._shadowRoots; },
    lightText() { return document.textContent; },
  };
}

// -------------------------------------------------------------- tests ------

(async () => {
  const root = path.join(__dirname, '..');
  const contentSrc = fs.readFileSync(path.join(root, 'content.js'), 'utf8');

  console.log('=== Content Script Audit Tests ===\n');

  console.log('--- CS-1: untrusted events + closed shadow root ---');

  await test('CS-1: synthetic (untrusted) Ctrl+Alt+S does not toggle the snippet system', async () => {
    const cs = loadContentScript({ initialStorage: { socSettings: { snippetSystemEnabled: false } } });
    await tick();
    cs.key({ code: 'KeyS', key: 's', trusted: false });
    await tick(20);
    assert.strictEqual(cs.data.socSettings.snippetSystemEnabled, false, 'setting flipped by a page-synthesized event');
    assert.strictEqual(cs.writes.length, 0, 'storage written by an untrusted event');
    assert.ok(!/Snippet system/.test(cs.lightText()) && !cs.shadowRoots().some((r) => /Snippet system/.test(r.textContent)),
      'a toggle notification was rendered for an untrusted event');
  });

  await test('CS-1: synthetic (untrusted) Ctrl+Alt+L does not render the snippet list', async () => {
    const cs = loadContentScript({ initialStorage: {
      socSettings: { snippetSystemEnabled: true },
      snippets: [{ name: 'SecretName', content: 'secret-content' }],
    } });
    await tick();
    cs.key({ code: 'KeyL', key: 'l', trusted: false });
    await tick(20);
    assert.ok(!/SecretName/.test(cs.lightText()), 'snippet name leaked into the light DOM');
    assert.ok(!cs.shadowRoots().some((r) => /SecretName/.test(r.textContent)), 'list rendered for an untrusted event');
  });

  await test('CS-1: user-opened snippet list lives in a CLOSED shadow root, unreachable via document queries', async () => {
    const cs = loadContentScript({ initialStorage: {
      socSettings: { snippetSystemEnabled: true },
      snippets: [{ name: 'SecretName', content: 'secret-content-value' }],
    } });
    await tick();
    cs.key({ code: 'KeyL', key: 'l', trusted: true });
    await tick(20);
    assert.strictEqual(cs.document.querySelector('.soc-snippet-list'), null, 'document.querySelector found the snippet list');
    assert.strictEqual(cs.document.querySelector('[data-snippet-index]'), null, 'document.querySelector found a snippet card');
    assert.ok(!/SecretName|secret-content/.test(cs.lightText()), 'snippet data visible in light DOM text');
    const roots = cs.shadowRoots();
    assert.strictEqual(roots.length, 1, 'expected exactly one shadow root, got ' + roots.length);
    assert.strictEqual(roots[0].mode, 'closed', 'shadow root mode is ' + roots[0].mode);
    assert.strictEqual(roots[0].host.shadowRoot, null, 'host.shadowRoot exposes the UI');
    assert.ok(roots[0].host.isConnected, 'shadow host is not attached to the page');
    // UX kept: the list is rendered (inside the shadow root) with its styles.
    const list = roots[0].querySelector('.soc-snippet-list');
    assert.ok(list, 'snippet list not rendered inside the shadow root');
    assert.ok(/SecretName/.test(list.textContent), 'snippet name missing from the panel');
    const style = roots[0].querySelector('style');
    assert.ok(style && /\.soc-snippet-list/.test(style.textContent), 'panel styles not inside the shadow root');
  });

  await test('CS-1: clicking a snippet card copies it and closes the panel; Esc toggle-off still works', async () => {
    const cs = loadContentScript({ initialStorage: {
      socSettings: { snippetSystemEnabled: true },
      snippets: [{ name: 'A', content: 'alpha' }, { name: 'B', content: 'beta' }],
    } });
    await tick();
    cs.key({ code: 'KeyL', key: 'l', trusted: true });
    await tick(20);
    const sr = cs.shadowRoots()[0];
    const card = sr.querySelectorAll('[data-snippet-index]')[1];
    // An untrusted click is ignored.
    card.dispatchEvent({ type: 'click', isTrusted: false, target: card });
    assert.deepStrictEqual(cs.clip.written, [], 'untrusted click copied a snippet');
    card.dispatchEvent({ type: 'click', isTrusted: true, target: card });
    await tick(20);
    assert.deepStrictEqual(cs.clip.written, ['beta']);
    assert.strictEqual(sr.querySelector('.soc-snippet-list'), null, 'panel not closed after copy');
    // Reopen, then Escape closes it.
    cs.key({ code: 'KeyL', key: 'l', trusted: true });
    await tick(20);
    assert.ok(sr.querySelector('.soc-snippet-list'), 'panel did not reopen');
    cs.document.dispatchEvent({ type: 'keydown', key: 'Escape', code: 'Escape', isTrusted: false });
    assert.ok(sr.querySelector('.soc-snippet-list'), 'untrusted Escape closed the panel');
    cs.document.dispatchEvent({ type: 'keydown', key: 'Escape', code: 'Escape', isTrusted: true });
    assert.strictEqual(sr.querySelector('.soc-snippet-list'), null, 'Escape did not close the panel');
  });

  await test('CS-1: notifications render in the shadow root and the host is re-attached if the page removes it', async () => {
    const cs = loadContentScript({ initialStorage: { socSettings: { snippetSystemEnabled: false } } });
    await tick();
    cs.key({ code: 'KeyS', key: 's', trusted: true });
    await tick(20);
    assert.strictEqual(cs.document.querySelector('.soc-toolkit-notification'), null, 'notification in light DOM');
    const sr = cs.shadowRoots()[0];
    assert.ok(/Snippet system enabled/.test(sr.textContent), 'notification missing from shadow root');
    sr.host.remove();
    cs.key({ code: 'KeyS', key: 's', trusted: true });
    await tick(20);
    assert.ok(sr.host.isConnected, 'host not re-attached after page removed it');
    assert.ok(/Snippet system disabled/.test(sr.textContent));
  });

  console.log('\n--- CS-2 / BG-13: dead highlight code removed ---');

  await test('CS-2: content.js has no highlightIOCs handler or highlight helpers', () => {
    assert.ok(!/highlightIOCs|clearHighlights|soc-ioc-highlight|\.normalize\(\)/.test(contentSrc),
      'dead highlight code still present in content.js');
  });

  await test('CS-2: no extension code sends a highlightIOCs message', () => {
    for (const f of ['background.js', 'popup.js', 'popup.html', 'triage_prompt.js']) {
      const p = path.join(root, f);
      if (!fs.existsSync(p)) continue;
      assert.ok(!/highlightIOCs/.test(fs.readFileSync(p, 'utf8')), f + ' sends highlightIOCs; the handler must be restored and fixed');
    }
  });

  await test('CS-2: a highlightIOCs message is ignored (no DOM changes, no reply)', async () => {
    const cs = loadContentScript();
    await tick();
    const p = cs.document.createElement('p');
    p.textContent = 'evil.com 1.2.3.4';
    cs.document.body.appendChild(p);
    const r = cs.sendMessage({ action: 'highlightIOCs', iocs: [{ value: 'evil.com', type: 'domain' }] });
    assert.strictEqual(r.keepOpen, false);
    assert.strictEqual(await r.result, 'NO_REPLY');
    assert.strictEqual(p.childNodes.length, 1, 'page text node was split/wrapped');
  });

  console.log('\n--- CS-3: async replies, event.code, settings race, merged write ---');

  await test('CS-3: copyToClipboard replies {success:true} only after the clipboard write resolves', async () => {
    let resolveWrite;
    const clipboard = { written: [], writeText(t) { this.written.push(t); return new Promise((r) => { resolveWrite = r; }); } };
    const cs = loadContentScript({ clipboard });
    await tick();
    const r = cs.sendMessage({ action: 'copyToClipboard', text: 'hello' }, { waitMs: 0 });
    assert.strictEqual(r.keepOpen, true, 'listener must return true to keep the channel open');
    assert.strictEqual(r.repliedSync, false, 'replied before the clipboard write finished');
    const pending = await r.result;
    assert.strictEqual(pending, 'NO_REPLY', 'replied while the clipboard write was still pending');
    resolveWrite();
    await tick(10);
    const reply = await r.reply();
    assert.ok(reply && reply.success === true, 'expected {success:true}, got ' + JSON.stringify(reply));
    assert.deepStrictEqual(clipboard.written, ['hello']);
  });

  await test('CS-3: copyToClipboard replies {success:false, error} when the clipboard write rejects', async () => {
    const clipboard = { writeText() { return Promise.reject(new Error('Document is not focused.')); } };
    const cs = loadContentScript({ clipboard });
    await tick();
    const r = cs.sendMessage({ action: 'copyToClipboard', text: 'x' });
    assert.strictEqual(r.keepOpen, true);
    const reply = await r.result;
    assert.ok(reply && reply.success === false, 'expected success:false, got ' + JSON.stringify(reply));
    assert.ok(/not focused/.test(reply.error), 'error message missing: ' + JSON.stringify(reply));
  });

  await test('CS-3: Ctrl+Option+S on macOS (event.key is not "s") still toggles via event.code', async () => {
    const cs = loadContentScript({ initialStorage: { socSettings: { snippetSystemEnabled: false } } });
    await tick();
    cs.key({ code: 'KeyS', key: 'ß', trusted: true });
    await tick(20);
    assert.strictEqual(cs.data.socSettings.snippetSystemEnabled, true, 'mac Ctrl+Option+S did not toggle');
  });

  await test('CS-3: Ctrl+Option+L on macOS (event.key is "¬") still opens the list via event.code', async () => {
    const cs = loadContentScript({ initialStorage: {
      socSettings: { snippetSystemEnabled: true }, snippets: [{ name: 'N', content: 'c' }],
    } });
    await tick();
    cs.key({ code: 'KeyL', key: '¬', trusted: true });
    await tick(20);
    assert.ok(cs.shadowRoots().some((r) => r.querySelector('.soc-snippet-list')), 'mac Ctrl+Option+L did not open the list');
  });

  await test('CS-3: first toggle waits for the settings load (enabled -> disabled, not -> enabled)', async () => {
    const cs = loadContentScript({ initialStorage: { socSettings: { snippetSystemEnabled: true } }, deferStorageGet: true });
    const r = cs.sendMessage({ action: 'toggleSnippets' }, { waitMs: 0 });
    await tick(5);
    cs.flushGets(); // settings load completes after the toggle arrived
    await tick(5);
    cs.flushGets(); // re-read before write
    await tick(10);
    assert.strictEqual(cs.data.socSettings.snippetSystemEnabled, false,
      'toggle raced the settings load and re-enabled an already-enabled system');
    const reply = r.reply();
    assert.ok(reply && reply.success === true && reply.enabled === false, 'toggle reply: ' + JSON.stringify(reply));
  });

  await test('CS-3: toggle re-reads socSettings right before writing and keeps other keys', async () => {
    const cs = loadContentScript({ initialStorage: { socSettings: { snippetSystemEnabled: false, theme: 'dark' } } });
    await tick();
    // Popup changes another key after content.js loaded.
    cs.data.socSettings = { snippetSystemEnabled: false, theme: 'light', toolCards: { filehash: { open: true } } };
    cs.key({ code: 'KeyS', key: 's', trusted: true });
    await tick(20);
    assert.deepStrictEqual(JSON.parse(JSON.stringify(cs.data.socSettings)),
      { snippetSystemEnabled: true, theme: 'light', toolCards: { filehash: { open: true } } });
  });

  console.log('\n--- MF-1: toggle-snippets shortcut ---');

  await test('MF-1: toggle-snippets uses Alt+Shift+S, not the reopen-closed-tab chord', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
    const keys = manifest.commands['toggle-snippets'].suggested_key;
    assert.strictEqual(keys.default, 'Alt+Shift+S');
    assert.strictEqual(keys.mac, 'Alt+Shift+S');
    for (const [name, cmd] of Object.entries(manifest.commands)) {
      for (const k of Object.values(cmd.suggested_key || {})) {
        assert.ok(!/^(Ctrl|Command)\+Shift\+T$/.test(k), name + ' still binds ' + k);
      }
    }
  });

  await test('MF-1: background.js references the command only by name', () => {
    const bgSrc = fs.readFileSync(path.join(root, 'background.js'), 'utf8');
    assert.ok(/command === 'toggle-snippets'/.test(bgSrc), 'command name not handled in background.js');
    assert.ok(!/Shift\+T/.test(bgSrc), 'background.js hard-codes the old shortcut');
  });

  console.log('\nTest Summary:');
  console.log('  Passed:', passed);
  console.log('  Failed:', failed);
  console.log('========================================');

  process.exit(failed > 0 ? 1 : 0);
})().catch((err) => {
  console.error('verify_content_audit crashed:', err);
  process.exit(1);
});
