// SOC Analyst Toolkit - Popup JavaScript
"use strict";

// Note: HTML escaping is provided by SOCToolkit#escapeHtml (in the IOC helpers section).
// Call sites in this file use `this.escapeHtml(...)` so the class method is
// resolved; do not introduce a top-level `escapeHtml` that would shadow it.

// Helper function for UTF-8 to Base64 encoding
function utf8ToBase64(text) {
  const utf8Bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < utf8Bytes.length; i++) {
    binary += String.fromCharCode(utf8Bytes[i]);
  }
  return btoa(binary);
}

// Base64 → UTF-8 text. Chrome's atob rejects bad input itself; the alphabet
// guard keeps the lenient Buffer-based atob in the Node test harness just as
// strict, so invalid input always raises instead of silently decoding.
function base64Decode(text) {
  const normalized = String(text).replace(/\s+/g, '');
  if (normalized.length % 4 === 1 || !/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) {
    throw new Error('Invalid Base64 input');
  }
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, '=');
  const binary = atob(padded);
  const utf8Bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    utf8Bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(utf8Bytes);
}

// Pure helpers behind the Tools tab transform registry. Each throws on bad
// input; the tool runner catches and shows the message.
function rot13Text(text) {
  return String(text).replace(/[a-zA-Z]/g, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function jwtDecode(token) {
  const parts = String(token).trim().split('.');
  if (parts.length < 2 || parts.length > 3 || !parts[0] || !parts[1]) {
    throw new Error('Invalid JWT: expected header.payload[.signature]');
  }
  const decodeSegment = (segment) => {
    const b64 = segment.replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(base64Decode(b64));
  };
  return 'Header:\n' + JSON.stringify(decodeSegment(parts[0]), null, 2) +
    '\n\nPayload:\n' + JSON.stringify(decodeSegment(parts[1]), null, 2);
}

function unixToUtc(input) {
  const n = Number(String(input).trim());
  if (!Number.isFinite(n)) throw new Error('Invalid Unix timestamp');
  // Magnitude auto-detect: second timestamps stay below 1e11 until year 5138.
  const ms = Math.abs(n) >= 1e11 ? n : n * 1000;
  const d = new Date(ms);
  if (isNaN(d.getTime())) throw new Error('Unix timestamp out of range');
  return d.toISOString();
}

function utcToUnix(input) {
  const t = new Date(String(input).trim());
  if (isNaN(t.getTime())) throw new Error('Invalid date string');
  return 'Seconds:      ' + Math.floor(t.getTime() / 1000) + '\nMilliseconds: ' + t.getTime();
}

// VirusTotal URL-report identifier: the unpadded base64url of the URL. VT
// canonicalizes server-side, so this resolves for ANY URL — unlike a
// client-side SHA-256, which would 404 unless it exactly matches VT's
// canonicalization. Used for /gui/url/<id> links. The generic
// /gui/search/<url> route can't be used for URLs: the encoded slashes 404.
function vtUrlId(url) {
  return utf8ToBase64(url).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Encode one CSV field. IOC values are attacker-controlled, so this both quotes
// correctly (double embedded quotes, wrap the field) and neutralizes spreadsheet
// formula injection by prefixing a leading =,+,-,@,tab or CR with an apostrophe.
// NOTE: a byte-for-byte copy lives in tests/verify_features.js — keep in sync.
function toCsvCell(value) {
  let v = String(value == null ? '' : value);
  if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
  return '"' + v.replace(/"/g, '""') + '"';
}

// 32-bit FNV-1a — a fast deterministic identifier, not a cryptographic hash
// and definitely not MD5 (32-bit output). Used for graph edge ids.
const FNV1A = {
  hash(s) {
    let h = 2166136261 >>> 0;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return ('00000000' + (h >>> 0).toString(16)).slice(-8);
  }
};

// ==================== Ask AI: free helpers ====================
// buildTriagePrompt + buildDefaultIocTable come from triage_prompt.js, loaded
// by popup.html BEFORE this file (UMD module; sets window globals and also
// serves tests via require()). Do not re-declare them here — a top-level
// function declaration would shadow the shared module and fork the logic.

const askAiPresets = [
  { label: 'Claude',         url: 'https://claude.ai/new' },
  { label: 'ChatGPT',        url: 'https://chatgpt.com/' },
  { label: 'Gemini',         url: 'https://gemini.google.com/app' },
  { label: 'Copilot',        url: 'https://copilot.microsoft.com/' },
  { label: 'Perplexity',     url: 'https://www.perplexity.ai/' },
  { label: 'Mistral (Le Chat)', url: 'https://chat.mistral.ai/chat' }
];

const askAiDefaultConfig = () => ({ targetUrl: 'https://claude.ai/new', promptTemplate: '' });

function resolveAskAiPreset(url) {
  const match = askAiPresets.find(p => p.url === url);
  return match ? match.label : 'Custom…';
}

function validateAskAiTargetUrl(url) {
  if (!url || typeof url !== 'string') return { ok: false, error: 'Target URL required' };
  let u;
  try { u = new URL(url); } catch { return { ok: false, error: 'Invalid URL' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, error: 'URL must be http(s)' };
  return { ok: true };
}

const AUTO_ENRICH_CAP = 5; // ponytail: fixed cap; expose in settings only if quota complaints arrive

// Regex tester budget (UI-3): patterns run in regex_worker.js and the worker
// is terminated after REGEX_TIMEOUT_MS; input text is capped so a huge paste
// cannot stall the worker hand-off either.
// Themes the picker offers ('system' follows the OS: Arc dark, Paper light).
// Keys are stored in socSettings.theme. Retired keys map to the nearest
// current palette so a saved choice never lands on a missing theme.
const THEME_KEYS = ['system', 'arc', 'ember', 'graphite', 'dusk', 'paper', 'frost', 'contrast'];
const LEGACY_THEME_MAP = {
  coffee: 'ember',      // warm roast -> warm low-blue dark
  earth: 'ember',       // stone/ochre -> warm low-blue dark
  monokai: 'graphite',  // olive-neutral dark -> neutral graphite
  oceanic: 'dusk',      // blue-grey mid-dark -> dusk
  solarized: 'dusk',    // teal mid-dark -> dusk
  midnight: 'arc',      // cool near-black -> Arc
  dark: 'arc',
  light: 'paper',
};
function normalizeThemeKey(key) {
  if (THEME_KEYS.includes(key)) return key;
  return Object.prototype.hasOwnProperty.call(LEGACY_THEME_MAP, key) ? LEGACY_THEME_MAP[key] : 'arc';
}

const REGEX_TIMEOUT_MS = 500;
const REGEX_TEXT_LIMIT = 200000;

class SOCToolkit {
  constructor() {
    this.currentTab = 'ioc';
    this.snippets = [];
    this.autoAnalyze = true;
    this.floatMode = false;
    this.panelMode = false;
    this.navLayout = 'tabs';
    this.osintLinksBackground = true;
    this.actionOpensPanel = false;
    this._floatWindowId = null;
    this.customOsintSources = [];
    this.enableGraph = true;
    this.iocGraph = null;
    this.currentTheme = 'arc'; // Default theme
    this.tlds = new Set();
    this.autoEnrich = false;
    // Privacy (UI-6): persist pasted input/results across opens, and forget
    // them after N hours (0 = keep until cleared).
    this.rememberInput = true;
    this.rememberInputHours = 24;
    // Ask AI (UI-7): indicators go into the prompt defanged unless the
    // analyst opts in to live values.
    this.askAiSendLive = false;
    this.graphCollapsed = false;
    this.linksExpanded = false;
    this.activeFilter = 'all';
    this.iocSearchQuery = '';
    this.enrichmentByIoc = new Map();   // value -> { type, result }
    this._enrichInFlight = new Set();   // "type:value" lookups sent, not yet answered
    this._enrichmentRemainder = {};     // type -> value[] held back by the cap
    // Cache for debounce timeouts
    this._debounceTimers = {};
    // Cache for OSINT links to avoid regenerating
    this._osintLinksCache = new Map();
    // Tool cards: one registry drives persistence (socSettings.toolCards),
    // the reconciler and the resize wiring.
    this.TOOL_CARD_IDS = ['transform', 'cmdline', 'regex', 'unfurl', 'filehash'];
    this.toolCards = {};
    // Tools tab: registry-driven transforms, not scattered conditionals.
    // fn throws on bad input; runTextTool catches and shows the message.
    this.TEXT_TOOLS = [
      { id: 'defang', label: 'Defang', fn: async (t) => this.defangText(t) },
      { id: 'refang', label: 'Refang', fn: async (t) => this.fangText(t) },
      { id: 'base64_encode', label: 'Base64 encode', fn: async (t) => utf8ToBase64(String(t)) },
      { id: 'base64_decode', label: 'Base64 decode', fn: async (t) => base64Decode(t) },
      { id: 'url_encode', label: 'URL encode', fn: async (t) => encodeURIComponent(String(t)) },
      { id: 'url_decode', label: 'URL decode', fn: async (t) => decodeURIComponent(String(t)) },
      { id: 'rot13', label: 'ROT13', fn: async (t) => rot13Text(t) },
      { id: 'sha1_text', label: 'SHA-1 (text)', fn: async (t) => this.shaText(t, 'SHA-1') },
      { id: 'sha256_text', label: 'SHA-256 (text)', fn: async (t) => this.shaText(t, 'SHA-256') },
      { id: 'jwt_decode', label: 'Decode JWT', fn: async (t) => jwtDecode(t) },
      { id: 'unix_to_utc', label: 'Unix epoch → UTC', fn: async (t) => unixToUtc(t) },
      { id: 'utc_to_unix', label: 'UTC date → Unix epoch', fn: async (t) => utcToUnix(t) }
    ];
    this.init();
  }

  // Utility function for debouncing
  debounce(key, callback, delay) {
    clearTimeout(this._debounceTimers[key]);
    this._debounceTimers[key] = setTimeout(callback, delay);
  }

  async init() {
    // Each init step is isolated (UI-1): one bad stored record must not abort
    // the rest of init (OSINT sources, pending analysis, TLDs).
    const step = (name, fn) => this._initStep(name, fn);
    // Version label reads from the manifest so it cannot drift from the release.
    step('version label', () => {
      const versionLabel = document.getElementById('versionLabel');
      if (versionLabel) versionLabel.textContent = `v${chrome.runtime.getManifest().version}`;
    });

    // The background opens the floating window at popup.html?float=1 and the
    // side panel at popup.html?panel=1; the toolbar popup loads without a
    // query string.
    this.floatMode = new URLSearchParams(location.search).has('float');
    if (this.floatMode && chrome.windows?.getCurrent) {
      chrome.windows.getCurrent()
        .then((win) => { if (win) this._floatWindowId = win.id; })
        .catch(() => {});
    }
    this.panelMode = new URLSearchParams(location.search).has('panel');

    // Synchronous steps: _initStep runs fn before its first await, so these
    // keep their original ordering relative to the pattern setup below.
    step('event listeners', () => this.setupEventListeners());
    // Firefox built-in data consent (features/data_consent.js); false elsewhere.
    this._dataConsentSupported = false;
    step('data consent', async () => {
      const dc = globalThis.SocDataConsent;
      if (!dc) return;
      this._dataConsentSupported = await dc.detect();
      if (this._dataConsentSupported) {
        dc.onRevoked(() => this._disableAutoEnrich('Auto-enrich turned off: the Firefox data permission was removed.'));
      }
    });
    step('system theme listener', () => this.setupSystemThemeListener());
    
    // Initialize patterns
    // Unicode letter ranges accepted in IDN hostnames (EX-6). Explicit \u
    // ranges instead of \p{L} so every source below stays valid without the
    // u flag (REGEX_PRESETS recompiles some of them with plain 'gi').
    const IDN = '\\u00c0-\\u00d6\\u00d8-\\u00f6\\u00f8-\\u024f\\u0300-\\u036f\\u0370-\\u03ff\\u0400-\\u04ff\\u0530-\\u058f\\u0590-\\u05ff\\u0600-\\u06ff\\u0900-\\u0dff\\u0e00-\\u0eff\\u10a0-\\u10ff\\u1100-\\u11ff\\u3040-\\u30ff\\u3400-\\u4dbf\\u4e00-\\u9fff\\uac00-\\ud7af';
    const LBL = 'a-z0-9' + IDN;
    // Windows path / registry segments that legitimately contain spaces;
    // any other segment ends at whitespace (quote the path to keep spaces).
    const SPACED = 'Program Files \\(x86\\)|Program Files|Common Files|Windows NT|Windows Defender|Windows Mail|Windows Media Player|Windows PowerShell|Internet Explorer|Microsoft Office|Application Data|Local Settings|Documents and Settings|Start Menu|All Users|Default User|Image File Execution Options|Windows Error Reporting|Terminal Server Client|Group Policy|Application Support';
    // ';' ends an unquoted segment (cmd/PowerShell statement separator); a
    // path opened by ' also ends at the next ' (WSEG_SQ), so the next quoted
    // path in '<a>';'<b>' is not swallowed by the first match.
    const WSEG = String.raw`(?:(?:${SPACED})(?![^\\/:*?"<>|\s;])|[^\\/:*?"<>|\s;]+)`;
    const WSEG_SQ = String.raw`(?:(?:${SPACED})(?![^\\/:*?"'<>|\s;])|[^\\/:*?"'<>|\s;]+)`;
    const WROOT = String.raw`(?:\b[A-Za-z]:\\|\\\\[\w$-][\w.$@-]*\\|%[A-Za-z_][\w()]*%\\)`;
    const RSEG = String.raw`(?:(?:${SPACED})(?![^\\\s"'<>|])|[^\\\s"'<>|]+)`;
    const RISKY_EXT = 'exe|dll|psm1|ps1|bat|cmd|vbs|vbe|jse|js|hta|lnk|scr|msi|iso|img|vhdx|vhd|docm|xlsm|pptm|one|jar|sh|elf|apk|dmg|pkg|app';
    const UNIX_ROOTS = 'tmp|var|etc|home|usr|opt|dev/shm|Library|Users|root|bin|sbin|lib|lib32|lib64|proc|private|Applications|System|srv|mnt|run|boot|Volumes|snap|media';
    this.patterns = {
      // Candidate only: _cutUrl/_parseUrl trim trailing punctuation,
      // unbalanced closers and quote-delimited ends (EX-1, EX-5, EX-7).
      url: /\b(?:https?|ftps?|sftp|tcp|udp|smb|wss?|ldaps?|rdp|stratum\+tcp|s3|gs|file):\/\/[^\s"<>`\\^{}|]+/gi,
      ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
      // IPv6 candidate, bounded (EX-3): may not start inside a hex/colon run,
      // at most 8 groups of 1-4 hex digits, and may not stop mid-run.
      // isValidIPv6 gates out MACs, ports, timestamps and trivial "::".
      ipv6: /(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){1,7}|::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?)(?:\.\d{1,3}){0,3}(?:%[0-9A-Za-z]+)?(?![0-9A-Fa-f:])/g,
      cve: /\bCVE-\d{4}-\d{4,7}\b/gi,
      cwe: /\bCWE-\d{1,4}\b/gi,
      // ATT&CK techniques are T1xxx (EX-9); tactics/software/groups are
      // uppercase-only so prose like "s1234" never matches.
      mitre: /\bT1\d{3}(?:\.\d{3})?\b/gi,
      mitreTactic: /\bTA00\d{2}\b/g,
      mitreSoftware: /\bS\d{4}\b/g,
      mitreGroup: /\bG\d{4}\b/g,
      btc: /\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{39,59})\b/g,
      ltc: /\b(?:[LM][a-km-zA-HJ-NP-Z1-9]{26,33}|ltc1[a-z0-9]{39,59})\b/g,
      bch: /\bbitcoincash:[qp][02-9ac-hj-np-z]{41}\b/gi,
      trx: /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/g,
      xmr: /\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?\b/g,
      eth: /\b0x[a-fA-F0-9]{40}\b/g,
      mac: /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
      // Chrome/Edge store extension IDs: exactly 32 chars, [a-p] only. The
      // lookahead requires a g-p char inside the first 32 so all-a-f strings
      // (valid MD5 shapes) never masquerade as extension IDs.
      extensionId: /\b(?=[a-p]{0,31}[g-p])[a-p]{32}\b/g,
      // Lookbehind + bounded repeats keep this linear on long dot runs (EX-3).
      email: /(?<![\w.+-])[\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,126}[\w-]{2,63}\b/gi,
      // Domain candidate (EX-3/EX-6/EX-9): starts only at a label boundary,
      // bounded label count, Unicode labels allowed, and never stops in the
      // middle of a longer dotted token (libssl.so.1.1) or an email local part.
      domain: new RegExp(String.raw`(?<![${LBL}.-])(?:[${LBL}](?:[${LBL}-]{0,61}[${LBL}])?\.){1,126}(?:[a-z${IDN}]{2,24}|xn--[a-z0-9-]{1,59})(?![${LBL}@-]|\.[${LBL}])`, 'gi'),
      md5: /\b[a-f0-9]{32}\b/gi,
      sha1: /\b[a-f0-9]{40}\b/gi,
      sha256: /\b[a-f0-9]{64}\b/gi,
      sha384: /\b[a-f0-9]{96}\b/gi,
      sha512: /\b[a-f0-9]{128}\b/gi,
      tlsh: /\bT1[0-9A-F]{70}\b/gi,
      ssdeep: /\b(\d{1,10}):([A-Za-z0-9/+]{3,64}):([A-Za-z0-9/+]{3,64})(?![A-Za-z0-9/+:])/g,
      ja3: /\b(ja3s?)(?:[\s_-]*(?:hash|fingerprint|digest|md5))?["']?[ \t]*[:=]?[ \t]*["']?([0-9a-f]{32})\b/gi,
      ja4: /\b[tqd][0-9a-z]{2}[di]\d{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}\b/gi,
      certThumbprint: /\b(?:thumbprint|cert(?:ificate)?[\s_-]*(?:sha-?1|sha-?256|hash|fingerprint|thumbprint)|sha-?(?:1|256)[\s_-]*fingerprint)["']?[ \t]*[:=]?[ \t]*["']?((?:[0-9a-f]{2}:){31}[0-9a-f]{2}|(?:[0-9a-f]{2}:){19}[0-9a-f]{2}|[0-9a-f]{64}|[0-9a-f]{40})\b/gi,
      jwt: /\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g,
      awsAccessKey: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
      awsArn: /\barn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(?:\d{12})?:[^\s"'<>,;]+/g,
      awsInstanceId: /\bi-[0-9a-f]{17}\b/g,
      sid: /\bS-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}(?:-\d{1,10})?\b/g,
      guid: /(?:\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b)/gi,
      onion: /(?<![\w.-])[a-z2-7]{56}\.onion\b/gi,
      // Bare AS numbers only in the AS<digits> form (not AS400); otherwise labelled.
      asn: /\b(?:AS(?!400\b)(\d{1,10})|[Aa][Ss][Nn]["']?[\s:#=]*(?:AS)?(\d{1,10}))\b/g,
      userAgent: /\b(?:user[-_ ]?agent|cs\(user-agent\)|http_user_agent)["']?[ \t]*[:=][ \t]*(?:"([^"\r\n]{3,512})"|([^\r\n]{3,512}))/gi,
      kvField: /\b(SubjectUserName|TargetUserName|UserName|User|AccountName|ComputerName|Computer|HostName|DeviceName|WorkstationName|ParentImage|Image|NewProcessName|ParentProcessName|TargetFilename)["']?[ \t]*(?:=|:(?=[ \t]*["']))[ \t]*(?:"([^"\r\n]{1,260})"|'([^'\r\n]{1,260})'|([^\s,;"'<>|]{1,260}))/gi,
      labelledIntIp: /\b(?:ip|ip[_-]?addr(?:ess)?|addr(?:ess)?|host|src|dst|dest|source|destination|remote|client)["']?[ \t]*[:=][ \t]*["']?(0x[0-9a-f]{8}|\d{8,10})\b/gi,
      registry: new RegExp(String.raw`\b(?:HKLM|HKCU|HKCR|HKCC|HKU|HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG|PERFORMANCE_DATA)):?(?:\\${RSEG})+\\?`, 'gi'),
      namedPipe: /\\\\\.\\pipe\\[^\s"'<>|\\]+/gi,
      winPath: new RegExp(String.raw`(?:(?<=')${WROOT}(?:${WSEG_SQ}\\)*(?:${WSEG_SQ})?|${WROOT}(?:${WSEG}\\)*(?:${WSEG})?)`, 'g'),
      quotedPath: /(["'])((?:[A-Za-z]:\\|\\\\[\w$.-]|%[A-Za-z_][\w()]*%\\|(?:HKLM|HKCU|HKCR|HKCC|HKU|HKEY_[A-Z_]+):?\\|\/(?:Users|Library|home|opt|tmp|var|Applications|Volumes|private|usr|etc)\/)[^"'\r\n<>|]{1,259}?)\1/g,
      unixPath: new RegExp(String.raw`(?<![\w.~/\\:-])/(?:${UNIX_ROOTS})/[^\s"'<>|;&:\x60*?]+`, 'g'),
      filename: new RegExp(String.raw`(?<![\w.\\/%$@:-])\w[\w-]*(?:\.[\w-]+)*\.(?:${RISKY_EXT})(?![\w-]|\.[\w-])`, 'gi'),
      // Scheme-less webhook / exfil endpoints (emitted as https:// URLs, tag exfil).
      exfilBare: /(?<![\w.\/@:-])(?:discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot|t\.me\/|telegram\.me\/|pastebin\.com\/|transfer\.sh\/|[a-z0-9-]+\.ngrok(?:-free)?\.(?:io|app|dev)\/)[^\s"<>`\\^{}|]*/gi
    };

    // Regex tester presets reuse the extraction patterns above (plus a JWT
    // shape) so the tool and the analyzer never drift apart.
    this.REGEX_PRESETS = [
      { id: 'ipv4', label: 'IPv4 address', pattern: this.patterns.ipv4.source, flags: 'g' },
      { id: 'domain', label: 'Domain', pattern: this.patterns.domain.source, flags: 'gi' },
      { id: 'url', label: 'URL', pattern: this.patterns.url.source, flags: 'gi' },
      { id: 'email', label: 'Email', pattern: this.patterns.email.source, flags: 'gi' },
      { id: 'md5', label: 'MD5 hash', pattern: this.patterns.md5.source, flags: 'g' },
      { id: 'sha256', label: 'SHA256 hash', pattern: this.patterns.sha256.source, flags: 'g' },
      { id: 'jwt', label: 'JWT', pattern: '[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+', flags: 'g' }
    ];
    this.populateToolSelects();

    // === Command Line Analyzer rule bank ===
    // Pure heuristics for triage: a match means "this technique appears in
    // the text", never "this is malware", and the analyzer gives no overall
    // verdict or score. All patterns are case-insensitive so mixed-case
    // spelling (iNvOkE-eXpReSsIoN) is caught by the rules and flagged
    // separately as obfuscation by _normalizeCommandLine.
    // `tactic` is the ATT&CK tactic of the rule's `mitre` technique; results
    // are grouped by it. `sev` is internal only: it orders findings (most
    // notable first) and is never shown.
    this.CMDLINE_SEVERITY_WEIGHT = { low: 3, medium: 10, high: 20, critical: 40 };
    // Group order when two tactics have equally notable findings.
    this.CMDLINE_TACTIC_ORDER = ['Execution', 'Command and control', 'Defense evasion', 'Credential access',
      'Persistence', 'Privilege escalation', 'Discovery', 'Exfiltration', 'Impact', 'Decoded content', 'Notes'];
    // Inputs past this length are truncated before matching (a real Windows
    // command line tops out at 32 K chars); decoding has its own budget.
    this.CMDLINE_MAX_INPUT = 128 * 1024;
    this.CMDLINE_DECODE_LIMITS = { maxLayers: 10, maxDepth: 3, maxBytes: 200 * 1024 };
    this.CMDLINE_RULES = [
      // --- Windows: execution + download cradles ---
      { id: 'ps-encodedcommand', sev: 'high', mitre: 'T1027', tactic: 'Defense evasion', title: 'Encoded PowerShell',
        re: /-(?:e|ec|enc|encodedcommand)\b[\s:][A-Za-z0-9+/=]{16,}/i,
        why: 'The payload is Base64. Decode it (Tools → Transform → Base64 decode) to see what runs.' },
      { id: 'ps-frombase64', sev: 'high', mitre: 'T1027', tactic: 'Defense evasion', title: 'Runtime Base64 decoding',
        re: /frombase64string|frombase64string\(/i,
        why: 'Decodes Base64 at runtime and usually passes the result to code execution.' },
      { id: 'ps-iex', sev: 'medium', mitre: 'T1059.001', tactic: 'Execution', title: 'Execute-as-code (IEX / Invoke-Expression)',
        re: /\b(?:iex|invoke-expression)\b/i, skipInertQuotes: true,
        why: 'Runs a string as code. Attackers use it to execute downloaded or decoded content.' },
      { id: 'webclient-download', sev: 'high', mitre: 'T1105', tactic: 'Command and control', title: 'PowerShell download cradle',
        re: /webclient[\s\S]{0,120}download(?:string|file|data)\s*\(/i,
        why: 'Downloads from the internet and runs the result in the same line.' },
      { id: 'cradle-combo', sev: 'critical', mitre: 'T1059.001', tactic: 'Execution', title: 'Execute downloaded code (IEX + download)',
        re: /\b(?:iex|invoke-expression)\b[\s\S]{0,240}download(?:string|file)\s*\(|download(?:string|file)\s*\([\s\S]{0,240}\b(?:iex|invoke-expression)\b/i,
        why: 'Download and execution combined in one expression. The URL is the payload source; check where it points.' },
      { id: 'download-api', sev: 'medium', mitre: 'T1105', tactic: 'Command and control', title: 'Direct download call',
        re: /download(?:string|file)\s*\(/i,
        why: 'Downloads from a remote host. Legitimate in installers; check the URL.' },
      { id: 'fetch-pipe-exec', sev: 'high', mitre: 'T1059.001', tactic: 'Execution', title: 'Download piped into execution',
        re: /(?:invoke-webrequest|iwr|invoke-restmethod|curl|wget)[\s\S]{0,160}\|\s*(?:iex|invoke-expression|sh|bash)\b/i,
        why: 'Downloads from the internet and executes the result without touching disk.' },
      { id: 'certutil-fetch', sev: 'high', mitre: 'T1105', tactic: 'Command and control', title: 'certutil used as downloader',
        re: /certutil(?:\.exe)?\b[\s\S]{0,60}\s(?:-urlcache|-split|-verifyctl|-f)\b/i,
        why: 'A certificate tool used to download files. Malware uses it because it is signed and present on every host.' },
      { id: 'bitsadmin-fetch', sev: 'high', mitre: 'T1105', tactic: 'Command and control', title: 'bitsadmin transfer',
        re: /bitsadmin(?:\.exe)?\b[\s\S]{0,60}\s\/(?:transfer|create)\b/i,
        why: 'Windows update transfer service used to fetch files. Legitimate tool, uncommon in interactive use.' },
      { id: 'msiexec-remote', sev: 'high', mitre: 'T1218.007', tactic: 'Defense evasion', title: 'msiexec from URL',
        re: /msiexec(?:\.exe)?\b[\s\S]{0,120}https?:\/\//i,
        why: 'Installs an MSI from a URL. A /q flag suppresses the install UI.' },
      { id: 'mshta-remote', sev: 'high', mitre: 'T1218.005', tactic: 'Defense evasion', title: 'mshta runs remote/script content',
        re: /mshta(?:\.exe)?\b[\s\S]{0,80}(?:https?:|javascript:|vbscript:)/i,
        why: 'Runs script or a remote page as an HTML application. Scripted use is rare outside attacks.' },
      { id: 'rundll32-abuse', sev: 'high', mitre: 'T1218.011', tactic: 'Defense evasion', title: 'rundll32 proxy execution',
        re: /rundll32(?:\.exe)?\b[\s\S]{0,120}(?:javascript:|url\.dll|shell32\.dll,shellexec|comsvcs\.dll)/i,
        why: 'Runs script or opens URLs through a trusted Windows binary, which bypasses script host restrictions.' },
      { id: 'regsvr32-script', sev: 'high', mitre: 'T1218.010', tactic: 'Defense evasion', title: 'regsvr32 remote script (Squiblydoo)',
        re: /regsvr32(?:\.exe)?\b[\s\S]{0,120}(?:\/i:|scrobj)/i,
        why: 'Loads a COM script that can come from a URL.' },
      { id: 'wmic-process-create', sev: 'high', mitre: 'T1047', tactic: 'Execution', title: 'wmic spawns a process',
        re: /wmic(?:\.exe)?\b[\s\S]{0,120}process\s+call\s+create/i,
        why: 'Launches a process through WMI, which hides the real parent process.' },
      { id: 'net-exec-lolbin', sev: 'medium', mitre: 'T1218', tactic: 'Defense evasion', title: 'Trusted binary runs a payload',
        re: /(?:installutil|regsvcs|regasm|msxsl)(?:\.exe)?\b/i,
        why: 'Signed binaries that can run supplied or embedded code. They are trusted and rarely blocked.' },
      { id: 'script-host-silent', sev: 'medium', mitre: 'T1204.002', tactic: 'Execution', title: 'Script host run silently',
        re: /[wc]script(?:\.exe)?\b[\s\S]{0,60}\/\/[beh]/i,
        why: 'Runs a script with no UI and no log output.' },

      // --- Windows: persistence + defense evasion ---
      { id: 'schtasks-create', sev: 'high', mitre: 'T1053.005', tactic: 'Persistence', title: 'Scheduled task created',
        re: /schtasks(?:\.exe)?\b[\s\S]{0,160}\/create\b/i,
        why: 'Registers a task that re-runs code on a schedule or at logon. Common persistence.' },
      { id: 'reg-run-key', sev: 'high', mitre: 'T1547.001', tactic: 'Persistence', title: 'Run-key persistence',
        re: /reg(?:\.exe)?\b[\s\S]{0,160}add[\s\S]{0,160}currentversion\\{0,2}(run|runonce)/i,
        why: 'Writes an autostart registry value. The code runs again at every logon.' },
      { id: 'shadow-delete', sev: 'high', mitre: 'T1490', tactic: 'Impact', title: 'Restore points deleted or recovery disabled',
        re: /vssadmin(?:\.exe)?\b[\s\S]{0,80}(?:delete\s+shadows|resize\s+shadowstorage)|wmic(?:\.exe)?\b[\s\S]{0,120}(?:shadowstorage|shadowcopy)\s+delete|win32_shadowcopy[\s\S]{0,80}remove-(?:wmi|cim)object|bcdedit(?:\.exe)?\b[\s\S]{0,60}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)/i,
        why: 'Deletes restore points or turns off recovery. Ransomware does this to prevent rollback.' },
      { id: 'lsass-dump', sev: 'high', mitre: 'T1003.001', tactic: 'Credential access', title: 'Credential dump attempt',
        re: /comsvcs\.dll[\s\S]{0,80}minidump|procdump[\s\S]{0,80}lsass|lsass\.exe?[\s\S]{0,40}\.dmp|sekurlsa::logonpasswords|ntds\.dit/i,
        why: 'Reads password material from memory or the domain database.' },
      { id: 'ps-stealth-flags', sev: 'medium', mitre: 'T1027', tactic: 'Defense evasion', title: 'PowerShell stealth switches',
        re: /powershell(?:\.exe)?\b[\s\S]{0,200}?(?:-w(?:indowstyle)?\s+(?:hidden|h)|-nop\b|-noninteractive|-exec(?:utionpolicy)?\s+(?:bypass|unrestricted))/i,
        why: 'Runs PowerShell with a hidden window, or with the profile and execution-policy checks skipped.' },
      { id: 'exec-from-userdir', sev: 'medium', mitre: 'T1204.002', tactic: 'Execution', title: 'Runs from a user-writable path',
        re: /%(?:temp|appdata|localappdata)%[\s\S]{0,60}\.exe|\\(?:temp|appdata)[\s\S]{0,80}\.exe|c:\\users\\public[\s\S]{0,60}\.exe/i,
        why: 'Runs an executable from Temp or AppData. Installed software normally lives elsewhere.' },
      { id: 'net-user-add', sev: 'high', mitre: 'T1136.001', tactic: 'Persistence', title: 'New local account created',
        re: /net(?:\.exe)?\s+user\s+\S+\s+\S+\s+\/add/i,
        why: 'Creates a local account that allows later access.' },
      { id: 'cmd-lolbin-chain', sev: 'medium', mitre: 'T1202', tactic: 'Defense evasion', title: 'Indirect execution via cmd',
        re: /cmd(?:\.exe)?\s+\/c\s+(?:rundll32|regsvr32|mshta|certutil|bitsadmin|powershell|cscript|wscript)\b/i,
        why: 'cmd.exe launches a second interpreter, which adds a layer between the alert and what runs.' },
      { id: 'recon-host', sev: 'low', mitre: 'T1033', tactic: 'Discovery', title: 'Host reconnaissance',
        re: /\bwhoami(?:\.exe)?\s+\/(?:all|priv)\b|\bsysteminfo(?:\.exe)?\b|\bnet\s+(?:view|localgroup\s+administrators)\b|\btasklist\s+\/v\b|\bnltest\b[\s\S]{0,40}\/(?:domain_trusts|dclist)\b|\bdsquery\b/i,
        why: 'Collects host or domain inventory: current user, privileges, domain layout. Common in administration and in reconnaissance.' },
      { id: 'kerberos-purge', sev: 'medium', mitre: 'T1550.003', tactic: 'Defense evasion', title: 'Kerberos tickets purged',
        re: /\bklist(?:\.exe)?\b[\s\S]{0,40}\bpurge\b/i,
        why: 'Clears Kerberos tickets. Done before ticket abuse, or to remove traces.' },

      // --- Windows: credential access, impact, defense evasion (CL-2) ---
      { id: 'rundll32-userdir', sev: 'high', mitre: 'T1218.011', tactic: 'Defense evasion', title: 'rundll32 loads a DLL from a user-writable path or by ordinal',
        re: /rundll32(?:\.exe)?\b[^,\n]{0,80}?(?:\\users\\public\\|\\appdata\\|\\(?:windows\\)?temp\\|\\programdata\\|\\downloads\\|%(?:temp|tmp|appdata|localappdata|public|programdata)%)[^,\n]{0,160},|rundll32(?:\.exe)?\b[^,\n]{1,200},\s*#\d+/i,
        why: 'Runs code from a DLL that sits in Temp, AppData, ProgramData, Public or Downloads, or calls an export by number. System DLLs live in System32 and are called by name.' },
      { id: 'eventlog-clear', sev: 'high', mitre: 'T1070.001', tactic: 'Defense evasion', title: 'Windows event log cleared',
        re: /\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bclear-eventlog\b|\bremove-eventlog\b/i,
        why: 'Wipes an event log, removing the record of what happened on the host. Rare outside cleanup after an intrusion.' },
      { id: 'ntds-ifm', sev: 'high', mitre: 'T1003.003', tactic: 'Credential access', title: 'Domain database copied (ntdsutil)',
        re: /\bntdsutil(?:\.exe)?\b[\s\S]{0,160}?(?:\bifm\b|\bac(?:tivate)?\s+i(?:nstance)?\s+ntds\b)/i,
        why: 'Creates an offline copy of the Active Directory database, which holds every domain password hash.' },
      { id: 'reg-hive-dump', sev: 'high', mitre: 'T1003.002', tactic: 'Credential access', title: 'Credential registry hive saved',
        re: /\breg(?:\.exe)?\s+(?:save|export)\s+["']?(?:hklm|hkey_local_machine)\\(?:sam|system|security)["']?(?=\s|$)/i,
        why: 'Saves the SAM, SYSTEM or SECURITY hive to a file. Together they give offline access to local password hashes and cached secrets.' },
      { id: 'defender-tamper', sev: 'high', mitre: 'T1562.001', tactic: 'Defense evasion', title: 'Microsoft Defender disabled or excluded',
        re: /set-mppreference\b[^\n;|]{0,200}?-disable\w+(?:\s+|:)(?:\$true|1|true)\b|add-mppreference\b[^\n;|]{0,200}?-exclusion(?:path|process|extension|ipaddress)\b|\bsc(?:\.exe)?\s+(?:stop|delete|config)\s+windefend\b|\bstop-service\b[^\n;|]{0,40}?\bwindefend\b|\breg(?:\.exe)?\s+add\b[^\n]{0,200}?windows defender[^\n]{0,120}?disable\w+/i,
        why: 'Turns off Defender protection or excludes a path or process from scanning. Malware does this right before dropping its payload.' },
      { id: 'remote-service-exec', sev: 'high', mitre: 'T1569.002', tactic: 'Execution', title: 'Remote execution via service (PsExec style)',
        re: /\b(?:psexec(?:64)?|paexec)(?:\.exe)?\b[^\n]{0,80}?(?:\\\\[^\s\\]+|\s-s\b)|\bsc(?:\.exe)?\s+\\\\[^\s\\]+\s+create\b/i,
        why: 'Runs a command on another host by installing a temporary service. Common admin tool, and the most common lateral movement method.' },
      { id: 'rclone-exfil', sev: 'high', mitre: 'T1567.002', tactic: 'Exfiltration', title: 'Bulk upload to a cloud remote (rclone)',
        re: /\brclone(?:\.exe)?\b[^\n]{0,200}?\s(?:copy|copyto|sync|move|moveto)\b[^\n]{0,200}?\s["']?[a-z][\w-]+:(?!\/\/|\\)|\bmega-(?:put|sync)\b/i,
        why: 'Copies files to cloud storage (Mega, S3, Dropbox, ...). Ransomware crews use rclone to steal data before encrypting it.' },
      { id: 'mavinject-inject', sev: 'high', mitre: 'T1218.013', tactic: 'Defense evasion', title: 'mavinject injects a DLL',
        re: /\bmavinject(?:32|64)?(?:\.exe)?\b[^\n]{0,80}?\/injectrunning\b/i,
        why: 'Uses a signed Microsoft binary to inject a DLL into a running process.' },
      { id: 'lolbin-uninstall-trick', sev: 'high', mitre: 'T1218.004', tactic: 'Defense evasion', title: 'Signed .NET tool runs code via uninstall hook',
        re: /\b(?:installutil|regasm|regsvcs)(?:\.exe)?\b[^\n]{0,160}?\s\/u\b/i,
        why: 'InstallUtil/RegAsm/RegSvcs with /U run the uninstall routine of the supplied assembly, a known way to execute arbitrary code through a signed binary.' },
      { id: 'msbuild-proxy', sev: 'medium', mitre: 'T1127.001', tactic: 'Defense evasion', title: 'MSBuild runs a project from an odd location',
        re: /\bmsbuild(?:\.exe)?\b[^\n]{0,120}?(?:\\users\\public\\|\\appdata\\|\\temp\\|\\programdata\\|\\downloads\\|%(?:temp|tmp|appdata|localappdata|public|programdata)%|\.(?:xml|txt|log|dat)\b)/i,
        why: 'MSBuild compiles and runs inline C# from a project file. Projects in Temp/AppData or disguised as .xml/.txt are a known way to run code past application allow-listing.' },
      { id: 'localgroup-admin-add', sev: 'high', mitre: 'T1098', tactic: 'Persistence', title: 'Account added to Administrators',
        re: /\bnet1?(?:\.exe)?\s+localgroup\s+["']?(?:administrators|remote desktop users)["']?\s+[^\n]{0,60}?\/add\b|\badd-localgroupmember\b[^\n]{0,80}?\badministrators\b/i,
        why: 'Gives an account local admin (or RDP) rights, which keeps access open for later.' },
      { id: 'ad-discovery', sev: 'medium', mitre: 'T1482', tactic: 'Discovery', title: 'Domain trust / directory discovery',
        re: /\bnltest(?:\.exe)?\b[^\n]{0,40}?\/(?:domain_trusts|dclist|dsgetdc)\b|\badfind(?:\.exe)?\b|\bdsquery(?:\.exe)?\s+\*[^\n]{0,60}?-filter\b|\bget-(?:adtrust|domaintrust|netdomaintrust)\b/i,
        why: 'Maps domain trusts, controllers or the whole directory. Typical first step before moving laterally in a domain.' },
      { id: 'credential-manager-enum', sev: 'medium', mitre: 'T1555.004', tactic: 'Credential access', title: 'Saved credentials listed',
        re: /\bcmdkey(?:\.exe)?\s+\/list\b|\bvaultcmd(?:\.exe)?\s+\/list(?:creds)?\b/i,
        why: 'Lists credentials saved in Windows Credential Manager, which may include RDP and network share passwords.' },
      { id: 'perm-everyone-full', sev: 'medium', mitre: 'T1222.001', tactic: 'Defense evasion', title: 'Full control granted to Everyone',
        re: /\b(?:icacls|cacls)(?:\.exe)?\b[^\n]{0,200}?\/grant(?::r)?\s+["']?(?:everyone|\*s-1-1-0)["']?:(?:\([a-z]+\))*\(?f\)?(?=[\s"']|$)/i,
        why: 'Gives every user full control of a file or folder. Ransomware does this to make sure it can encrypt everything.' },
      { id: 'hide-file-attrib', sev: 'medium', mitre: 'T1564.001', tactic: 'Defense evasion', title: 'File hidden as a system file',
        re: /\battrib(?:\.exe)?\b(?=[^\n]{0,60}?\s\+h\b)(?=[^\n]{0,60}?\s\+s\b)/i,
        why: 'Marks a file hidden + system so Explorer does not show it.' },
      { id: 'usn-journal-delete', sev: 'high', mitre: 'T1070', tactic: 'Defense evasion', title: 'NTFS change journal deleted',
        re: /\bfsutil(?:\.exe)?\s+usn\s+deletejournal\b/i,
        why: 'Deletes the NTFS change journal, which forensic tools use to reconstruct file activity.' },

      // --- sh / bash ---
      { id: 'curl-pipe-shell', sev: 'critical', mitre: 'T1059.004', tactic: 'Execution', title: 'Download piped straight to shell',
        re: /(?:curl|wget)[^|;]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i,
        why: 'Downloads a script and runs it without inspection. The URL decides what executes.' },
      { id: 'reverse-shell-tcp', sev: 'high', mitre: 'T1059.004', tactic: 'Execution', title: 'Reverse shell callback',
        re: /bash\s+-i\b[\s\S]{0,40}(?:>&|>\s*\/dev\/tcp)|\/dev\/tcp\/|(?:nc|ncat|netcat)\b[^|]{0,80}\s-(?:e|\/e|c)\s|\bncat\b[^|\n]{0,80}\s--(?:exec|sh-exec|lua-exec)\b|\bmkfifo\b[\s\S]{0,120}?\b(?:nc|ncat|netcat|telnet|openssl\s+s_client)\b|(?:socat)\b[\s\S]{0,120}(?:EXEC|SYSTEM):/i,
        why: 'Connects out to a remote host and gives it an interactive shell.' },
      { id: 'b64-pipe-shell', sev: 'high', mitre: 'T1027', tactic: 'Defense evasion', title: 'Decode-and-execute chain',
        re: /base64\b[\s\S]{0,40}(?:-d|--decode|-di)\b[\s\S]{0,120}\|\s*(?:ba|z)?sh\b|\bx?xd\b[\s\S]{0,60}-r[\s\S]{0,40}\|\s*(?:ba|z)?sh\b/i,
        why: 'Decodes Base64 or hex and pipes the result into a shell. The payload is not readable in the command itself.' },
      { id: 'interp-exec-string', sev: 'high', mitre: 'T1059', tactic: 'Execution', title: 'Interpreter runs inline/encoded code',
        re: /(?:python3?|perl|ruby|node)\b[\s\S]{0,40}(?:-c\s|c )[\s\S]{0,40}(?:base64|exec|eval|popen|system\()/i,
        why: 'Runs an inline one-liner through a script interpreter, often encoded or built with eval.' },
      { id: 'exec-from-tmpfs', sev: 'medium', mitre: 'T1105', tactic: 'Command and control', title: 'Execution from world-writable dirs',
        re: /\/dev\/shm\/\S|\/(?:var\/)?tmp\/\S+\.(?:sh|py|pl|bin)|chmod\s+[0-7]*\+?x\s+\/(?:tmp|dev\/shm|var\/tmp)\//i,
        why: 'Stages or executes a file in /tmp or /dev/shm. Common in build tooling, unusual on servers.' },
      { id: 'linux-persistence', sev: 'medium', mitre: 'T1053.003', tactic: 'Persistence', title: 'Linux persistence mechanism',
        re: /crontab\b[\s\S]{0,60}(?:-e|-l|-r|\/etc\/)|\/etc\/cron(?:tab|\.d)\/|systemctl\s+(?:enable|start)\s+\S+|\/etc\/rc\.local/i,
        why: 'Arranges for code to run again later: cron, systemd, or boot scripts.' },
      { id: 'ssh-key-access', sev: 'medium', mitre: 'T1552.004', tactic: 'Credential access', title: 'SSH key material read',
        re: /\.ssh\/(?:id_rsa|id_ed25519|authorized_keys)/i,
        why: 'Reads private keys or modifies authorized_keys, which allows later access without a password.' },
      { id: 'binary-overwrite', sev: 'medium', mitre: 'T1222.002', tactic: 'Defense evasion', title: 'Download overwrites system binary',
        re: /(?:curl|wget)[^|;]{0,160}\/(?:usr\/)?(?:bin|sbin|local\/bin)\//i,
        why: 'Replaces a system executable with a downloaded file.' },
      { id: 'hist-cleanup', sev: 'low', mitre: 'T1070.003', tactic: 'Defense evasion', title: 'History cleared',
        re: /history\s+-c|rm\s+[^|;&]{0,40}\/\.?(?:bash|zsh)_history|unset\s+HISTFILE|shred[\s\S]{0,40}history/i,
        why: 'Deletes command history, removing the record of what ran.' },

      // --- Unix / macOS (CL-2) ---
      { id: 'interp-reverse-shell', sev: 'high', mitre: 'T1059.006', tactic: 'Execution', title: 'Scripting one-liner spawns a shell or socket',
        re: /\b(?:python[23]?|perl|ruby|php)\b[^\n]{0,200}?(?:pty\.spawn\s*\(|\bsocket\b[^\n]{0,200}?(?:subprocess|os\.dup2|\bexec\b|popen|system\s*\(|\/bin\/(?:ba)?sh)|fsockopen\s*\(|tcpsocket\.(?:new|open))/i,
        why: 'An interpreter one-liner that opens a socket and attaches a shell, or upgrades a shell to a full TTY. Classic reverse shell shape.' },
      { id: 'ssh-tunnel', sev: 'medium', mitre: 'T1572', tactic: 'Command and control', title: 'SSH reverse or dynamic tunnel',
        re: /\b(?:ssh|plink)(?:\.exe)?\b[^\n|;&]{0,120}?\s-[a-zA-Z]*[RD](?:\s+|(?=[\d[]))[\[\]\w.:*\/-]*\d/,
        why: 'Opens a reverse (-R) or SOCKS (-D) tunnel. Used to reach internal hosts from outside or to proxy traffic through this host.' },
      { id: 'crypto-miner', sev: 'high', mitre: 'T1496', tactic: 'Impact', title: 'Cryptocurrency miner',
        re: /\bxmrig\b|stratum\+(?:tcp|ssl|tls):\/\/|--donate-level\b|\b(?:minerd|cpuminer|nbminer|lolminer)\b/i,
        why: 'Starts a coin miner or points one at a mining pool. Usually means the host is compromised and its CPU is being resold.' },
      { id: 'sudoers-write', sev: 'high', mitre: 'T1548.003', tactic: 'Privilege escalation', title: 'sudoers modified',
        re: /(?:>>?|\btee\b[^\n|;]{0,20}?)\s*\/etc\/sudoers(?:\.d\/\S*)?\b|\b(?:cp|mv|install|sed\s+-i)\b[^\n|;]{0,120}?\/etc\/sudoers/i,
        why: 'Writes to sudoers, usually to grant password-less root to an account.' },
      { id: 'ld-preload-file', sev: 'high', mitre: 'T1574.006', tactic: 'Persistence', title: 'Global library preload (ld.so.preload)',
        re: /(?:>>?|\btee\b[^\n|;]{0,20}?|\b(?:cp|mv)\b[^\n|;]{0,120}?)\s*\/etc\/ld\.so\.preload\b/i,
        why: 'Forces a library into every process on the system. A common rootkit technique.' },
      { id: 'ld-preload-env', sev: 'medium', mitre: 'T1574.006', tactic: 'Defense evasion', title: 'LD_PRELOAD exported',
        re: /\bexport\s+LD_PRELOAD=|\bLD_PRELOAD=\S*\/(?:tmp|dev\/shm|var\/tmp)\//i,
        why: 'Loads a library into every following program in this shell. Used for debugging, and for hiding or hijacking.' },
      { id: 'setuid-bit', sev: 'high', mitre: 'T1548.001', tactic: 'Privilege escalation', title: 'setuid bit set',
        re: /\bchmod\s+(?:-\w+\s+)*(?:(?:u|a|ug|ugo)?\+[rwx]*s[rwx]*|0?[46][0-7]{3})\b/i,
        why: 'Makes a binary run as its owner (often root) for any user. Setting it on a shell or interpreter is a root backdoor.' },
      { id: 'setcap-priv', sev: 'medium', mitre: 'T1548', tactic: 'Privilege escalation', title: 'Powerful capability granted (setcap)',
        re: /\bsetcap\b[^\n]{0,80}?cap_(?:setuid|setgid|sys_admin|sys_ptrace|sys_module|dac_override|dac_read_search|chown)\b/i,
        why: 'Grants a binary a root-level capability without setuid. On an interpreter this is a privilege escalation path.' },
      { id: 'firewall-disable', sev: 'high', mitre: 'T1562.004', tactic: 'Defense evasion', title: 'Host firewall disabled or flushed',
        re: /\biptables\s+(?:-t\s+\w+\s+)?-F\b|\biptables\s+-P\s+INPUT\s+ACCEPT\b|\bufw\s+disable\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:--now\s+)?(?:firewalld|ufw|iptables|nftables)\b|\bnetsh(?:\.exe)?\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable)/i,
        why: 'Turns off or flushes the host firewall, opening every port.' },
      { id: 'security-agent-stop', sev: 'high', mitre: 'T1562.001', tactic: 'Defense evasion', title: 'Security agent stopped',
        re: /\b(?:systemctl\s+(?:stop|disable|mask|kill)\s+(?:--now\s+)?|service\s+)\S*(?:falcon|crowdstrike|auditd|apparmor|sentinel|carbonblack|cbagent|cylance|sophos|osquery|wazuh|ossec|clamav|clamd|mdatp|elastic-agent|sysmon|qualys|tanium)\S*(?:\s+stop\b)?|\bsetenforce\s+0\b/i,
        why: 'Stops or disables an EDR, audit or MAC service. Attackers do this before acting so nothing records it.' },
      { id: 'macos-launch-persist', sev: 'medium', mitre: 'T1543.001', tactic: 'Persistence', title: 'Launch agent / daemon loaded',
        re: /\blaunchctl\s+(?:load|bootstrap)\b[^\n]{0,200}?launch(?:agents|daemons)\//i,
        why: 'Registers a plist that macOS starts at login or boot. Installers do this; so does most macOS malware.' },
      { id: 'gatekeeper-bypass', sev: 'high', mitre: 'T1553.001', tactic: 'Defense evasion', title: 'Gatekeeper / quarantine bypassed',
        re: /\bxattr\s+(?:-[a-z]+\s+)*-[a-z]*d[a-z]*\s+com\.apple\.quarantine\b|\bxattr\s+-(?:c|cr|rc)\s|\bspctl\s+--(?:master|global)-disable\b/i,
        why: 'Removes the quarantine flag or turns Gatekeeper off, so an unsigned download runs without the macOS warning.' },
      { id: 'macos-sip-disable', sev: 'high', mitre: 'T1562.001', tactic: 'Defense evasion', title: 'System Integrity Protection disabled',
        re: /\bcsrutil\s+(?:disable|authenticated-root\s+disable)\b/i,
        why: 'Turns off SIP, which protects system files from modification even by root.' },
      { id: 'osascript-abuse', sev: 'high', mitre: 'T1059.002', tactic: 'Execution', title: 'AppleScript runs shell or asks for a password',
        re: /\bosascript\b[^\n]{0,40}?\s-e\b[\s\S]{0,300}?(?:do\s+shell\s+script|display\s+dialog[\s\S]{0,200}?(?:password|hidden\s+answer)|with\s+administrator\s+privileges)/i,
        why: 'Runs shell commands from AppleScript or shows a fake password prompt. Common in macOS stealers.' },
      { id: 'keychain-access', sev: 'high', mitre: 'T1555.001', tactic: 'Credential access', title: 'Keychain secrets read',
        re: /\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b|\bchainbreaker\b/i,
        why: 'Reads passwords or dumps the macOS keychain.' },
      { id: 'dscl-admin-create', sev: 'high', mitre: 'T1136.001', tactic: 'Persistence', title: 'macOS account created or made admin',
        re: /\bdscl\s+\.\s+-(?:create|append)\s+\/(?:users\/\S+|groups\/admin\b)|\bsysadminctl\s+-adduser\b|\bdseditgroup\b[^\n]{0,80}?-a\s+\S+[^\n]{0,40}?\badmin\b/i,
        why: 'Creates a local macOS user or adds one to the admin group.' },

      // --- Generic obfuscation artifacts (also caught pre-normalization) ---
      { id: 'b64-mega-blob', sev: 'medium', mitre: 'T1027', tactic: 'Defense evasion', title: 'Very large Base64 blob',
        re: /[A-Za-z0-9+/]{300,}={0,2}/,
        why: 'A very large encoded block. Decode it to see what runs or gets written.' },
      { id: 'caret-split', sev: 'high', mitre: 'T1027', tactic: 'Defense evasion', title: 'Caret-split command (c^u^r^l)',
        re: /\w\^\w\^\w|\^\w\^\w/,
        why: 'cmd.exe removes carets before running, so c^u^r^l reads as "curl". Splitting ordinary letters this way only serves to evade matching.' },
      { id: 'string-concat-split', sev: 'medium', mitre: 'T1027', tactic: 'Defense evasion', title: 'String built by concatenation',
        re: /["'][\s\S]{0,40}["']\s*\+\s*["']|["']\s*\+\s*["'][\s\S]{0,40}["']/,
        why: 'Builds a command from glued string fragments. The parts only mean something joined.' },
      { id: 'ps-backtick-split', sev: 'medium', mitre: 'T1027', tactic: 'Defense evasion', title: 'Backtick-escaped PowerShell',
        re: /`\w[\s\S]{0,4}`/,
        why: 'PowerShell ignores backticks inside names (In`voke-Ex`pression), which splits recognizable words.' },
    ];


    // Load settings and the TLD list together. TLDs must be in place before
    // any pending context-menu analysis runs (UI-2): the 23-entry fallback
    // drops every IOC on a newer TLD. The import is a local file, so it is fast.
    await Promise.all([
      step('load TLDs', () => this.loadTlds()),
      step('load settings', () => this.loadSettings()),
      step('load snippets', () => this.loadSnippets()),
      step('load custom OSINT sources', () => this.loadCustomOsintSources()),
      step('load Ask AI config', () => this.loadAskAiConfig().then(cfg => this.applyAskAiConfigToUI(cfg)))
    ]);

    await step('render snippets', () => this.displaySnippets());
    await step('render custom OSINT sources', () => this.displayCustomOsintSources());

    // Check for pending actions from context menu or background
    await step('pending analysis', () => this.checkPendingAnalysis());

    // Handle any legacy pending actions
    await step('legacy pending action', () => chrome.storage.local.get(['pendingAction', 'pendingText'], (result) => {
      if (result.pendingAction && result.pendingText) {
        this.handlePendingAction(result.pendingAction, result.pendingText);
        chrome.storage.local.remove(['pendingAction', 'pendingText']);
      }
    }));

    // Notes feature removed; drop orphaned data once.
    await step('notes cleanup', () => chrome.storage.local.get(['investigationNotes'], (res) => {
      if (res.investigationNotes !== undefined) chrome.storage.local.remove(['investigationNotes']);
    }));
  }

  async loadTlds() {
    // Return immediately if already loaded
    if (this.tlds && this.tlds.size > 100) return;

    try {
      const { validTlds } = await import('./tlds.js');
      this.tlds = validTlds;
    } catch (error) {
      console.error('Failed to load TLDs:', error);
      // Fallback to a small, common set if loading fails
      this.tlds = new Set(['com', 'net', 'org', 'edu', 'gov', 'mil', 'io', 'co', 'uk', 'de', 'jp', 'fr', 'au', 'ru', 'ch', 'it', 'nl', 'ca', 'cn', 'br', 'us', 'info', 'biz']);
    }
  }

  async checkPendingAnalysis() {
    try {
      const response = await chrome.runtime.sendMessage({ action: 'getPendingAnalysis' });
      if (response && response.text) {
        document.getElementById('iocInput').value = response.text;
        this.switchTab('ioc');
        if (this.autoAnalyze) {
          this.analyzeIOCs();
        }
      }
    } catch (err) {
      console.log('No pending analysis or error:', err);
    }
  }

  handlePendingAction(action, text) {
    switch (action) {
      case 'extract-iocs':
        this.extractIOCsFromText(text);
        break;
      default:
        console.log('Unknown pending action:', action);
    }
  }

  extractIOCsFromText(text) {
    // Context-menu text never passes through analyzeIOCs; refang it here.
    const iocs = this.extractIOCs(this.fangText(text));
    const iocText = iocs.map(ioc => ioc.value).join('\n');

    // Just display the IOCs, no automatic copy
    document.getElementById('iocInput').value = iocText;
    this.switchTab('ioc');
    this.analyzeIOCs();
    this.showNotification('IOCs extracted and displayed', 'success');
  }

  normalizeEnrichType(category) {
    const c = String(category || '').toLowerCase();
    if (c === 'ip' || c === 'ipv4' || c === 'ipv6') return 'ip';
    if (c === 'domain') return 'domain';
    if (['hash', 'md5', 'sha1', 'sha256', 'sha512'].includes(c)) return 'hash';
    if (c === 'url') return 'url';
    return null;
  }

  splitEnrichmentCap(values, cap = AUTO_ENRICH_CAP) {
    const list = [...new Set(values.filter(Boolean))];
    return { queued: list.slice(0, cap), remainder: list.slice(cap) };
  }

  groupEnrichableByType(iocs) {
    const groups = {};
    // Low-priority IOCs (allowlist, Internal, Reserved, Vendor, Cloud; CDN
    // when opted in) never go to auto/bulk enrichment.
    for (const ioc of this._allowlistFilter(iocs || [])) {
      const type = this.normalizeEnrichType(ioc.category);
      if (!type) continue;
      // Providers only take web URLs; tcp://, smb://, s3:// ... stay manual.
      if (type === 'url' && !/^https?:\/\//i.test(String(ioc.value || ''))) continue;
      (groups[type] = groups[type] || []).push(ioc.value);
    }
    return groups;
  }

  _disableAutoEnrich(message) {
    this.autoEnrich = false;
    const t = document.getElementById('autoEnrichToggle');
    if (t) t.checked = false;
    this.saveSettings();
    if (message) this.showNotification(message, 'error');
  }

  async _autoEnrichResults(iocs) {
    if (this._dataConsentSupported && globalThis.SocDataConsent && !(await globalThis.SocDataConsent.isGranted())) {
      this._disableAutoEnrich('Auto-enrich is off: the Firefox data permission was not granted. Turn it on again to grant it.');
      return;
    }
    const groups = this.groupEnrichableByType(iocs);
    this._enrichmentRemainder = {};
    Object.entries(groups).forEach(([type, all]) => {
      // Auto-analyze re-runs on every pause in typing, on paste and on the
      // Analyze button; only look up what is not already enriched or queued.
      const values = all.filter((v) => !this.enrichmentByIoc.has(v) && !this._enrichInFlight.has(`${type}:${v}`));
      const { queued, remainder } = this.splitEnrichmentCap(values, AUTO_ENRICH_CAP);
      if (remainder.length) this._enrichmentRemainder[type] = remainder;
      // Mark as in flight now: _batchEnrich awaits consent before sending.
      queued.forEach((v) => this._enrichInFlight.add(`${type}:${v}`));
      if (queued.length) this._batchEnrich(type, queued);
    });
    this._refreshEnrichRemainingItem();
  }

  _recordEnrichment(type, value, res) {
    this.enrichmentByIoc.set(value, { type, result: res });
    this._updateRowEnrichmentStatus(value);
  }

  _updateRowEnrichmentStatus(value) {
    // Rows may display a defanged value; compare fanged so enrichment lands.
    const item = Array.from(document.querySelectorAll('.ioc-item'))
      .find((el) => this.fangText(el.dataset.value) === value);
    if (!item) return;
    const cell = item.querySelector('.row-status-cell');
    if (!cell) return;
    const stored = this.enrichmentByIoc.get(value);
    cell.innerHTML = stored ? this._renderRowStatusCellInner(stored) : '';
  }

  _enrichRemaining() {
    const groups = this._enrichmentRemainder || {};
    this._enrichmentRemainder = {};
    Object.entries(groups).forEach(([type, values]) => {
      if (values && values.length) this._batchEnrich(type, values);
    });
    this._refreshEnrichRemainingItem();
  }

  _refreshEnrichRemainingItem() {
    const item = document.getElementById('enrichRemainingItem');
    if (!item) return;
    const total = Object.values(this._enrichmentRemainder || {})
      .reduce((n, values) => n + (values ? values.length : 0), 0);
    item.hidden = total === 0;
    item.textContent = `Enrich remaining (${total})`;
  }

  // Attributed evidence (features/evidence.js): what each provider reported,
  // in its own terms. The toolkit adds no verdict or score of its own.
  _evidenceFacts(result) {
    const E = globalThis.SocEvidence;
    return E ? E.factsFor(result) : [];
  }

  _evidenceLine(result, opts) {
    const E = globalThis.SocEvidence;
    return E ? E.factsLine(result, opts) : 'no data';
  }

  _renderRowStatusCellInner(stored) {
    const line = this._evidenceLine(stored.result, { max: 3 });
    const full = this._evidenceLine(stored.result, { includeFailures: true });
    return `<button class="row-status-chip evidence" title="${this.escapeHtml(`Reported by source: ${full}. Click for details.`)}">${this.escapeHtml(line)}</button>`;
  }

  _renderRowEnrichmentSummary(stored) {
    const sources = Array.isArray(stored.result?.sources) ? stored.result.sources : [];
    const E = globalThis.SocEvidence;
    const cards = sources.map((s) => {
      const fact = E && s && typeof s === 'object' ? E.sourceFact(s).fact : '';
      const facts = s.data ? Object.entries(s.data)
        .filter(([, v]) => v !== null && v !== undefined && v !== '')
        .slice(0, 3)
        .map(([k, v]) => {
          const display = typeof v === 'object' ? JSON.stringify(v) : String(v);
          return `<span class="summary-line"><b>${this.escapeHtml(k)}:</b> ${this.escapeHtml(display.slice(0, 60))}<button class="summary-copy-btn" data-copy="${this.escapeHtml(display)}" title="Copy value" aria-label="Copy ${this.escapeHtml(k)}"><i class="fa-solid fa-copy" aria-hidden="true"></i></button></span>`;
        }).join('') : '';
      const name = this.escapeHtml(s.displayName || s.provider || 'Unknown');
      const status = this.escapeHtml(s.status || 'error');
      return `<div class="summary-source"><span class="summary-source-name">${name} <span class="summary-source-status ${status}">${status}</span></span>${fact ? `<span class="summary-line summary-fact">${this.escapeHtml(fact)}</span>` : ''}${facts}</div>`;
    }).join('');
    return `${cards}<button class="row-details-btn">Details</button>`;
  }

  _toggleRowSummary(item) {
    if (!item) return;
    const stored = this.enrichmentByIoc.get(this.fangText(item.dataset.value));
    const summary = item.querySelector('.row-enrichment-summary');
    if (!summary) return;
    if (!summary.hidden) {
      summary.hidden = true;
      return;
    }
    if (!stored) return;
    summary.innerHTML = this._renderRowEnrichmentSummary(stored);
    summary.hidden = false;
  }

  // Helper for batch enrichment with a single tracking notification
  async _batchEnrich(type, values) {
    if (!values.length) return;
    const ok = await this._ensureConsent('enrichment');
    if (!ok) {
      values.forEach((v) => this._enrichInFlight.delete(`${type}:${v}`));
      return;
    }
    
    const total = values.length;
    let completed = 0;
    let failed = 0;
    
    // Create a persistent progress notification
    const note = document.createElement('div');
    note.className = 'notification info persistent';
    document.body.appendChild(note);
    
    const updateProgress = () => {
      note.textContent = `Enriching ${type}s: ${completed}/${total}...`;
    };
    
    updateProgress();

    // Use a delay between requests to respect rate limits
    const delay = type === 'url' ? 800 : 600;

    // Every request settles (callback, lastError or a synchronous throw from
    // a disconnected worker) and the progress toast is removed in finally, so
    // it can never stay on screen forever (UI-14).
    const pending = [];
    try {
      for (let i = 0; i < values.length; i++) {
        const val = values[i];
        const flightKey = `${type}:${val}`;
        this._enrichInFlight.add(flightKey);
        await new Promise(resolve => setTimeout(resolve, i === 0 ? 0 : delay));
        pending.push(new Promise((settle) => {
          const handle = (res) => {
            this._enrichInFlight.delete(flightKey);
            try {
              completed++;
              if (!res || res.status === 'error') {
                failed++;
              } else {
                if (res.nodes || res.edges) {
                  let nodeId = null;
                  if (this.graphNodes) {
                    this.graphNodes.forEach((n) => { if (this.getNodeValue(n) === val) nodeId = n.id; });
                  }
                  if (nodeId) this.applyAgentResultToGraph(res, nodeId, val);
                }
                this._recordEnrichment(type, val, res);
                // Single-IOC batch runs are effectively a manual enrichment — show the
                // detail panel so the source data isn't only visible in the graph.
                if (total === 1) this.showEnrichmentPanel(res);
              }
              if (completed < total) updateProgress();
            } catch (e) {
              console.error('Enrichment result handling failed:', e);
            } finally {
              settle();
            }
          };
          try {
            chrome.runtime.sendMessage({ action: 'agentEnrich', iocType: type, ioc: val }, (res) => {
              const err = chrome.runtime.lastError;
              handle(err ? null : res);
            });
          } catch (e) {
            console.warn('agentEnrich could not be sent:', e);
            handle(null);
          }
        }));
      }
      await Promise.all(pending);
    } finally {
      note.remove();
    }
    this.showNotification(`Enriched ${total - failed}/${total} ${type}s`, failed > 0 ? 'info' : 'success');
    this._refreshEnrichRemainingItem();
  }

  // === First-use consent gates (privacy disclosure, store-readiness item 7) ===
  // Both "enrichment" (provider API calls) and "askAi" (clipboard -> third-party
  // LLM) send user data off-device. We prompt the first time and persist consent
  // in chrome.storage.local under `socConsent`. Users can revoke from Settings.

  _readConsent() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get(['socConsent'], (res) => {
          const c = res && res.socConsent;
          if (!c || typeof c !== 'object') return resolve({ enrichment: false, askAi: false });
          resolve({
            enrichment: c.enrichment === true,
            askAi: c.askAi === true
          });
        });
      } catch (e) {
        resolve({ enrichment: false, askAi: false });
      }
    });
  }

  _writeConsent(partial) {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get(['socConsent'], (res) => {
          const cur = (res && typeof res.socConsent === 'object' && res.socConsent) || {};
          const next = Object.assign({}, cur, partial || {});
          chrome.storage.local.set({ socConsent: next }, () => {
            const err = chrome.runtime.lastError;
            if (err) console.warn('Failed to save consent:', err.message || err);
            resolve(!err);
          });
        });
      } catch (e) {
        resolve(false);
      }
    });
  }

  async _ensureConsent(kind) {
    if (kind !== 'enrichment' && kind !== 'askAi') return true;
    const cur = await this._readConsent();
    if (cur[kind]) return true;
    const ok = await this._showConsentModal(kind);
    if (ok) await this._writeConsent({ [kind]: true });
    return ok;
  }

  _showConsentModal(kind) {
    return new Promise((resolve) => {
      const modal = document.getElementById('consentModal');
      const title = document.getElementById('consentModalTitle');
      const body = document.getElementById('consentModalBody');
      const allow = document.getElementById('consentAllowBtn');
      const deny = document.getElementById('consentDenyBtn');
      const close = document.getElementById('consentCloseBtn');
      if (!modal || !title || !body || !allow || !deny) { resolve(false); return; }
      if (kind === 'askAi') {
        title.textContent = 'Send IOC triage prompt to a third-party AI chat?';
        body.innerHTML = [
          '<p>Ask AI will:</p>',
          '<ol>',
          '<li>Generate a markdown prompt containing every IOC currently shown (IPs, domains, URLs, hashes, CVEs, MITRE techniques, emails, etc.) plus any alert text you pasted.</li>',
          '<li>Copy that prompt to your clipboard.</li>',
          '<li>Open the AI chat target you configured in Settings (Claude, ChatGPT, Gemini, Copilot, Perplexity, Mistral, or any custom HTTPS URL).</li>',
          '</ol>',
          '<p>Nothing is sent by the extension itself &mdash; you paste the prompt yourself &mdash; but the IOC content will be visible to the third-party service you have chosen.</p>'
        ].join('');
      } else {
        title.textContent = 'Enrich IOCs using third-party services?';
        body.innerHTML = [
          '<p>Enrichment will send the selected IOC to the third-party providers enabled in Settings (e.g. VirusTotal, AbuseIPDB, ipinfo, urlscan, MalwareBazaar). Each enabled provider returns data that the extension renders into the popup graph.</p>',
          '<p>No API keys are uploaded &mdash; they are configured locally and used only in your browser to call those services.</p>',
          '<p>You can disable specific providers in Settings &gt; Enrichment Providers.</p>'
        ].join('');
      }
      // Focus returns to whatever opened the dialog (UI-4).
      const previousFocus = document.activeElement;
      const focusables = [close, deny, allow].filter(Boolean);
      const cleanup = (decision) => {
        try { modal.style.display = 'none'; } catch (e) {}
        try { allow.removeEventListener('click', allowHandler); } catch (e) {}
        try { deny.removeEventListener('click', denyHandler); } catch (e) {}
        try { close && close.removeEventListener('click', denyHandler); } catch (e) {}
        document.removeEventListener('keydown', keyHandler, true);
        try { if (previousFocus && typeof previousFocus.focus === 'function') previousFocus.focus(); } catch (e) {}
        resolve(decision);
      };
      const allowHandler = () => cleanup(true);
      const denyHandler = () => cleanup(false);
      const keyHandler = (ev) => {
        // Capture phase + stopPropagation: while the dialog is open no global
        // shortcut (Escape-clear, Ctrl+Enter, Alt+digit) may act behind it.
        if (ev.key === 'Escape') {
          ev.preventDefault(); ev.stopPropagation(); cleanup(false);
        } else if (ev.key === 'Enter' || ev.key === ' ') {
          // Only the focused button acts. Enter on Cancel (or anywhere else)
          // must never grant consent (UI-4).
          ev.preventDefault(); ev.stopPropagation();
          const active = document.activeElement;
          if (active === allow) cleanup(true);
          else if (active === deny || active === close) cleanup(false);
        } else if (ev.key === 'Tab') {
          // Focus trap: cycle through the dialog's own buttons.
          ev.preventDefault(); ev.stopPropagation();
          const i = focusables.indexOf(document.activeElement);
          const n = focusables.length;
          const next = ev.shiftKey ? (i <= 0 ? n - 1 : i - 1) : (i < 0 || i >= n - 1 ? 0 : i + 1);
          try { focusables[next].focus(); } catch (e) {}
        } else {
          ev.stopPropagation();
        }
      };
      allow.addEventListener('click', allowHandler);
      deny.addEventListener('click', denyHandler);
      if (close) close.addEventListener('click', denyHandler);
      document.addEventListener('keydown', keyHandler, true);
      modal.style.display = 'flex';
      // Safer default: Cancel has focus, so a stray Enter declines.
      try { deny.focus(); } catch (e) {}
    });
  }

  resetConsent() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.remove(['socConsent'], () => {
          if (typeof this._refreshConsentStatus === 'function') this._refreshConsentStatus();
          this.showNotification('Consent prompts reset', 'success');
          resolve(true);
        });
      } catch (e) {
        resolve(false);
      }
    });
  }

  _refreshConsentStatus() {
    return this._readConsent().then((c) => {
      const enrichEl = document.getElementById('consentStatusEnrichment');
      const aiEl = document.getElementById('consentStatusAskAi');
      const fmt = (granted) => granted ? 'granted' : 'not yet granted (will be requested on first use)';
      if (enrichEl) enrichEl.textContent = fmt(c.enrichment);
      if (aiEl) aiEl.textContent = fmt(c.askAi);
    });
  }

  setupEventListeners() {
    // Tab switching

    document.querySelectorAll('.tab-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        this.switchTab(btn.dataset.tab);
        if (btn.dataset.tab === 'settings') this._refreshConsentStatus();
      });
      // Roving tabindex (UI-13): arrows move between tabs.
      btn.addEventListener('keydown', (e) => this._onTabKeydown(e, btn));
    });

    // Privacy & Consent — reset prompts
    document.getElementById('resetConsentBtn')?.addEventListener('click', () => this.resetConsent());
    this._setupPrivacyControls();
    this._setupAskAiRedaction(); // f-redact
    this._setupCases(); // f-cases

    // IOC Analysis buttons
    const el = (id) => document.getElementById(id);
    el('analyzeBtn')?.addEventListener('click', () => this.analyzeIOCs());
    el('clearBtn')?.addEventListener('click', () => this.clearIOCs());
    el('pasteBtn')?.addEventListener('click', () => this.pasteFromClipboard());
    el('defangBtn')?.addEventListener('click', () => this.defangIOCsInInput());
    el('fangBtn')?.addEventListener('click', () => this.fangIOCsInInput());
    el('dedupeBtn')?.addEventListener('click', () => this.deduplicateIOCs());
    el('sortBtn')?.addEventListener('click', () => this.sortIOCs());

    // Auto-analysis on input
    const iocInput = document.getElementById('iocInput');
    const autoAnalyzeToggle = document.getElementById('autoAnalyzeToggle');

    if (autoAnalyzeToggle) {
      autoAnalyzeToggle.checked = this.autoAnalyze;
      autoAnalyzeToggle.addEventListener('change', (e) => {
        this.autoAnalyze = e.target.checked;
        this.saveSettings();
      });
    }

    const autoEnrichToggle = document.getElementById('autoEnrichToggle');
    if (autoEnrichToggle) {
      autoEnrichToggle.checked = this.autoEnrich;
      autoEnrichToggle.addEventListener('change', (e) => {
        this.autoEnrich = e.target.checked;
        this.saveSettings();
        // Firefox 140+: auto-enrich needs the optional "websiteContent" data
        // permission. request() must run synchronously in this handler.
        if (e.target.checked && this._dataConsentSupported && globalThis.SocDataConsent) {
          const target = e.target;
          globalThis.SocDataConsent.request().then((granted) => {
            if (granted) return;
            this._disableAutoEnrich('Auto-enrich needs Firefox permission to send indicators to enrichment services.');
            target.checked = false;
          });
        }
      });
    }

    // Initialize graph toggle
    const enableGraphToggle = document.getElementById('enableGraphToggle');
    if (enableGraphToggle) {
      enableGraphToggle.checked = this.enableGraph;
    }



    // Snippet editor buttons (save/cancel)
    const saveBtn = document.getElementById('snippetSaveBtn');
    const cancelBtn = document.getElementById('snippetCancelBtn');
    if (saveBtn) saveBtn.addEventListener('click', () => this.saveSnippetFromEditor());
    if (cancelBtn) cancelBtn.addEventListener('click', () => this.closeSnippetEditor());

    if (iocInput) {
      iocInput.addEventListener('input', () => {
        // Debounced save to storage (skipped when "Remember input" is off)
        this.debounce('saveIOCInput', () => {
          this._persistAnalysis({ savedIOCInput: iocInput.value });
        }, 1000);

        // Auto-analysis (debounced)
        if (this.autoAnalyze) {
          this.debounce('autoAnalyze', () => {
            if (iocInput.value.trim()) {
              this.analyzeIOCs();
            } else {
              this.clearIOCs();
            }
          }, 500);
        }
      });
    }

    // Snippet functionality
    el('snippetSearch')?.addEventListener('input', (e) => this.searchSnippets(e.target.value));
    el('addSnippetBtn')?.addEventListener('click', () => this.addSnippet());
    // Note: importBtn/exportBtn are wired by the preset controls in the
    // DOMContentLoaded block (exportSnippetsPreset/importSnippetsPreset), which
    // support format + merge options. Do not add duplicate listeners here or the
    // buttons fire twice (double download / double file picker).

    // File Hash functionality
    el('selectFileBtn')?.addEventListener('click', () => this.selectFile());
    el('hashFileBtn')?.addEventListener('click', () => this.hashSelectedFile());
    el('copyFileHashBtn')?.addEventListener('click', () => this.copyFileHashes());
    el('fileHashInput')?.addEventListener('change', (e) => this.handleFileSelection(e));
    this._fenrichWireProviderToggles();

    // Tools tab
    el('transformRunBtn')?.addEventListener('click', () => this.runTextTool());
    el('transformCopyBtn')?.addEventListener('click', () => this.copyTransformOutput());
    el('transformReuseBtn')?.addEventListener('click', () => this.useTransformOutputAsInput());
    // Regex re-runs live on input; there is no Run button.
    el('regexPatternInput')?.addEventListener('input', () => this._queueRegexTool());
    el('regexFlagsInput')?.addEventListener('input', () => this._queueRegexTool());
    el('regexTextInput')?.addEventListener('input', () => this._queueRegexTool());
    el('regexPresetSelect')?.addEventListener('change', (e) => this.applyRegexPreset(e.target.value));
    el('urlUnfurlBtn')?.addEventListener('click', () => this.renderUrlUnfurl());
    el('urlExtractBtn')?.addEventListener('click', () => this.renderExtractedUrls());
    el('cmdLineAnalyzeBtn')?.addEventListener('click', () => this.runCommandLineTool());
    el('cmdLineOfferBtn')?.addEventListener('click', () => this._jumpToCommandLineAnalyzer());

    // Tool cards: persist collapse/expand (details toggle) and wire resize grips
    for (const id of this.TOOL_CARD_IDS) {
      document.getElementById(`toolCard_${id}`)?.addEventListener('toggle', () => this._onToolCardToggle(id));
      this._setupToolCardResize(id);
    }

    // Header controls
    el('floatBtn')?.addEventListener('click', () => this.toggleFloat());
    el('sidePanelBtn')?.addEventListener('click', () => this._openSidePanel());
    el('closeBtn')?.addEventListener('click', () => this.closeWindow());
    this._setupResizeGrip();

    // Keyboard shortcuts
    document.addEventListener('keydown', (e) => {
      // Ctrl/Cmd+Enter acts on the focused field only (UI-9).
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') this._handleCtrlEnter(e);
      // A modal, menu or editor that handled Escape marks it defaultPrevented
      // (UI-5); only an unclaimed Escape reaches the clear / close path.
      if (e.key === 'Escape' && !e.defaultPrevented) this.handleEscapeKey();
      // Show keyboard shortcuts with ?
      if (e.key === '?' && !e.target.matches?.('input, textarea')) {
        e.preventDefault();
        this.showKeyboardShortcuts();
      }
      // Quick navigation with numbers
      if (e.altKey && !e.target.matches?.('input, textarea')) {
        // e.code, not e.key: on macOS Option+1 yields '¡' (UI-13).
        const digit = this._altDigit(e);
        const tab = { 1: 'ioc', 2: 'tools', 3: 'snippets', 4: 'settings' }[digit];
        if (tab) { e.preventDefault(); this.switchTab(tab); }
      }
    });

    // Quick copy buttons
    el('copyAllIPs')?.addEventListener('click', () => this.copyIOCsByType('ip'));
    el('copyAllDomains')?.addEventListener('click', () => this.copyIOCsByType('domain'));
    el('copyAllHashes')?.addEventListener('click', () => this.copyIOCsByType('hash'));
    el('copyAllURLs')?.addEventListener('click', () => this.copyIOCsByType('url'));
    el('copyAllCVEs')?.addEventListener('click', () => this.copyIOCsByType('cve'));
    el('copyAllMITRE')?.addEventListener('click', () => this.copyIOCsByType('mitre'));
    el('copyAllCrypto')?.addEventListener('click', () => this.copyIOCsByType('crypto'));
    el('copyAllMACs')?.addEventListener('click', () => this.copyIOCsByType('mac'));

    // Keyboard shortcuts modal
    el('showKeyboardShortcuts')?.addEventListener('click', () => this.showKeyboardShortcuts());
    el('closeKeyboardShortcuts')?.addEventListener('click', () => this.hideKeyboardShortcuts());

    // Storage management
    el('clearOldDataBtn')?.addEventListener('click', () => {
      const days = parseInt(document.getElementById('clearOldDataDays')?.value || '30', 10);
      if (confirm(`Clear all data older than ${days} days?`)) {
        this.clearOldData(days);
      }
    });

    // Update storage indicator on settings tab switch
    // Will be called when settings tab opens

    // --- IOC Results Panel controls ---
    el('copyAllBtn')?.addEventListener('click', () => this.copyAllIOCs());
    el('clearGraphBtn')?.addEventListener('click', () => this.clearGraph());
    el('graphCollapseBtn')?.addEventListener('click', () => this._toggleGraphCollapsed());
    el('expandAllLinksBtn')?.addEventListener('click', () => this._toggleAllOsintLinks());
    el('askAiBtn')?.addEventListener('click', () => this.askAi());

    el('enrichRemainingItem')?.addEventListener('click', () => this._enrichRemaining());
    this._allowlistSetup();

    el('enrichmentPanelCloseBtn')?.addEventListener('click', () => {
      const panel = document.getElementById('enrichmentDetailPanel');
      if (panel) panel.style.display = 'none';
    });

    document.querySelectorAll('#exportMenu .dropdown-item').forEach(item => {
      item.addEventListener('click', (e) => {
        const format = e.target.getAttribute('data-export');
        this.exportIOCs(format);
      });
    });
    this._fexportInit(); // f-export: per-format defang checkboxes

    document.querySelectorAll('#filterMenu .dropdown-item[data-filter]').forEach(item => {
      item.addEventListener('click', (e) => {
        const filter = e.target.getAttribute('data-filter');
        this.filterIOCs(filter);
      });
    });

    el('iocSearchInput')?.addEventListener('input', (e) => {
      this.iocSearchQuery = e.target.value.trim();
      this.applyIOCFilter();
    });

    el('selectAllIOCs')?.addEventListener('change', (e) => {
      const checked = e.target.checked;
      document.querySelectorAll('.ioc-item input[type="checkbox"]').forEach(cb => {
        cb.checked = checked;
      });
    });

    // Bulk action buttons (footer)
    const copySel = el('copySelectedBtn');
    const exportSel = el('exportSelectedBtn');
    const openVTSel = el('openVTSelectedBtn');
    if (copySel) copySel.addEventListener('click', () => this.handleBulkAction('copy'));
    const copySelMd = el('copySelectedMdBtn');
    if (copySelMd) copySelMd.addEventListener('click', () => this.handleBulkAction('copy-md'));
    if (exportSel) exportSel.addEventListener('click', () => this.handleBulkAction('export'));
    if (openVTSel) openVTSel.addEventListener('click', () => this.handleBulkAction('osint'));

    // Bulk link preference save button
    const saveBulkBtn = el('saveBulkLinkPref');
    if (saveBulkBtn) saveBulkBtn.addEventListener('click', () => {
      const sel = document.getElementById('bulkLinkPreference');
      if (!sel) return;
      const val = sel.value;
      // persist into socSettings
      chrome.storage.local.get(['socSettings'], (res) => {
        const s = res.socSettings || {};
        s.bulkLinkPreference = val;
        this._storageSet({ socSettings: s }, 'Failed to save the link preference').then((ok) => {
          if (ok) this.showNotification('Bulk link preference saved', 'success');
        });
      });
    });

    // Settings tab functionality
    el('addOsintBtn')?.addEventListener('click', () => this.addCustomOsintSource());
    el('osintSaveBtn')?.addEventListener('click', () => this.saveCustomOsintSource());
    el('osintCancelBtn')?.addEventListener('click', () => this.closeOsintEditor());
    el('osintAddRecommendedBtn')?.addEventListener('click', () => this.addRecommendedOsintSources()); // f-osint
    el('enableGraphToggle')?.addEventListener('change', (e) => {
      this.enableGraph = e.target.checked;
      this.saveSettings();
      this.updateGraphVisibility();
    });

    // Theme selector
    el('themeSelect')?.addEventListener('change', (e) => {
      this.currentTheme = e.target.value;
      this.applyTheme(this.currentTheme);
      this.saveSettings();
    });

    // Window & Layout: OSINT link background preference
    el('osintLinksBackgroundToggle')?.addEventListener('change', (e) => {
      this.osintLinksBackground = e.target.checked;
      this.saveSettings();
    });

    // Window & Layout: toolbar click opens the side panel instead of the popup
    el('actionOpensPanelToggle')?.addEventListener('change', (e) => {
      this.actionOpensPanel = e.target.checked;
      // Fire-and-forget: panel behavior is browser-side runtime state.
      chrome.sidePanel?.setPanelBehavior({ openPanelOnActionClick: e.target.checked }).catch(() => {});
      this.saveSettings();
    });

    // Window & Layout: navigation layout radios
    el('navLayoutTabs')?.addEventListener('change', (e) => {
      if (!e.target.checked) return;
      this.navLayout = 'tabs';
      this.applyWindowLayout();
      this.saveSettings();
    });
    el('navLayoutSidebar')?.addEventListener('change', (e) => {
      if (!e.target.checked) return;
      this.navLayout = 'sidebar';
      this.applyWindowLayout();
      this.saveSettings();
    });

    // CyberChef URL input
    el('cyberchefUrl')?.addEventListener('change', (e) => {
      const url = e.target.value.trim() || 'https://gchq.github.io/CyberChef';
      this._storageSet({ cyberchefUrl: url }, 'Failed to save the CyberChef URL').then((ok) => {
        if (ok) this.showNotification('CyberChef URL saved', 'success');
      });
    });

    // Ask AI settings: preset dropdown, URL, prompt template, reset
    const askAiPreset = el('askAiPreset');
    const askAiTargetUrl = el('askAiTargetUrl');
    const askAiPromptTemplate = el('askAiPromptTemplate');
    const askAiResetBtn = el('askAiResetBtn');
    askAiPreset?.addEventListener('change', async (e) => {
      const v = e.target.value;
      if (v === 'Custom…') {
        if (askAiTargetUrl) askAiTargetUrl.focus();
        return;
      }
      const match = askAiPresets.find(p => p.label === v);
      if (match && askAiTargetUrl) {
        askAiTargetUrl.value = match.url;
        await this.saveAskAiConfig({ targetUrl: match.url, promptTemplate: askAiPromptTemplate ? askAiPromptTemplate.value : '' });
        this.showNotification('Ask AI target saved', 'success');
      }
    });
    askAiTargetUrl?.addEventListener('change', async (e) => {
      const targetUrl = e.target.value.trim();
      const ok = await this.saveAskAiConfig({ targetUrl, promptTemplate: askAiPromptTemplate ? askAiPromptTemplate.value : '' });
      if (!ok) {
        const cfg = await this.loadAskAiConfig();
        e.target.value = cfg.targetUrl; // restore on rejection
      } else {
        this.showNotification('Ask AI target saved', 'success');
        if (askAiPreset) askAiPreset.value = resolveAskAiPreset(targetUrl);
      }
    });
    askAiPromptTemplate?.addEventListener('change', async (e) => {
      const ok = await this.saveAskAiConfig({ targetUrl: askAiTargetUrl ? askAiTargetUrl.value.trim() : '', promptTemplate: e.target.value });
      if (ok) this.showNotification('Ask AI prompt template saved', 'success');
    });
    askAiResetBtn?.addEventListener('click', async () => {
      const ok = await this.saveAskAiConfig({ targetUrl: askAiTargetUrl ? askAiTargetUrl.value.trim() : '', promptTemplate: '' });
      if (ok) {
        if (askAiPromptTemplate) askAiPromptTemplate.value = '';
        this.showNotification('Prompt template reset to default', 'success');
      }
    });

    // VirusTotal API key input
    el('virustotalApiKey')?.addEventListener('change', (e) => {
      const key = e.target.value.trim();
      chrome.storage.local.set({ virustotalApiKey: key });
      this.showNotification('VirusTotal API key saved', 'success');
    });

    // VirusTotal show/hide and clear buttons
    el('vtToggleShow')?.addEventListener('click', (e) => {
      const input = document.getElementById('virustotalApiKey');
      if (!input) return;
      if (input.type === 'password') {
        input.type = 'text';
        e.target.textContent = 'Hide';
      } else {
        input.type = 'password';
        e.target.textContent = 'Show';
      }
    });

    // Auto-save VirusTotal key on input (debounced) and allow manual Save
    el('virustotalApiKey')?.addEventListener('input', (e) => {
      const target = e.target;
      this.debounce('saveVTKey', () => {
        const key = (target && target.value) ? target.value.trim() : '';
        chrome.storage.local.set({ virustotalApiKey: key }, () => {
          try { toolkit.showNotification('VirusTotal API key saved', 'success'); } catch (err) { }
        });
      }, 700);
    });

    el('vtSaveKey')?.addEventListener('click', () => {
      const input = document.getElementById('virustotalApiKey');
      const key = input ? input.value.trim() : '';
      chrome.storage.local.set({ virustotalApiKey: key }, () => {
        try { toolkit.showNotification('VirusTotal API key saved', 'success'); } catch (err) { }
      });
    });

    el('vtClearKey')?.addEventListener('click', (e) => {
      const input = document.getElementById('virustotalApiKey');
      if (input) input.value = '';
      chrome.storage.local.remove(['virustotalApiKey']);
      toolkit.showNotification('VirusTotal API key cleared', 'success');
    });

    const ipEnrichmentApiInputs = [
      { id: 'ipinfoApiKey', storageKey: 'ipinfoApiKey', label: 'ipinfo token' },
      { id: 'abuseipdbApiKey', storageKey: 'abuseipdbApiKey', label: 'AbuseIPDB key' },
      { id: 'urlscanApiKey', storageKey: 'urlscanApiKey', label: 'urlscan.io key' },
      { id: 'abusechApiKey', storageKey: 'abusechApiKey', label: 'abuse.ch Auth-Key' },
      { id: 'scamalyticsUsername', storageKey: 'scamalyticsUsername', label: 'Scamalytics username' },
      { id: 'scamalyticsApiKey', storageKey: 'scamalyticsApiKey', label: 'Scamalytics key' }
    ];
    ipEnrichmentApiInputs.forEach((entry) => {
      const input = document.getElementById(entry.id);
      if (input) {
        input.addEventListener('change', (e) => {
          const val = (e.target?.value || '').trim();
          const payload = {};
          payload[entry.storageKey] = val;
          chrome.storage.local.set(payload, () => {
            this.showNotification(`${entry.label} saved`, 'success');
          });
        });
      }
    });

    el('scamalyticsNode')?.addEventListener('change', (e) => {
      chrome.storage.local.set({ scamalyticsNode: e.target.value === 'api12' ? 'api12' : 'api11' });
    });

    // Clear PDNS / ASN cache button
    el('clearPdnsAsnCacheBtn')?.addEventListener('click', async () => {
      try {
        const all = await new Promise(resolve => chrome.storage.local.get(null, resolve));
        const keys = Object.keys(all || {});
        const toRemove = keys.filter(k => k.startsWith('pdns_cache_') || k.startsWith('asn_cache_'));
        if (toRemove.length === 0) {
          toolkit.showNotification('Cache Clear', 'No PDNS/ASN cache entries found');
          return;
        }
        await new Promise(resolve => chrome.storage.local.remove(toRemove, resolve));
        toolkit.showNotification('Cache Cleared', `${toRemove.length} PDNS/ASN cache entries removed`);
      } catch (e) {
        console.error('Failed to clear PDNS/ASN cache', e);
        toolkit.showNotification('Cache Clear Error', 'Failed to clear cache');
      }
    });

    // View PDNS / ASN cache button -> opens modal and lists entries
    el('viewPdnsAsnCacheBtn')?.addEventListener('click', async () => {
      await toolkit.loadAndShowPdnsAsnCache();
    });

    // Modal controls
    el('pdnsCacheClose')?.addEventListener('click', () => {
      const m = document.getElementById('pdnsAsnCacheModal'); if (m) m.style.display = 'none';
    });
    el('pdnsCacheRefresh')?.addEventListener('click', async () => { await toolkit.loadAndShowPdnsAsnCache(); });
    el('pdnsCacheDeleteAll')?.addEventListener('click', async () => {
      try {
        const all = await new Promise(resolve => chrome.storage.local.get(null, resolve));
        const keys = Object.keys(all || {});
        const toRemove = keys.filter(k => k.startsWith('pdns_cache_') || k.startsWith('asn_cache_'));
        if (toRemove.length === 0) { toolkit.showNotification('Cache Delete', 'No entries to delete'); return; }
        await new Promise(resolve => chrome.storage.local.remove(toRemove, resolve));
        toolkit.showNotification('Cache Deleted', `${toRemove.length} entries removed`);
        await toolkit.loadAndShowPdnsAsnCache();
      } catch (e) {
        console.error('Failed to delete all cache', e);
        this.showNotification('Cache Delete Error', 'Failed to delete cache');
      }
    });

    // Backdrop click closes modal
    const bd = document.getElementById('pdnsAsnCacheBackdrop');
    if (bd) bd.addEventListener('click', () => { const m = document.getElementById('pdnsAsnCacheModal'); if (m) m.style.display = 'none'; });

    el('enrichmentPanelHeader')?.addEventListener('click', () => {
      const body = document.getElementById('enrichmentPanelBody');
      const chevron = document.getElementById('enrichmentPanelChevron');
      if (body) body.classList.toggle('open');
      if (chevron) chevron.style.transform = body?.classList.contains('open') ? 'rotate(90deg)' : 'rotate(0deg)';
    });

    el('refreshEnrichmentBtn')?.addEventListener('click', (e) => {
      e.stopPropagation();
      const panel = document.getElementById('enrichmentDetailPanel');
      const lastResult = panel?._lastResult;
      if (!lastResult?.ioc || !lastResult?.iocType) return;
      chrome.runtime.sendMessage({ action: 'agentEnrich', iocType: lastResult.iocType, ioc: lastResult.ioc }, (res) => {
        void chrome.runtime.lastError;
        if (!res || res.status === 'error') {
          this.showNotification(this.buildEnrichmentErrorMessage(res), 'error');
          return;
        }
        this.showEnrichmentPanel(res);
        this.showNotification('Enrichment refreshed', 'success');
      });
    });

    el('rateLimitDetails')?.addEventListener('toggle', (e) => {
      if (!e.target.open) return;
      const container = document.getElementById('rateLimitStatusContainer');
      if (!container) return;
      container.innerHTML = '<div class="settings-hint">Loading…</div>';
      chrome.runtime.sendMessage({ action: 'getRateLimitStatus' }, (res) => {
        void chrome.runtime.lastError;
        if (!res?.status) {
          container.innerHTML = '<div class="settings-hint error">Failed to load rate limit data.</div>';
          return;
        }
        // Every value is escaped / coerced to a number before it reaches
        // innerHTML (UI-12).
        const rows = Object.entries(res.status).map(([provider, info]) => {
          info = info || {};
          const used = Number(info.used) || 0;
          const limit = Number(info.limit) || 0;
          const pct = limit > 0 ? Math.max(0, Math.min(100, Math.round((used / limit) * 100))) : 0;
          const barClass = pct >= 90 ? 'danger' : '';
          const resetMs = Number(info.resetInMs) || 0;
          const resetStr = resetMs > 0 ? `resets in ${Math.ceil(resetMs / 60000)}m` : 'reset available';
          return `<div class="rate-limit-row">
  <span class="rate-limit-provider">${this.escapeHtml(provider)}</span>
  <div class="rate-limit-bar-wrap"><div class="rate-limit-bar-fill ${barClass}" style="width:${pct}%"></div></div>
  <span class="rate-limit-used">${this.escapeHtml(`${used}/${limit}`)}</span>
  <span class="rate-limit-reset">${this.escapeHtml(resetStr)}</span>
</div>`;
        }).join('');
        container.innerHTML = rows || '<div class="settings-hint">No data.</div>';
      });
    });

    const providerIds = ['ipinfo', 'abuseipdb', 'virustotal', 'ipaddressto', 'scamalytics', 'malwarebazaar', 'crtsh', 'urlscan', 'urlhaus', 'phishtank'];
    chrome.storage.local.get(['enrichmentProviders'], (res) => {
      const saved = res.enrichmentProviders || {};
      providerIds.forEach((pid) => {
        const input = document.getElementById(`providerToggle_${pid}`);
        if (!input) return;
        input.checked = saved[pid] !== false;
        input.addEventListener('change', () => {
          chrome.storage.local.get(['enrichmentProviders'], (r2) => {
            const prefs = r2.enrichmentProviders || {};
            prefs[pid] = input.checked;
            this._storageSet({ enrichmentProviders: prefs }, 'Failed to save provider settings');
          });
        });
      });
    });

    // Floating window button
    el('toggleFloatingBtn')?.addEventListener('click', () => this.toggleFloat());

    // Side panel is Chrome-only; Firefox has no chrome.sidePanel, so hide the
    // header button and the Window & Layout rows entirely.
    el('toggleSidePanelBtn')?.addEventListener('click', () => this._openSidePanel());
    if (!chrome.sidePanel) {
      for (const id of ['sidePanelBtn', 'sidePanelRow', 'actionOpensPanelRow']) {
        const node = el(id);
        if (node) node.style.display = 'none';
      }
    }

    // Simple dropdown toggles for Export / Filter headers
    document.querySelectorAll('.dropdown > .btn').forEach(btn => {
      const dd = btn.parentElement;
      const menu = dd.querySelector('.dropdown-menu');
      if (!menu) return;
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        document.querySelectorAll('.dropdown.open').forEach(d => d !== dd && d.classList.remove('open'));
        dd.classList.toggle('open');
      });
    });
    document.addEventListener('click', () => {
      document.querySelectorAll('.dropdown.open').forEach(d => d.classList.remove('open'));
    });

    // OSINT links: plain left-clicks go through tabs.create so the popup is
    // not blurred closed; modifier/middle clicks keep native browser behavior.
    document.addEventListener('click', (e) => {
      if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      const a = e.target?.closest?.('a[target="_blank"]');
      if (!a || !a.href) return;
      e.preventDefault();
      chrome.tabs.create({ url: a.href, active: !this.osintLinksBackground });
    });
  }

  switchTab(tabName) {
    document.querySelectorAll('.tab-btn').forEach(btn => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle('active', active);
      // Keep the ARIA tab state in step with the visual state (UI-13).
      btn.setAttribute('aria-selected', active ? 'true' : 'false');
      btn.setAttribute('tabindex', active ? '0' : '-1');
    });

    let targetId;
    if (tabName === 'snippets') {
      targetId = 'snippets-tab';
    } else if (tabName === 'tools') {
      targetId = 'tools-tab';
    } else if (tabName === 'settings') {
      targetId = 'settings-tab';
    } else {
      targetId = 'ioc-tab';
    }

    document.querySelectorAll('.tab-content').forEach(content => {
      const isTarget = content.id === targetId;
      content.classList.toggle('active', isTarget);
      content.style.display = isTarget ? 'block' : 'none';
    });

    this.currentTab = tabName;
    if (tabName === 'snippets') {
      // Ensure snippets list is rendered/refreshed when opening the tab
      const snippetsTab = document.getElementById('snippets-tab');
      if (snippetsTab) {
        this.displaySnippets();
      } else {
        console.error('snippets-tab element not found!');
      }
    } else if (tabName === 'settings') {
      this.displayCustomOsintSources();
      this.updateStorageIndicator();
    }
  }

  // IOC Analysis Functions
  analyzeIOCs() {
    // An explicit run (button, paste, shortcut) supersedes a pending
    // debounced auto-analyze, so the same input is not analyzed twice.
    clearTimeout(this._debounceTimers.autoAnalyze);
    // Keep what the analyst typed (often defanged) for persistence and the
    // Ask AI context; only extraction works on the refanged copy (UI-6).
    const originalInput = document.getElementById('iocInput').value;
    let input = originalInput.trim();
    if (!input) {
      this.showNotification('Please enter text to analyze', 'error');
      return;
    }
    // Automatically refang defanged IOCs before analysis
    input = this.fangText(input);
    // Drop any held-back IOCs from a previous analysis
    this._enrichmentRemainder = {};
    this._refreshEnrichRemainingItem();
    // Clear OSINT links cache when analyzing new IOCs
    this._osintLinksCache.clear();
    const iocs = this.extractIOCs(input);
    this.lastIOCs = iocs;
    this.lastIOCInput = originalInput.trim();
    this.displayIOCResults(iocs);
    this.offerCommandLineAnalysis();
    if (this.autoEnrich && iocs.length) {
      this._autoEnrichResults(iocs);
    }

    // Persist last analysis results (only when "Remember input" is on). The
    // original input is stored, not the refanged copy (UI-6).
    this._persistAnalysis({ lastAnalysisResults: iocs, savedIOCInput: originalInput });
  }

  displayIOCResults(iocs) {
    const resultsContainer = document.getElementById('iocResults');
    const listEl = resultsContainer.querySelector('.ioc-list');
    if (!listEl) return;

    if (iocs.length === 0) {
      listEl.innerHTML = `<div class="ioc-item empty-state"><i class="fa-solid fa-search"></i><div>No IOCs found. Run analysis above.</div></div>`;
      // Update count to 0 and keep header/footer intact
      const countEl = resultsContainer.querySelector('.ioc-count');
      if (countEl) countEl.textContent = `IOC Results [0]`;
      // Hide stats
      const statsEl = document.getElementById('iocStats');
      if (statsEl) statsEl.style.display = 'none';
      return;
    }

    // Calculate statistics
    this.displayIOCStatistics(iocs);

    // Build HTML in memory first, then update DOM once
    const htmlParts = [];
    for (const ioc of iocs) {
      // New IOC types/categories may arrive from extraction; never assume one.
      const categoryKey = String(ioc.category || 'unknown').toLowerCase();
      const osintLinks = this.generateOSINTLinks(ioc.value, ioc.category);
      const escapedValue = this.escapeHtml(ioc.value);
      // Providers only take web URLs (see groupEnrichableByType): no Enrich
      // button for tcp://, ftp://, s3:// ... the background rejects them.
      const enrichType = this.normalizeEnrichType(ioc.category) === 'url' && !/^https?:\/\//i.test(String(ioc.value || ''))
        ? null
        : this.normalizeEnrichType(ioc.category);
      const stored = this.enrichmentByIoc.get(ioc.value);
      const statusCell = stored
        ? this._renderRowStatusCellInner(stored)
        : (enrichType ? '<button class="row-enrich-btn" title="Enrich this IOC">Enrich</button>' : '');
      const context = this._allowlistMatch(ioc);
      const lowPriority = !!(context && context.lowPriority);

      htmlParts.push(`
        <div class="ioc-item${lowPriority ? ' low-priority' : ''}" data-value="${escapedValue}" data-type="${this.escapeHtml(categoryKey)}">
          <input type="checkbox" class="ioc-select" aria-label="Select ${escapedValue}" />
          <div class="ioc-main">
            <div class="ioc-line">
              <div class="ioc-value" data-copy="${escapedValue}" title="Click to copy">
                ${escapedValue}
              </div>
              <span class="ioc-type type-${this.escapeHtml(categoryKey)}">${this.escapeHtml(ioc.type || '')}</span>
              ${this._allowlistBadgeHtml(context)}
              <span class="row-status-cell">${statusCell}</span>
              <div class="ioc-actions">
                ${lowPriority ? '' : '<button class="allowlist-add-btn" title="Add to your allowlist (marks it low-priority)" aria-label="Add to allowlist"><i class="fa-solid fa-circle-check" aria-hidden="true"></i></button>'}
                ${osintLinks.length ? '<button class="row-links-btn" title="Show OSINT links"><i class="fa-solid fa-link" aria-hidden="true"></i> Links</button>' : ''}
                <button class="defang-item-btn" title="Defang this IOC" aria-label="Defang this IOC"><i class="fa-solid fa-shield-halved" aria-hidden="true"></i></button>
                <button class="refang-item-btn" title="Refang this IOC" aria-label="Refang this IOC"><i class="fa-solid fa-link" aria-hidden="true"></i></button>
              </div>
            </div>
            <div class="row-enrichment-summary" hidden></div>
            <div class="osint-links"${this.linksExpanded ? '' : ' hidden'}>
              ${osintLinks.map(link => `
                <div class="osint-link-container">
                  <a href="${this.escapeHtml(link.url)}" target="_blank" rel="noopener noreferrer" class="osint-link" title="${this.escapeHtml(link.name)}">${this.escapeHtml(link.name)}</a>
                  <button class="copy-link-btn" data-copy="${this.escapeHtml(link.url)}" title="Copy Link" aria-label="Copy ${this.escapeHtml(link.name)} link"><i class="fa-regular fa-copy" aria-hidden="true"></i></button>
                  <button class="copy-md-btn" title="Copy Markdown"><i class="fa-brands fa-markdown" aria-hidden="true"></i> MD</button>
                </div>
              `).join('')}
            </div>
          </div>
        </div>`);
    }
    listEl.innerHTML = htmlParts.join('');

    // Rows always render unchecked; the header checkbox must not keep a
    // stale checked state from a previous analysis.
    const selectAll = document.getElementById('selectAllIOCs');
    if (selectAll) selectAll.checked = false;

    // Update count
    const countEl = resultsContainer.querySelector('.ioc-count');
    if (countEl) countEl.textContent = `IOC Results [${iocs.length}]`;

    // Add event listeners for results
    this.setupResultEventListeners();
    this._allowlistAfterRender(iocs);
    this._syncExpandAllLinksState();
    this.applyIOCFilter();

    // Generate and display IOC correlation graph. Skip while collapsed:
    // vis-network measures its container at init, and a hidden container
    // yields a zero-size canvas. Expanding regenerates (see _toggleGraphCollapsed).
    if (this.enableGraph && !this.graphCollapsed) {
      this.generateIOCGraph(iocs);
    }
  }

  displayIOCStatistics(iocs) {
    const statsEl = document.getElementById('iocStats');
    if (!statsEl) return;

    // Count by category
    const stats = {};
    for (const ioc of iocs) {
      const cat = ioc.category || 'unknown';
      stats[cat] = (stats[cat] || 0) + 1;
    }

    // Build stats HTML
    const statItems = [];
    const categoryOrder = ['ip', 'domain', 'url', 'email', 'hash', 'cve', 'mitre', 'crypto', 'mac', 'extension',
      'network', 'file', 'registry', 'host', 'identity', 'cloud', 'fingerprint', 'onion', 'asn', 'cwe', 'guid', 'token', 'useragent'];
    const categoryLabels = {
      'ip': 'IPs',
      'domain': 'Domains',
      'url': 'URLs',
      'email': 'Emails',
      'hash': 'Hashes',
      'cve': 'CVEs',
      'mitre': 'MITRE',
      'crypto': 'Crypto',
      'mac': 'MACs',
      'extension': 'Extensions',
      'network': 'Network',
      'file': 'Files',
      'registry': 'Registry',
      'host': 'Hosts',
      'identity': 'Identities',
      'cloud': 'Cloud',
      'fingerprint': 'Fingerprints',
      'onion': 'Onion',
      'asn': 'ASNs',
      'cwe': 'CWEs',
      'guid': 'GUIDs',
      'token': 'Tokens',
      'useragent': 'User-Agents'
    };

    for (const cat of categoryOrder) {
      if (stats[cat]) {
        statItems.push(`
          <div class="stat-item type-${this.escapeHtml(cat)}">
            <span class="stat-value">${stats[cat]}</span>
            <span class="stat-label">${categoryLabels[cat] || cat}</span>
          </div>
        `);
      }
    }

    // Add any remaining categories not in the order list
    for (const cat in stats) {
      if (!categoryOrder.includes(cat)) {
        statItems.push(`
          <div class="stat-item type-${this.escapeHtml(cat)}">
            <span class="stat-value">${stats[cat]}</span>
            <span class="stat-label">${this.escapeHtml(categoryLabels[cat] || cat)}</span>
          </div>
        `);
      }
    }

    // Add total
    statItems.push(`
      <div class="stat-item stat-total">
        <span class="stat-value">${iocs.length}</span>
        <span class="stat-label">Total</span>
      </div>
    `);

    statsEl.innerHTML = statItems.join('');
    // Unset the hidden state and let the .ioc-stats class own the layout.
    statsEl.style.display = '';
  }

  // --- New Helpers ---
  copyAllIOCs() {
    const values = Array.from(document.querySelectorAll('.ioc-item .ioc-value'))
      .filter(el => this._allowlistKeepForExport(el))
      .map(el => el.textContent.trim());
    if (values.length === 0) {
      this.showNotification(this._allowlistEmptyExportMessage('No IOCs to copy'), 'error');
      return;
    }
    this.copyToClipboard(values.join('\n'));
  }

  async askAi() {
    const ok = await this._ensureConsent('askAi'); if (!ok) return;
    const iocs = this.lastIOCs;
    if (!iocs || iocs.length === 0) {
      this.showNotification('No IOCs to analyze — run analysis first', 'error');
      return;
    }
    const cfg = await this.loadAskAiConfig();
    const v = validateAskAiTargetUrl(cfg.targetUrl);
    if (!v.ok) {
      this.showNotification(`Ask AI: ${v.error}`, 'error');
      this.switchTab('settings');
      return;
    }
    // Defanged by default; the pasted context is fenced as untrusted data and
    // truncated with a visible marker rather than dropped (UI-7).
    const live = this.askAiSendLive === true;
    const raw = this.lastIOCInput || '';
    // f-redact: redaction + preview of the exact prompt before anything is
    // copied; Cancel copies nothing and opens nothing.
    const choice = await this._askAiPreview(iocs, live ? this.fangText(raw) : raw, cfg.promptTemplate, live);
    if (!choice) return;
    const { prompt, truncatedChars } = choice;
    // Await the clipboard write before opening the tab. Opening a new tab blurs
    // the popup, which then closes and can abort an in-flight clipboard write —
    // leaving the user on the AI site with nothing to paste.
    try {
      await navigator.clipboard.writeText(prompt);
      if (truncatedChars > 0) {
        this.showNotification(`Prompt copied; alert text truncated (${truncatedChars} chars left out)`, 'info');
      } else {
        this.showNotification('Prompt copied to clipboard', 'success');
      }
    } catch (e) {
      this.showNotification('Could not copy prompt — clipboard blocked', 'error');
    }
    if (choice.open) chrome.tabs.create({ url: cfg.targetUrl });
  }

  // Quick copy methods for specific IOC types
  copyIOCsByType(type) {
    const items = Array.from(document.querySelectorAll('.ioc-item')).filter(item => {
      // Rows carry their category in data-type; matching on it covers every
      // type label in the category (Litecoin, Monero, MITRE Tactic, ...).
      const category = item.dataset && item.dataset.type;
      if (category) return category === type.toLowerCase();
      const typeEl = item.querySelector('.ioc-type');
      if (!typeEl) return false;
      const itemType = typeEl.textContent.toLowerCase();
      if (type === 'ip') return itemType === 'ipv4' || itemType === 'ipv6';
      if (type === 'hash') return itemType === 'md5' || itemType === 'sha1' || itemType === 'sha256' || itemType === 'sha512';
      if (type === 'crypto') return itemType === 'bitcoin' || itemType === 'ethereum';
      return itemType === type.toLowerCase();
    }).filter(item => this._allowlistKeepForExport(item));

    const values = items.map(item => item.querySelector('.ioc-value')?.textContent.trim()).filter(Boolean);

    if (values.length === 0) {
      this.showNotification(`No ${type}s found`, 'error');
      return;
    }

    this.copyToClipboard(values.join('\n'));
    this.showNotification(`Copied ${values.length} ${type}${values.length > 1 ? 's' : ''}`, 'success');
  }

  // Show keyboard shortcuts modal
  showKeyboardShortcuts() {
    const modal = document.getElementById('keyboardShortcutsModal');
    if (modal) {
      modal.style.display = 'flex';
    }
  }

  hideKeyboardShortcuts() {
    const modal = document.getElementById('keyboardShortcutsModal');
    if (modal) {
      modal.style.display = 'none';
    }
  }

  // Esc closes the topmost open overlay (menu, dropdown, modal, editor)
  // first (UI-5). Only an Esc nothing else claimed clears the analysis in the
  // toolbar popup (with an Undo toast) or closes the floating window.
  handleEscapeKey() {
    if (this._closeTopOverlay()) return;
    if (!this.floatMode) {
      this._clearWithUndo();
      return;
    }
    this.closeWindow();
  }

  // Get storage usage info
  async getStorageUsage() {
    return new Promise((resolve) => {
      // Firefox has no storage.local.getBytesInUse — resolve null and let the
      // caller hide the indicator instead of throwing.
      if (typeof chrome.storage.local.getBytesInUse !== 'function') {
        resolve(null);
        return;
      }
      chrome.storage.local.getBytesInUse(null, (bytes) => {
        const maxBytes = chrome.storage.local.QUOTA_BYTES || 5242880; // 5MB default
        resolve({
          used: bytes,
          max: maxBytes,
          percent: Math.round((bytes / maxBytes) * 100),
          usedFormatted: this.formatBytes(bytes),
          maxFormatted: this.formatBytes(maxBytes)
        });
      });
    });
  }

  formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  async updateStorageIndicator() {
    const indicator = document.getElementById('storageIndicator');
    const bar = document.getElementById('storageBar');
    const text = document.getElementById('storageText');

    if (!indicator) return;

    const usage = await this.getStorageUsage();
    if (!usage) {
      indicator.style.display = 'none';
      return;
    }
    if (bar) bar.style.width = `${usage.percent}%`;
    if (text) text.textContent = `${usage.usedFormatted} / ${usage.maxFormatted} (${usage.percent}%)`;

    // Color based on usage
    if (bar) {
      const style = getComputedStyle(document.documentElement);
      if (usage.percent > 90) bar.style.background = style.getPropertyValue('--danger-color').trim() || '#ef4444';
      else if (usage.percent > 70) bar.style.background = style.getPropertyValue('--warning-color').trim() || '#f59e0b';
      else bar.style.background = 'var(--button-active)';
    }
  }

  async clearOldData(daysOld = 30) {
    const cutoff = Date.now() - (daysOld * 24 * 60 * 60 * 1000);

    // Prune stale caches. The button says "clear all data older than N days",
    // so sweep enrichment (agent2_*, legacy agent_*), passive-DNS (pdns_cache_*) and ASN
    // (asn_cache_*) entries — each stores a numeric .timestamp. (The old
    // notes pruning went away with the Notes tab; init drops that key once.)
    const all = await new Promise(resolve => chrome.storage.local.get(null, resolve));
    const staleKeys = Object.keys(all || {}).filter(k => {
      if (!/^(agent2?_|pdns_cache_|asn_cache_)/.test(k)) return false;
      const ts = all[k] && all[k].timestamp;
      return typeof ts === 'number' && ts < cutoff;
    });
    if (staleKeys.length) {
      await new Promise(resolve => chrome.storage.local.remove(staleKeys, resolve));
    }

    await this.updateStorageIndicator();
    this.showNotification(`Cleared ${staleKeys.length} cache entries`, 'success');
  }

  async loadAndShowPdnsAsnCache() {
    const modal = document.getElementById('pdnsAsnCacheModal');
    const list = document.getElementById('pdnsCacheList');
    if (!modal || !list) return;

    const all = await new Promise(resolve => chrome.storage.local.get(null, resolve));
    const entries = Object.entries(all || {})
      .filter(([key]) => key.startsWith('pdns_cache_') || key.startsWith('asn_cache_'))
      .sort((a, b) => ((b[1] && b[1].timestamp) || 0) - ((a[1] && a[1].timestamp) || 0));

    if (entries.length === 0) {
      list.innerHTML = '<div>No cached entries</div>';
    } else {
      list.innerHTML = entries.map(([key, entry]) => {
        const kind = key.startsWith('pdns_cache_') ? 'PDNS' : 'ASN';
        const ioc = key.slice(key.indexOf('_cache_') + '_cache_'.length);
        const age = this.formatCacheAge(entry && entry.timestamp);
        const recordCount = Array.isArray(entry && entry.records) ? entry.records.length : 0;
        const summary = kind === 'PDNS'
          ? `${recordCount} record${recordCount === 1 ? '' : 's'}`
          : [entry && entry.asn && entry.asn.number, entry && entry.asn && entry.asn.name].filter(Boolean).join(' — ') || 'no ASN data';
        return `<div><b>${kind}</b> ${this.escapeHtml(ioc)} · ${this.escapeHtml(age)} · ${this.escapeHtml(summary)}</div>`;
      }).join('');
    }

    modal.style.display = 'flex';
  }

  formatCacheAge(timestamp) {
    if (typeof timestamp !== 'number') return 'unknown age';
    const elapsed = Date.now() - timestamp;
    if (elapsed < 3600000) return 'just now';
    return `${Math.floor(elapsed / 3600000)}h ago`;
  }

  exportIOCs(format = 'csv', rows = null) {
    // :not(.empty-state) — the no-results placeholder must not export as a blank row.
    // Selected-row exports are explicit; export-all skips low-priority rows.
    const items = rows || Array.from(document.querySelectorAll('.ioc-item:not(.empty-state)'))
      .filter(item => this._allowlistKeepForExport(item));
    const iocs = items.map(item => {
      const value = item.querySelector('.ioc-value')?.textContent.trim() || '';
      const type = item.querySelector('.ioc-type')?.textContent.trim() || '';
      // Carry the row's category (data-type) so Obsidian/md-links exports do
      // not fall back to "unknown" or a guessed category (UI-11).
      const category = (item.dataset && item.dataset.type) || (item.getAttribute && item.getAttribute('data-type')) || '';
      return { value, type, category };
    });

    if (iocs.length === 0) {
      this.showNotification(this._allowlistEmptyExportMessage('No IOCs to export'), 'error');
      return;
    }

    // Handle graph image exports
    if (format === 'graph-png' || format === 'graph-svg') {
      this.exportGraphImage(format);
      return;
    }

    let content = '';
    let mime = 'text/plain';
    let ext = 'txt';

    // f-export: CSV/JSON/MD/STIX/MISP carry enrichment + the defang option.
    const fx = this._fexportBuild(format, iocs);
    if (fx) {
      content = fx.content;
      mime = fx.mime;
      ext = fx.ext;
    } else if (format === 'csv') {
      content = 'Value,Type\n' + iocs.map(i => `${toCsvCell(i.value)},${toCsvCell(i.type)}`).join('\n');
      mime = 'text/csv';
      ext = 'csv';
    } else if (format === 'json') {
      content = JSON.stringify(iocs, null, 2);
      mime = 'application/json';
      ext = 'json';
    } else if (format === 'md') {
      content = iocs.map(i => `- **${i.type}**: ${i.value}`).join('\n');
      mime = 'text/markdown';
      ext = 'md';
    } else if (format === 'md-links') {
      // Use preferred OSINT link for each IOC when available
      const mdLines = iocs.map(i => {
        const category = i.category || this.inferCategoryFromType(i.type || '');
        const chosen = this.getPreferredOsintLink(i.value, category);
        if (chosen && chosen.url) {
          return `- [${chosen.name || i.value}](${chosen.url})`;
        }
        // fallback to VirusTotal (URL report route for URLs, search otherwise)
        const vtUrl = /^https?:\/\//i.test(i.value)
          ? `https://www.virustotal.com/gui/url/${vtUrlId(i.value)}`
          : `https://www.virustotal.com/gui/search/${encodeURIComponent(i.value)}`;
        return `- [${i.value}](${vtUrl})`;
      });
      content = mdLines.join('\n');
      mime = 'text/markdown';
      ext = 'md';
    } else if (format === 'obsidian') {
      content = this.generateObsidianGraph(iocs);
      mime = 'text/markdown';
      ext = 'md';
    }

    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const filename = format === 'obsidian' ? `ioc-graph-${new Date().toISOString().split('T')[0]}.${ext}` : `ioc-results-${new Date().toISOString().split('T')[0]}.${ext}`;
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);

    this.showNotification(`Exported ${iocs.length} IOCs as ${format.toUpperCase()}`, 'success');
  }

  // Generate Obsidian-compatible graph markdown
  generateObsidianGraph(iocs) {
    const timestamp = new Date().toISOString().split('T')[0];
    let content = `# IOC Analysis Graph - ${timestamp}\n\n`;

    // Add metadata
    content += `---\n`;
    content += `tags: [ioc, analysis, graph]\n`;
    content += `date: ${timestamp}\n`;
    content += `---\n\n`;

    // Add IOC nodes as markdown links
    content += `## IOC Nodes\n\n`;
    const nodeMap = new Map();

    iocs.forEach((ioc, index) => {
      const nodeName = `IOC_${ioc.type}_${index + 1}`;
      nodeMap.set(ioc.value, nodeName);
      content += `### [[${nodeName}]]\n`;
      content += `- **Type**: ${ioc.type}\n`;
      content += `- **Value**: \`${ioc.value}\`\n`;
      content += `- **Category**: ${ioc.category || 'unknown'}\n\n`;
    });

    // Add relationships
    content += `## Relationships\n\n`;
    const relationships = this.detectIOCRelationships(iocs);

    if (relationships.length > 0) {
      relationships.forEach(rel => {
        const sourceNode = nodeMap.get(rel.source);
        const targetNode = nodeMap.get(rel.target);
        if (sourceNode && targetNode) {
          content += `- [[${sourceNode}]] --${rel.type}--> [[${targetNode}]]\n`;
        }
      });
    } else {
      content += `No relationships detected between IOCs.\n`;
    }

    // Add canvas view for Obsidian
    content += `\n## Graph View\n\n`;
    content += `This analysis contains ${iocs.length} IOCs with ${relationships.length} relationships.\n`;
    content += `Use Obsidian's Graph View to visualize the connections between these indicators.\n\n`;

    // Add individual IOC files as suggestions
    content += `## Individual IOC Files\n\n`;
    content += `Consider creating individual files for each IOC:\n\n`;
    iocs.forEach((ioc, index) => {
      const nodeName = `IOC_${ioc.type}_${index + 1}`;
      content += `- Create file: \`${nodeName}.md\` with content:\n`;
      content += `  \`\`\`markdown\n`;
      content += `  # ${ioc.value}\n`;
      content += `  \n`;
      content += `  **Type**: ${ioc.type}\n`;
      content += `  **Value**: \`${ioc.value}\`\n`;
      content += `  **Analysis Date**: ${timestamp}\n`;
      content += `  \n`;
      content += `  ## Analysis Notes\n`;
      content += `  \n`;
      content += `  ## Related IOCs\n`;
      content += `  \`\`\`\n\n`;
    });

    return content;
  }

  // Export graph visualization as image
  exportGraphImage(format) {
    if (!this.iocGraph) {
      this.showNotification('No graph visualization available. Enable graph visualization first.', 'error');
      return;
    }

    try {
      const canvas = this.iocGraph.canvas.frame.canvas;
      const graphContainer = document.getElementById('iocGraph');

      if (!canvas) {
        this.showNotification('Canvas not available for export', 'error');
        return;
      }

      if (format === 'graph-png') {
        // Export as PNG
        canvas.toBlob((blob) => {
          if (blob) {
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `ioc-graph-${new Date().toISOString().split('T')[0]}.png`;
            a.click();
            URL.revokeObjectURL(url);
            this.showNotification('Graph exported as PNG', 'success');
          } else {
            this.showNotification('Failed to export graph as PNG', 'error');
          }
        }, 'image/png');
      } else if (format === 'graph-svg') {
        // Export as SVG (vis.js doesn't directly support SVG, so we'll create a canvas-to-SVG conversion)
        const svgData = this.canvasToSVG(canvas);
        const blob = new Blob([svgData], { type: 'image/svg+xml' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `ioc-graph-${new Date().toISOString().split('T')[0]}.svg`;
        a.click();
        URL.revokeObjectURL(url);
        this.showNotification('Graph exported as SVG', 'success');
      }
    } catch (error) {
      console.error('Graph export error:', error);
      this.showNotification('Failed to export graph image', 'error');
    }
  }

  // Convert canvas to SVG (basic implementation)
  canvasToSVG(canvas) {
    const { width, height } = canvas;
    const imageData = canvas.toDataURL('image/png');

    return `<?xml version="1.0" encoding="UTF-8"?>
<svg width="${width}" height="${height}" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
  <title>IOC Relationship Graph</title>
  <desc>Generated from SOC Analyst Toolkit</desc>
  <image x="0" y="0" width="${width}" height="${height}" xlink:href="${imageData}"/>
</svg>`;
  }

  filterIOCs(category) {
    this.activeFilter = category;
    this.applyIOCFilter();
  }

  applyIOCFilter() {
    const items = document.querySelectorAll('.ioc-item');
    const query = this.iocSearchQuery.toLowerCase();
    let visibleCount = 0;
    items.forEach(item => {
      // Filter on the item's category (data-type), not the type-label text.
      // Labels are md5/sha1/ipv4/… so text matching never matched "hash" and
      // was fragile for "ip".
      const type = item.dataset.type || '';
      const typeMatch = this.activeFilter === 'all' || type === this.activeFilter;
      const textMatch = query === ''
        || (item.querySelector('.ioc-value')?.textContent || '').toLowerCase().includes(query)
        || (item.querySelector('.ioc-type')?.textContent || '').toLowerCase().includes(query);
      if (typeMatch && textMatch && this._allowlistRowVisible(item)) {
        item.style.display = '';
        visibleCount++;
      } else {
        item.style.display = 'none';
      }
    });
    document.querySelector('.ioc-count').textContent = `IOC Results [${visibleCount}]`;
  }

  handleBulkAction(action) {
    const selected = Array.from(document.querySelectorAll('.ioc-item input[type="checkbox"]:checked'))
      .map(cb => cb.closest('.ioc-item'));
    if (selected.length === 0) {
      this.showNotification('No IOCs selected', 'error');
      return;
    }

    const values = selected.map(item => item.querySelector('.ioc-value')?.textContent.trim() || '');

    if (action === 'copy') {
      this.copyToClipboard(values.join('\n'));
    } else if (action === 'copy-md') {
      // Build markdown links for selected items using preferred OSINT link
      const mdLines = selected.map(item => {
        const val = item.querySelector('.ioc-value')?.textContent.trim() || '';
        const typeText = item.querySelector('.ioc-type')?.textContent.trim() || '';
        const category = this.inferCategoryFromType(typeText);
        const chosen = this.getPreferredOsintLink(val, category);
        if (chosen && chosen.url) {
          const label = chosen.name || val;
          return `[${label}](${chosen.url})`;
        }
        // fallback to raw value
        return `[${val}](${encodeURI(val)})`;
      });
      this.copyToClipboard(mdLines.join('\n'));
      this.showNotification(`Copied ${mdLines.length} markdown links`, 'success');
    } else if (action === 'export') {
      this.exportIOCs('csv', selected); // bulk default as CSV
    } else if (action === 'osint') {
      selected.forEach(item => {
        const vtLink = item.querySelector('.osint-link[href*="virustotal.com"]');
        if (vtLink) chrome.tabs.create({ url: vtLink.href, active: !this.osintLinksBackground });
      });
    }
  }

  // --- Rest of your original class methods (snippets, copyToClipboard, etc.) ---

  // === Settings ===
  applyAskAiConfigToUI(cfg) {
    const urlInput = document.getElementById('askAiTargetUrl');
    const tplArea = document.getElementById('askAiPromptTemplate');
    const presetSel = document.getElementById('askAiPreset');
    if (urlInput) urlInput.value = cfg.targetUrl;
    if (tplArea) tplArea.value = cfg.promptTemplate;
    if (presetSel) presetSel.value = resolveAskAiPreset(cfg.targetUrl);
  }

  async loadSettings() {
    await new Promise((resolve) => {
      try {
        chrome.storage.local.get(['socSettings', 'savedIOCInput', 'lastAnalysisResults', 'cyberchefUrl', 'virustotalApiKey', 'ipinfoApiKey', 'abuseipdbApiKey', 'urlscanApiKey', 'abusechApiKey', 'scamalyticsUsername', 'scamalyticsApiKey', 'scamalyticsNode'], (res) => {
          const defaults = { autoAnalyze: true, enableGraph: true, theme: 'arc', autoEnrich: false, graphCollapsed: false, linksExpanded: false };
          const s = res.socSettings || defaults;
          // A throw inside this callback would leave the promise pending
          // forever and stall init (UI-1); always resolve.
          try {
          this.autoAnalyze = s.autoAnalyze ?? true;
          this.autoEnrich = s.autoEnrich ?? false;
          this.enableGraph = s.enableGraph ?? true;
          this.graphCollapsed = s.graphCollapsed ?? false;
          this.linksExpanded = s.linksExpanded ?? false;
          this.currentTheme = normalizeThemeKey(s.theme ?? 'arc');
          // Persist a migrated theme key (retired palette or garbage) so the
          // stored settings match what the picker shows.
          if (res.socSettings && res.socSettings.theme !== undefined && res.socSettings.theme !== this.currentTheme) {
            chrome.storage.local.set({ socSettings: Object.assign({}, res.socSettings, { theme: this.currentTheme }) });
          }
          this.osintLinksBackground = s.osintLinksBackground ?? true;
          this.navLayout = s.navLayout === 'sidebar' ? 'sidebar' : 'tabs';
          this.actionOpensPanel = s.actionOpensPanel ?? false;
          // Tools tab cards: collapse state + persisted body height
          this.toolCards = this._normalizeToolCards(s.toolCards);
          // Apply the theme
          this.applyTheme(this.currentTheme);
          this._applyGraphCollapsed();
          this.applyWindowLayout();
          this.applyToolCardState();

          // Checkboxes were bound with construction-time defaults; sync them
          // to the restored state.
          const autoAnalyzeToggle = document.getElementById('autoAnalyzeToggle');
          if (autoAnalyzeToggle) autoAnalyzeToggle.checked = this.autoAnalyze;
          const autoEnrichToggle = document.getElementById('autoEnrichToggle');
          if (autoEnrichToggle) autoEnrichToggle.checked = this.autoEnrich;
          const enableGraphToggle = document.getElementById('enableGraphToggle');
          if (enableGraphToggle) enableGraphToggle.checked = this.enableGraph;
          const osintLinksBackgroundToggle = document.getElementById('osintLinksBackgroundToggle');
          if (osintLinksBackgroundToggle) osintLinksBackgroundToggle.checked = this.osintLinksBackground;
          const actionOpensPanelToggle = document.getElementById('actionOpensPanelToggle');
          if (actionOpensPanelToggle) actionOpensPanelToggle.checked = this.actionOpensPanel;
          const navLayoutTabsRadio = document.getElementById('navLayoutTabs');
          if (navLayoutTabsRadio) navLayoutTabsRadio.checked = this.navLayout === 'tabs';
          const navLayoutSidebarRadio = document.getElementById('navLayoutSidebar');
          if (navLayoutSidebarRadio) navLayoutSidebarRadio.checked = this.navLayout === 'sidebar';

          // Set the theme selector value
          const themeSelect = document.getElementById('themeSelect');
          if (themeSelect) {
            themeSelect.value = this.currentTheme;
          }

          // Load CyberChef URL
          const cyberchefUrl = res.cyberchefUrl || 'https://gchq.github.io/CyberChef';
          const cyberchefInput = document.getElementById('cyberchefUrl');
          if (cyberchefInput) {
            cyberchefInput.value = cyberchefUrl;
          }

          // Load VirusTotal API key (do not show value if empty)
          const vtInput = document.getElementById('virustotalApiKey');
          if (vtInput && res.virustotalApiKey) {
            vtInput.value = res.virustotalApiKey;
          }

          const ipinfoInput = document.getElementById('ipinfoApiKey');
          if (ipinfoInput && res.ipinfoApiKey) ipinfoInput.value = res.ipinfoApiKey;
          const abuseInput = document.getElementById('abuseipdbApiKey');
          if (abuseInput && res.abuseipdbApiKey) abuseInput.value = res.abuseipdbApiKey;
          const urlscanInput = document.getElementById('urlscanApiKey');
          if (urlscanInput && res.urlscanApiKey) urlscanInput.value = res.urlscanApiKey;
          const abusechInput = document.getElementById('abusechApiKey');
          if (abusechInput && res.abusechApiKey) abusechInput.value = res.abusechApiKey;
          const scamUsernameInput = document.getElementById('scamalyticsUsername');
          if (scamUsernameInput && res.scamalyticsUsername) scamUsernameInput.value = res.scamalyticsUsername;
          const scamKeyInput = document.getElementById('scamalyticsApiKey');
          if (scamKeyInput && res.scamalyticsApiKey) scamKeyInput.value = res.scamalyticsApiKey;
          const scamNodeSelect = document.getElementById('scamalyticsNode');
          if (scamNodeSelect) scamNodeSelect.value = res.scamalyticsNode === 'api12' ? 'api12' : 'api11';

          // Privacy settings (UI-6). Saved input / results are restored by
          // _restoreSession once these are known.
          this.rememberInput = s.rememberInput ?? true;
          const hours = Number(s.rememberInputHours);
          this.rememberInputHours = Number.isFinite(hours) && hours >= 0 ? hours : 24;
          const rememberToggle = document.getElementById('rememberInputToggle');
          if (rememberToggle) rememberToggle.checked = this.rememberInput;
          const rememberHours = document.getElementById('rememberInputHours');
          if (rememberHours) rememberHours.value = String(this.rememberInputHours);
          this.askAiSendLive = s.askAiSendLive === true;
          const sendLiveToggle = document.getElementById('askAiSendLiveToggle');
          if (sendLiveToggle) sendLiveToggle.checked = this.askAiSendLive;

          // Load bulk link preference
          const bulkPref = (res.socSettings && res.socSettings.bulkLinkPreference) || 'VirusTotal';
          const bulkSelect = document.getElementById('bulkLinkPreference');
          if (bulkSelect) bulkSelect.value = bulkPref;
          } catch (err) {
            console.error('Failed to apply settings:', err);
          }
          this._settingsLoaded = true;
          resolve();
        });
      } catch (e) {
        console.error('Failed to load settings:', e);
        this.autoAnalyze = true;
        this.autoEnrich = false;
        this.graphCollapsed = false;
        this.enableGraph = true;
        this.currentTheme = 'arc';
        this.toolCards = this._normalizeToolCards();
        this.applyTheme(this.currentTheme);
        this.applyToolCardState();
        this._settingsLoaded = true;
        resolve();
      }
    });
    await this._restoreSession();
  }

  // Helper: infer category from IOC type label text
  inferCategoryFromType(typeText) {
    if (!typeText) return 'domain';
    const t = typeText.toLowerCase();
    // Exact labels first: 'Named Pipe' / 'IP:Port' / 'CIDR' must not fall
    // into the substring checks below ('pipe' contains 'ip').
    const exact = {
      'cidr': 'network', 'ip:port': 'network', 'asn': 'asn',
      'windows path': 'file', 'unix path': 'file', 'filename': 'file', 'filepath': 'file', 'named pipe': 'file',
      'registry key': 'registry', 'hostname': 'host', 'username': 'identity', 'sid': 'identity',
      'guid': 'guid', 'jwt': 'token', 'user-agent': 'useragent', 'onion': 'onion', 'cwe': 'cwe',
      'aws access key': 'cloud', 'aws arn': 'cloud', 'aws instance id': 'cloud',
      'ja3': 'fingerprint', 'ja3s': 'fingerprint', 'ja4': 'fingerprint', 'tlsh': 'fingerprint',
      'ssdeep': 'fingerprint', 'sha384': 'fingerprint', 'cert thumbprint': 'fingerprint',
      'mitre tactic': 'mitre', 'mitre software': 'mitre', 'mitre group': 'mitre',
      'litecoin': 'crypto', 'monero': 'crypto', 'tron': 'crypto', 'bitcoin cash': 'crypto'
    };
    if (exact[t]) return exact[t];
    if (t.includes('ipv4') || t.includes('ipv6') || t.includes('ip')) return 'ip';
    if (t.includes('url')) return 'url';
    if (t.includes('domain')) return 'domain';
    if (t.includes('sha256') || t.includes('sha1') || t.includes('md5') || t.includes('hash')) return 'hash';
    if (t.includes('cve')) return 'cve';
    if (t.includes('mitre')) return 'mitre';
    if (t.includes('bitcoin') || t.includes('ethereum') || t.includes('crypto')) return 'crypto';
    if (t.includes('mac')) return 'mac';
    if (t.includes('extension')) return 'extension';
    if (t.includes('email')) return 'email';
    return 'domain';
  }

  // Get preferred OSINT link for a value using stored preference
  getPreferredOsintLink(value, category) {
    const pref = (document.getElementById('bulkLinkPreference')?.value) || 'VirusTotal';
    const links = this.generateOSINTLinks(value, category || 'domain');
    if (!links || links.length === 0) return null;

    if (pref === 'CustomFirst') {
      // prefer custom sources defined in this.customOsintSources
      if (this.customOsintSources && this.customOsintSources.length > 0) {
        const name = this.customOsintSources[0].name;
        const found = links.find(l => l.name === name);
        if (found) return found;
      }
    }

    // Try to find exact match by name
    const found = links.find(l => l.name && l.name.toLowerCase() === pref.toLowerCase());
    if (found) return found;

    // Try partial match
    const partial = links.find(l => l.name && l.name.toLowerCase().includes(pref.toLowerCase()));
    if (partial) return partial;

    // Fallback to first
    return links[0];
  }

  saveSettings() {
    // Never write before loadSettings() has applied storage: early events
    // (the Tools <details open> cards fire `toggle` during parse) would
    // otherwise persist constructor defaults over the user's settings,
    // e.g. switching auto-enrich off on every popup open.
    if (!this._settingsLoaded) return;
    try {
      // Read-modify-write: socSettings is shared with content.js
      // (snippetSystemEnabled) and other popup paths (bulkLinkPreference).
      // Writing a fresh object here used to wipe those keys every time the
      // theme or a toggle changed.
      chrome.storage.local.get(['socSettings'], (res) => {
        // Errors surface asynchronously via lastError, not as throws.
        if (chrome.runtime.lastError) {
          console.warn('Failed to read settings before save:', chrome.runtime.lastError.message);
          return;
        }
        const socSettings = Object.assign({}, res.socSettings, {
          autoAnalyze: this.autoAnalyze,
          autoEnrich: this.autoEnrich,
          graphCollapsed: this.graphCollapsed,
          linksExpanded: this.linksExpanded,
          enableGraph: this.enableGraph,
          theme: this.currentTheme,
          navLayout: this.navLayout,
          osintLinksBackground: this.osintLinksBackground,
          actionOpensPanel: this.actionOpensPanel,
          toolCards: this.toolCards,
          rememberInput: this.rememberInput,
          rememberInputHours: this.rememberInputHours,
          askAiSendLive: this.askAiSendLive
        });
        chrome.storage.local.set({ socSettings }, () => {
          if (chrome.runtime.lastError) {
            console.warn('Failed to save settings:', chrome.runtime.lastError.message);
          }
        });
      });
    } catch (e) {
      console.error('Failed to save settings:', e);
    }
  }

  // --- Ask AI config ---
  async loadAskAiConfig() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get(['askAiConfig'], (res) => {
          const cfg = res && res.askAiConfig;
          if (!cfg || typeof cfg !== 'object') return resolve(askAiDefaultConfig());
          resolve({
            targetUrl: typeof cfg.targetUrl === 'string' ? cfg.targetUrl : askAiDefaultConfig().targetUrl,
            promptTemplate: typeof cfg.promptTemplate === 'string' ? cfg.promptTemplate : ''
          });
        });
      } catch (e) {
        resolve(askAiDefaultConfig());
      }
    });
  }

  async saveAskAiConfig(cfg) {
    const v = validateAskAiTargetUrl(cfg && cfg.targetUrl);
    if (!v.ok) {
      this.showNotification(`Ask AI: ${v.error}`, 'error');
      return false;
    }
    return new Promise((resolve) => {
      try {
        chrome.storage.local.set({ askAiConfig: cfg }, () => {
          const err = chrome.runtime.lastError;
          if (err) this.showNotification(`Ask AI: could not save (${err.message || err})`, 'error');
          resolve(!err);
        });
      } catch (e) {
        resolve(false);
      }
    });
  }

  // === Theme Management ===
  applyTheme(themeName) {
    themeName = normalizeThemeKey(themeName);
    // Remove existing theme data attributes
    document.body.removeAttribute('data-theme');

    // 'system' resolves against the OS preference for the body attribute,
    // but currentTheme keeps the original choice so it persists and the
    // select keeps showing it.
    let applied = themeName;
    if (themeName === 'system') {
      const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
      applied = prefersDark ? 'arc' : 'paper';
    }

    // Apply new theme (if not arc/default)
    if (applied !== 'arc') {
      document.body.setAttribute('data-theme', applied);
    }

    this.currentTheme = themeName;
    // A graph already on screen picks up the new palette in place.
    if (this.iocGraph && typeof this.iocGraph.setOptions === 'function') {
      try { this.iocGraph.setOptions(this._graphThemeOptions()); } catch (e) { /* graph torn down */ }
    }
  }

  // Graph colors from the active theme's tokens. Themes set data-theme on
  // <body>, so read the computed tokens there (not <html>, which only ever
  // carries Arc's values).
  _graphThemeOptions() {
    const css = (typeof getComputedStyle === 'function' && document.body) ? getComputedStyle(document.body) : null;
    const v = (name, fallback) => (css && css.getPropertyValue(name).trim()) || fallback;
    const fg = v('--fg', '#d3d9e0');
    const bg = v('--bg', '#121519');
    const accent = v('--accent', '#82a7d4');
    const group = (fill, border) => ({
      color: {
        background: fill, border,
        highlight: { background: fill, border: accent },
        hover: { background: fill, border: accent },
      },
    });
    // Nodes are grouped by IOC category. Mirror the list's type colors
    // (.type-* rules in popup.html) so a node matches its row, and cover
    // every category: an unlisted group would fall back to vis-network's
    // own saturated palette.
    const CATEGORY_TOKEN = {
      ip: '--t-ip', network: '--t-ip',
      domain: '--t-domain', host: '--t-domain',
      url: '--t-url', onion: '--t-url', extension: '--t-url',
      email: '--t-email', identity: '--t-email',
      hash: '--t-hash', fingerprint: '--t-hash',
      cve: '--t-cve', cwe: '--t-cve',
      mitre: '--t-mitre',
      crypto: '--t-crypto', file: '--t-crypto', registry: '--t-crypto',
      mac: '--t-mac', cloud: '--t-mac',
      guid: '--fg-subtle', token: '--fg-subtle', useragent: '--fg-subtle',
    };
    const groups = {};
    for (const [cat, token] of Object.entries(CATEGORY_TOKEN)) {
      const c = v(token, '#9098a3');
      groups[cat] = group(c, c);
    }
    // Enrichment pivots (ASN, geo, reputation, classification) and fallback.
    groups.asn = group(v('--t-mac', '#73b3bd'), v('--t-ip', '#7fa9d9'));
    groups.geo = group(v('--link', '#8fb0d8'), accent);
    groups.reputation = group(v('--danger', '#f28d88'), v('--danger', '#f28d88'));
    groups.malware = group(v('--danger', '#f28d88'), v('--danger', '#f28d88'));
    groups.classification = group(v('--t-mitre', '#b99ccf'), v('--t-mitre', '#b99ccf'));
    groups.unknown = group(v('--fg-subtle', '#9098a3'), v('--line-strong', '#343c47'));
    // Any group not listed here (a new enrichment node type) takes the
    // neutral node color instead of vis-network's built-in palette.
    groups.useDefaultGroups = false;
    return {
      nodes: { font: { color: fg, strokeWidth: 0 }, color: groups.unknown.color },
      edges: {
        color: { color: v('--fg-subtle', '#9098a3'), highlight: accent, hover: accent },
        font: { color: v('--fg-muted', '#9aa3ae'), strokeColor: bg, strokeWidth: 3 },
      },
      groups,
    };
  }

  // Setup system theme change listener
  setupSystemThemeListener() {
    const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
    mediaQuery.addEventListener('change', () => {
      // Only react if user has selected 'system' theme
      chrome.storage.local.get(['socSettings'], (res) => {
        if (res.socSettings?.theme === 'system') {
          this.applyTheme('system');
        }
      });
    });
  }

  // === Snippets ===
  async loadSnippets() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get(['snippets'], (res) => {
          // Stored data may come from an old import: coerce every field to a
          // string so rendering and search cannot throw (UI-1).
          this.snippets = Array.isArray(res.snippets) ? res.snippets.map(normalizeSnippet).filter(Boolean) : [];
          resolve();
        });
      } catch (e) {
        console.error('Failed to load snippets:', e);
        this.snippets = [];
        resolve();
      }
    });
  }

  async saveSnippets() {
    try {
      const ok = await this._storageSet({ snippets: this.snippets }, 'Failed to save snippets');
      if (!ok) console.error('Failed to save snippets');
    } catch (e) {
      console.error('Failed to save snippets:', e);
    }
  }

  displaySnippets(filtered = null) {
    const list = document.getElementById('snippetList');
    if (!list) return;
    const data = filtered ?? this.snippets;
    if (!data.length) {
      const emptyStateHTML = `
        <div class="empty-state">
          <i class="fa-solid fa-code"></i>
          <div>No snippets found</div>
          <div class="empty-state-sub">Create your first snippet to get started</div>
        </div>`;
      list.innerHTML = emptyStateHTML;
      return;
    }

    // Build HTML in memory first
    const htmlParts = [];
    for (let idx = 0; idx < data.length; idx++) {
      const snip = data[idx];
      htmlParts.push(`
      <div class="snippet-item" data-index="${idx}">
        <div class="snippet-header">
          <div class="snippet-name">${this.escapeHtml(snip.name || 'Untitled')}</div>
        </div>
        <div class="snippet-content">
          <div class="snippet-text">${this.escapeHtml(snip.content || '')}</div>
          <div class="snippet-actions">
            <button class="btn btn-primary btn-small action-copy"><i class="fa-regular fa-copy"></i> Copy</button>
            <button class="btn btn-secondary btn-small action-edit"><i class="fa-regular fa-pen-to-square"></i> Edit</button>
            <button class="btn btn-secondary btn-small action-delete"><i class="fa-regular fa-trash-can"></i> Delete</button>
          </div>
        </div>
      </div>`);
    }
    list.innerHTML = htmlParts.join('');

    // Remove existing event listener if present to prevent duplicates
    if (this._snippetListClickHandler) {
      list.removeEventListener('click', this._snippetListClickHandler);
    }

    // Use event delegation for better performance
    this._snippetListClickHandler = (e) => {
      const target = e.target;
      const item = target.closest('.snippet-item');
      if (!item) return;

      const idx = Number(item.dataset.index);
      const snip = data[idx];

      if (target.closest('.snippet-header')) {
        item.querySelector('.snippet-content').classList.toggle('expanded');
      } else if (target.closest('.action-copy')) {
        this.copyToClipboard(snip.content || '');
      } else if (target.closest('.action-edit')) {
        // data-index is the position in the (possibly filtered) render list;
        // resolve the real index so Save edits the shown snippet.
        this.openSnippetEditor(this.snippets.indexOf(snip));
      } else if (target.closest('.action-delete')) {
        if (confirm(`Delete snippet "${snip.name || 'Untitled'}"?`)) {
          const realIndex = this.snippets.indexOf(snip);
          if (realIndex >= 0) {
            this.snippets.splice(realIndex, 1);
            this.saveSnippets();
            this.displaySnippets();
          }
        }
      }
    };
    list.addEventListener('click', this._snippetListClickHandler);
  }

  searchSnippets(query) {
    const q = (query || '').toLowerCase();
    if (!q) return this.displaySnippets();
    const filtered = this.snippets.filter(s =>
      (s.name || '').toLowerCase().includes(q) ||
      (s.content || '').toLowerCase().includes(q)
    );
    this.displaySnippets(filtered);
  }

  async addSnippet() {
    // Open editor for a new snippet
    this.openSnippetEditor();
  }

  openSnippetEditor(index = null) {
    const editor = document.getElementById('snippetEditor');
    const nameIn = document.getElementById('snippetNameInput');
    const contentIn = document.getElementById('snippetContentInput');
    if (!editor || !nameIn || !contentIn) return;
    // If index provided, load existing
    if (index !== null && this.snippets[index]) {
      const s = this.snippets[index];
      nameIn.value = s.name || '';
      contentIn.value = s.content || '';
      editor.dataset.editIndex = String(index);
    } else {
      nameIn.value = '';
      contentIn.value = '';
      delete editor.dataset.editIndex;
    }
    editor.style.display = 'block';
    nameIn.focus();
  }

  closeSnippetEditor() {
    const editor = document.getElementById('snippetEditor');
    if (!editor) return;
    editor.style.display = 'none';
  }

  async saveSnippetFromEditor() {
    const editor = document.getElementById('snippetEditor');
    const nameIn = document.getElementById('snippetNameInput');
    const contentIn = document.getElementById('snippetContentInput');
    if (!nameIn || !contentIn) return;
    const name = (nameIn.value || '').trim();
    const content = contentIn.value || '';
    if (!name) { this.showNotification('Please provide a name', 'error'); return; }
    const idx = editor.dataset.editIndex !== undefined ? Number(editor.dataset.editIndex) : -1;
    if (idx >= 0 && this.snippets[idx]) {
      this.snippets[idx] = { name, content };
    } else {
      this.snippets.push({ name, content });
    }
    await this.saveSnippets();
    this.displaySnippets();
    this.closeSnippetEditor();
    this.showNotification('Snippet saved', 'success');
  }

  // === IOC helpers ===
  setupResultEventListeners() {
    document.querySelectorAll('.ioc-value').forEach(el => {
      el.addEventListener('click', () => {
        const text = el.getAttribute('data-copy') || el.textContent.trim();
        this.copyToClipboard(text);
      });
    });
    document.querySelectorAll('.copy-link-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const text = btn.getAttribute('data-copy') || '';
        this.copyToClipboard(text);
      });
    });
    // Copy Markdown button: copies [SourceName](link)
    document.querySelectorAll('.copy-md-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        try {
          const container = btn.closest('.osint-link-container');
          if (!container) return;
          const a = container.querySelector('a.osint-link');
          if (!a) return;
          const name = (a.textContent || a.getAttribute('title') || '').trim();
          const href = a.href || a.getAttribute('href') || '';
          const md = `[${name}](${href})`;
          this.copyToClipboard(md);
        } catch (e) {
          console.error('Copy Markdown failed', e);
          this.showNotification('Copy Markdown failed', 'error');
        }
      });
    });

    // Defang/Refang single item handlers
    document.querySelectorAll('.defang-item-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const item = btn.closest('.ioc-item');
        if (!item) return;
        const value = item.getAttribute('data-value') || '';
        this.defangSingleIOC(value, item);
      });
    });
    document.querySelectorAll('.refang-item-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const item = btn.closest('.ioc-item');
        if (!item) return;
        const value = item.getAttribute('data-value') || '';
        this.refangSingleIOC(value, item);
      });
    });

    // Row controls are delegated on the list container: cells re-render as
    // enrichment lands, and per-element listeners would go stale.
    const listEl = document.querySelector('.ioc-list');
    if (listEl && !listEl.dataset.rowControlsBound) {
      listEl.dataset.rowControlsBound = '1';
      listEl.addEventListener('click', (e) => {
        const enrichBtn = e.target.closest('.row-enrich-btn');
        if (enrichBtn) {
          const item = enrichBtn.closest('.ioc-item');
          const type = this.normalizeEnrichType(item?.getAttribute('data-type'));
          // data-value may hold the defanged display value; providers need the real one.
          const value = this.fangText(item?.getAttribute('data-value') || '');
          if (type && value) this._batchEnrich(type, [value]);
          return;
        }
        const chip = e.target.closest('.row-status-chip');
        if (chip) {
          this._toggleRowSummary(chip.closest('.ioc-item'));
          return;
        }
        const summaryCopy = e.target.closest('.summary-copy-btn');
        if (summaryCopy) {
          this.copyToClipboard(summaryCopy.getAttribute('data-copy') || '');
          return;
        }
        const detailsBtn = e.target.closest('.row-details-btn');
        if (detailsBtn) {
          const item = detailsBtn.closest('.ioc-item');
          const stored = item && this.enrichmentByIoc.get(this.fangText(item.dataset.value));
          if (stored) this.showEnrichmentPanel(stored.result);
          return;
        }
        const linksBtn = e.target.closest('.row-links-btn');
        if (linksBtn) {
          const links = linksBtn.closest('.ioc-item')?.querySelector('.osint-links');
          if (links) links.hidden = !links.hidden;
          this._syncExpandAllLinksState();
        }
      });
    }
  }

  clearIOCs() {
    // Clear the input field
    const input = document.getElementById('iocInput');
    if (input) {
      input.value = '';
      // Clear saved IOC input and last results from storage
      this._removeStoredSession();
    }

    // Forget the case entirely: Ask AI and Enrich-remaining must never ship
    // IOCs from a cleared analysis.
    this.lastIOCs = null;
    this.lastIOCInput = '';
    this._enrichmentRemainder = {};
    this._refreshEnrichRemainingItem();

    // Clear the graph visualization
    this.clearGraph();

    // Clear the results display
    const resultsContainer = document.getElementById('iocResults');
    const listEl = resultsContainer?.querySelector('.ioc-list');
    if (listEl) {
      listEl.innerHTML = `
        <div class="ioc-item empty-state">
          <i class="fa-solid fa-search"></i>
          <div>No IOCs found. Run analysis above.</div>
        </div>`;
    }
    const countEl = resultsContainer?.querySelector('.ioc-count');
    if (countEl) countEl.textContent = 'IOC Results [0]';
    const selectAll = document.getElementById('selectAllIOCs');
    if (selectAll) selectAll.checked = false;
  }

  async pasteFromClipboard() {
    try {
      const text = await navigator.clipboard.readText();
      const input = document.getElementById('iocInput');
      if (input) {
        input.value = text || '';
        // Save to storage for persistence (when "Remember input" is on)
        this._persistAnalysis({ savedIOCInput: input.value });
        if (this.autoAnalyze && input.value.trim()) {
          this.analyzeIOCs();
        }
      }
    } catch (e) {
      this.showNotification('Unable to read clipboard', 'error');
    }
  }

  copyToClipboard(text) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => this.showNotification('Copied to clipboard', 'success'));
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        this.showNotification('Copied to clipboard', 'success');
      }
    } catch (e) {
      this.showNotification('Copy failed', 'error');
    }
  }

  showNotification(message, type = 'success') {
    const note = document.createElement('div');
    note.className = `notification ${type}`;
    note.textContent = message;
    document.body.appendChild(note);
    setTimeout(() => note.remove(), 2000);
  }

  truncateText(text, max = 40) {
    if (!text) return '';
    return text.length > max ? text.slice(0, max - 1) + '…' : text;
  }

  escapeHtml(str) {
    // Coerce first: numbers, objects and null from stored/imported data used
    // to throw here and take the whole render (and init) down (UI-1).
    str = String(str ?? '');
    if (!str) return '';
    // Use a single regex with a lookup map for better performance
    const htmlEscapeMap = {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#039;'
    };
    return str.replace(/[&<>"']/g, (char) => htmlEscapeMap[char]);
  }

  generateOSINTLinks(value, category) {
    // Check cache first
    const cacheKey = `${value}:${category}`;
    if (this._osintLinksCache.has(cacheKey)) {
      return this._osintLinksCache.get(cacheKey);
    }

    const enc = encodeURIComponent(value);
    // utf8ToBase64 (not raw btoa) so non-Latin1 IOCs (IDN domains, unicode URLs)
    // don't throw and abort the whole result render.
    const b64 = encodeURIComponent(utf8ToBase64(value));
    const links = [];

    // Default OSINT Sources
    // VirusTotal — URLs must use the /gui/url/<base64url-id> report route; the
    // generic /gui/search/<encoded-url> 404s on the encoded slashes. IPs, domains
    // and hashes have no slashes, so search resolves them fine.
    // Host artifacts, identities and secrets (JWT, AWS keys) get no
    // VirusTotal search: it has nothing to match and would leak the value.
    const noVtCategories = ['network', 'file', 'registry', 'host', 'identity', 'cloud', 'fingerprint', 'asn', 'cwe', 'guid', 'token', 'useragent'];
    if (category === 'url') {
      links.push({ name: 'VirusTotal', url: `https://www.virustotal.com/gui/url/${vtUrlId(value)}` });
    } else if (!noVtCategories.includes(category)) {
      links.push({ name: 'VirusTotal', url: `https://www.virustotal.com/gui/search/${enc}` });
    }
    // urlscan
    if (category === 'url' || category === 'domain') {
      links.push({ name: 'urlscan', url: `https://urlscan.io/search/#${enc}` });
    }
    // AbuseIPDB for IPs
    if (category === 'ip') {
      links.push({ name: 'AbuseIPDB', url: `https://www.abuseipdb.com/check/${enc}` });
      links.push({ name: 'ipinfo', url: `https://ipinfo.io/${enc}` });
      links.push({ name: 'IPAddress.to', url: `https://ipaddress.to/lookup/${enc}` });
      // Pulsedive for IPs
      links.push({ name: 'Pulsedive', url: `https://pulsedive.com/indicator/?ioc=${b64}` });
      // Scamalytics public IP fraud report (web page, no API key needed)
      links.push({ name: 'Scamalytics', url: `https://scamalytics.com/ip/${enc}` });
    }
    // Domains: Pulsedive as well
    if (category === 'domain') {
      links.push({ name: 'Pulsedive', url: `https://pulsedive.com/indicator/?ioc=${b64}` });
      links.push({ name: 'ThreatFox', url: `https://threatfox.abuse.ch/browse.php?search=ioc%3A${enc}` });
    }
    // Hashes
    if (category === 'hash') {
      links.push({ name: 'MalwareBazaar', url: `https://bazaar.abuse.ch/browse.php?search=${enc}` });

      // Hybrid Analysis: Direct sample link is more precise
      links.push({ name: 'Hybrid Analysis', url: `https://www.hybrid-analysis.com/sample/${enc}` });
    }
    // URLs: URLhaus and additional checks
    if (category === 'url') {
      links.push({ name: 'URLhaus', url: `https://urlhaus.abuse.ch/browse.php?search=${enc}` });
    }
    if (category === 'ip') {
      links.push({ name: 'Shodan', url: `https://www.shodan.io/host/${enc}` });
    }

    // CVE lookups
    if (category === 'cve') {
      links.push({ name: 'NVD', url: `https://nvd.nist.gov/vuln/detail/${enc}` });
      links.push({ name: 'MITRE', url: `https://cve.mitre.org/cgi-bin/cvename.cgi?name=${enc}` });
      links.push({ name: 'CVE Details', url: `https://www.cvedetails.com/cve/${enc}/` });
      links.push({ name: 'Exploit-DB', url: `https://www.exploit-db.com/search?cve=${enc}` });
    }

    // MITRE ATT&CK Technique lookups
    if (category === 'mitre') {
      const mitreId = value.toUpperCase();
      if (/^TA\d{4}$/.test(mitreId)) {
        links.push({ name: 'MITRE ATT&CK', url: `https://attack.mitre.org/tactics/${enc}/` });
      } else if (/^S\d{4}$/.test(mitreId)) {
        links.push({ name: 'MITRE ATT&CK', url: `https://attack.mitre.org/software/${enc}/` });
      } else if (/^G\d{4}$/.test(mitreId)) {
        links.push({ name: 'MITRE ATT&CK', url: `https://attack.mitre.org/groups/${enc}/` });
      } else {
        // Sub-techniques live at /techniques/T1055/001/, not /techniques/T1055.001/
        links.push({ name: 'MITRE ATT&CK', url: `https://attack.mitre.org/techniques/${enc.replace('.', '/')}/` });
        links.push({ name: 'D3FEND', url: `https://d3fend.mitre.org/offensive-technique/attack/${enc}/` });
      }
    }

    // Cryptocurrency address lookups
    if (category === 'crypto') {
      // Bitcoin (legacy and bech32)
      if (/^(?:[13]|bc1)/.test(value)) {
        links.push({ name: 'Blockchain.com', url: `https://www.blockchain.com/explorer/addresses/btc/${enc}` });
        links.push({ name: 'BlockCypher', url: `https://live.blockcypher.com/btc/address/${enc}/` });
      }
      // Ethereum
      if (value.toLowerCase().startsWith('0x')) {
        links.push({ name: 'Etherscan', url: `https://etherscan.io/address/${enc}` });
        links.push({ name: 'Ethplorer', url: `https://ethplorer.io/address/${enc}` });
      }
      if (/^(?:[LM]|ltc1)/.test(value)) {
        links.push({ name: 'Blockchair', url: `https://blockchair.com/litecoin/address/${enc}` });
      }
      if (/^bitcoincash:/i.test(value)) {
        links.push({ name: 'Blockchair', url: `https://blockchair.com/bitcoin-cash/address/${encodeURIComponent(value.replace(/^bitcoincash:/i, ''))}` });
      }
      if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(value)) {
        links.push({ name: 'Tronscan', url: `https://tronscan.org/#/address/${enc}` });
      }
    }

    // CIDR ranges and IP:port sockets
    if (category === 'network') {
      if (/^[0-9a-f.:]+\/\d{1,3}$/i.test(value)) {
        links.push({ name: 'Hurricane Electric BGP', url: `https://bgp.he.net/net/${value}` });
        links.push({ name: 'Shodan', url: `https://www.shodan.io/search?query=net%3A${enc}` });
      } else {
        const ipPart = value.replace(/:\d{1,5}$/, '');
        links.push({ name: 'Shodan', url: `https://www.shodan.io/host/${encodeURIComponent(ipPart)}` });
      }
    }

    if (category === 'asn') {
      links.push({ name: 'Hurricane Electric BGP', url: `https://bgp.he.net/${enc}` });
      links.push({ name: 'ipinfo', url: `https://ipinfo.io/${enc}` });
    }

    if (category === 'cwe') {
      links.push({ name: 'MITRE CWE', url: `https://cwe.mitre.org/data/definitions/${encodeURIComponent(value.replace(/^CWE-/i, ''))}.html` });
    }

    if (category === 'onion') {
      links.push({ name: 'Ahmia', url: `https://ahmia.fi/search/?q=${enc}` });
    }

    if (category === 'fingerprint') {
      if (/^[0-9a-f]{32}$/i.test(value)) {
        links.push({ name: 'SSLBL JA3', url: `https://sslbl.abuse.ch/ja3-fingerprints/${enc}/` });
      } else if (/^[0-9a-f]{40}$/i.test(value)) {
        links.push({ name: 'crt.sh', url: `https://crt.sh/?sha1=${enc}` });
      } else if (/^[0-9a-f]{64}$/i.test(value)) {
        links.push({ name: 'crt.sh', url: `https://crt.sh/?sha256=${enc}` });
      } else if (/^T1[0-9A-F]{70}$/i.test(value)) {
        links.push({ name: 'MalwareBazaar', url: `https://bazaar.abuse.ch/browse.php?search=tlsh%3A${enc}` });
      }
    }

    // MAC address lookup
    if (category === 'mac') {
      links.push({ name: 'MAC Vendor', url: `https://macvendors.com/query/${enc}` });
      links.push({ name: 'MAC Address Lookup', url: `https://www.macvendorlookup.com/search/${enc}` });
    }

    // Browser extension ID lookups (Chrome Web Store / Edge Add-ons).
    // Opening a tab needs no host permission, so no manifest change.
    if (category === 'extension') {
      links.push({ name: 'Chrome Web Store', url: `https://chromewebstore.google.com/detail/${enc}` });
      links.push({ name: 'Edge Add-ons', url: `https://microsoftedge.microsoft.com/addons/detail/${enc}` });
    }

    // Add custom OSINT sources
    for (const source of this.customOsintSources) {
      if (!source || source.disabled || !this._isSafeOsintUrl(source.url)) continue; // https only (UI-8)
      if (!SocOsintTpl.matchesType(source.types, category)) continue;
      // Placeholders expanded first; the https check runs again on the result.
      const customUrl = SocOsintTpl.buildUrl(source.url, value, category);
      if (customUrl && this._isSafeOsintUrl(customUrl)) {
        links.push({ name: source.name, url: customUrl, custom: true });
      }
    }

    // Cache the result
    this._osintLinksCache.set(cacheKey, links);
    return links;
  }

  // === Defang / Fang ===
  // Defang a single IOC value
  defangSingleIOC(iocValue, itemEl) {
    if (!iocValue || !itemEl) return;
    const defanged = this.defangText(iocValue);
    this._updateIOCValueInItem(itemEl, defanged);
    this.showNotification('IOC defanged', 'success');
  }

  // Refang a single IOC value
  refangSingleIOC(iocValue, itemEl) {
    if (!iocValue || !itemEl) return;
    const fanged = this.fangText(iocValue);
    this._updateIOCValueInItem(itemEl, fanged);
    this.showNotification('IOC refanged', 'success');
  }

  // Internal helper to update the UI for a single IOC item
  _updateIOCValueInItem(itemEl, newValue) {
    const valueEl = itemEl.querySelector('.ioc-value');
    if (!valueEl) return;

    // Store the RAW value. setAttribute and textContent do not HTML-parse their
    // input, so escaping here would corrupt copies (a URL "&" would become
    // "&amp;" on the clipboard) and truncating textContent would corrupt
    // copy-all / export, which read .ioc-value textContent for the full value.
    valueEl.setAttribute('data-copy', newValue);
    valueEl.textContent = newValue;
    valueEl.title = 'Click to copy';

    itemEl.setAttribute('data-value', newValue);
  }

  defangIOCsInInput() {
    const ta = document.getElementById('iocInput');
    if (!ta) return;
    const original = ta.value;
    if (!original) return;
    const defanged = this.defangText(original);
    ta.value = defanged;
  }

  fangIOCsInInput() {
    const ta = document.getElementById('iocInput');
    if (!ta) return;
    const original = ta.value;
    if (!original) return;
    const fanged = this.fangText(original);
    ta.value = fanged;
  }

  deduplicateIOCs() {
    const ta = document.getElementById('iocInput');
    if (!ta) return;
    const lines = ta.value.split('\n');
    // Use Set to remove duplicates (case-insensitive comparison)
    // Note: Preserves the case of the first occurrence, which is standard behavior
    const seen = new Set();
    const unique = [];

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const normalized = trimmed.toLowerCase();
      if (!seen.has(normalized)) {
        seen.add(normalized);
        unique.push(trimmed); // Keep original case of first occurrence
      }
    }

    ta.value = unique.join('\n');
    // Dropped blank lines are cleanup, not removed duplicates
    const removed = lines.filter(line => line.trim()).length - unique.length;
    this.showNotification(`Removed ${removed} duplicate(s)`, 'success');
    if (this.autoAnalyze) {
      this.analyzeIOCs();
    }
  }

  sortIOCs() {
    const ta = document.getElementById('iocInput');
    if (!ta) return;
    const lines = ta.value.split('\n').filter(line => line.trim());
    lines.sort((a, b) => a.trim().localeCompare(b.trim()));
    ta.value = lines.join('\n');
    this.showNotification('IOCs sorted alphabetically', 'success');
    if (this.autoAnalyze) {
      this.analyzeIOCs();
    }
  }

  defangText(text) {
    if (!text) return text;
    let t = text;
    // Protocols - word-bounded so sftp:// is not half-rewritten to sfxp://
    // (fangText reverses each of these, keeping round trips lossless).
    t = t.replace(/\bhttps:\/\//gi, 'hxxps://');
    t = t.replace(/\bhttp:\/\//gi, 'hxxp://');
    t = t.replace(/\bftp(s?):\/\//gi, 'fxp$1://');
    // Dots in hostnames/emails
    t = t.replace(/\./g, '[.]');
    // @ in emails
    t = t.replace(/@/g, '[at]');
    return t;
  }

  deobfuscateText(text) {
    if (!text) return text;
    let t = text;
    // Strip CMD caret escaping: t^h^i^s -> this
    t = t.replace(/\^/g, '');
    // Strip PowerShell backtick escaping: po`wer -> power
    t = t.replace(/`/g, '');
    // Collapse string concatenation: 'a'+'b' or "a"+"b" -> ab
    t = t.replace(/['"]\s*\+\s*['"]/g, '');
    return t;
  }

  fangText(text) {
    if (!text) return text;
    let t = text;
    // Bracketed separators first so the scheme rules below see "://" (EX-4).
    t = t.replace(/\[:\/\/\]|\(:\/\/\)|\{:\/\/\}/g, '://');
    t = t.replace(/\[:\]|\(:\)|\{:\}/g, ':');
    t = t.replace(/\[\/\]|\(\/\)|\{\/\}/g, '/');
    // [.] (.) {.} [dot] (dot) {dot}; a spelled-out " dot " only when bracketed.
    t = t.replace(/\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}/gi, '.');
    // 1.1.1[,]1 - only between digits so prose commas survive.
    t = t.replace(/(\d)\[,\](?=\d)/g, '$1.');
    t = t.replace(/\[\s*(?:at|@)\s*\]|\(\s*(?:at|@)\s*\)|\{\s*(?:at|@)\s*\}/gi, '@');
    // Scheme variants: hxxp, hXXp, h**p, h__p, hxxps, fxp, fxps
    t = t.replace(/\bh(?:xx|\*\*|tt|__)p(s?)(?=:\/\/)/gi, 'http$1');
    t = t.replace(/\bfxp(s?)(?=:\/\/)/gi, 'ftp$1');
    return t;
  }

  extractIOCs(text) {
    const results = [];
    if (!text) return results;
    text = String(text);
    // Hard cap (EX-3): truncate and say so instead of freezing the popup.
    const cap = this.extractMaxChars || 5 * 1024 * 1024;
    this._lastExtractTruncated = text.length > cap;
    if (this._lastExtractTruncated) {
      text = text.slice(0, cap);
      try {
        this.showNotification(`Input is over ${Math.round(cap / 1048576)} MB; only the first ${Math.round(cap / 1048576)} MB was scanned for IOCs`, 'info');
      } catch (e) { /* notification is best effort */ }
    }
    text = this.deobfuscateText(text);

    // Shared state: spans let later types skip text already claimed by a URL
    // (or a quoted path); hosts holds exact URL/email hostnames (EX-2).
    const ctx = { text, spans: { url: [], auth: [], quoted: [] }, hosts: new Set() };
    this._extractUrls(text, results, ctx);
    this._runIocTable(text, results, ctx, this._iocTypeTable());
    this._extractDomains(text, results, ctx);

    return this._dedupeResults(results);
  }

  _addResult(results, type, value, category) {
    if (!value) return;
    
    // Additional validation for specific categories
    if (category === 'domain') {
      if (this.isValidDomain(value)) {
        results.push({ type, value, category });
      }
    } else if (category === 'ip') {
      // isValidIP's IPv4 branch rejects mixed IPv6 (::ffff:1.2.3.4 contains
      // dots); colon-bearing values go straight to the IPv6 validator.
      const valid = value.includes(':') ? this.isValidIPv6(value) : this.isValidIP(value);
      if (valid) {
        results.push({ type, value, category });
      }
    } else {
      results.push({ type, value, category });
    }
  }

  _extractUrls(text, results, ctx) {
    const re = new RegExp(this.patterns.url.source, this.patterns.url.flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      const raw = this._cutUrl(text, m.index, m[0]);
      // Resume right after the cut so 'http://a/1','http://b/2' yields both.
      re.lastIndex = m.index + Math.max(raw.length, 1);
      const parsed = this._parseUrl(raw);
      if (!parsed) continue;
      this._addSpan(ctx, 'url', m.index, m.index + raw.length);
      this._addSpan(ctx, 'auth', m.index, m.index + parsed.authorityLength);
      ctx.hosts.add(parsed.host);
      const row = { type: 'URL', value: parsed.value, category: 'url' };
      if (parsed.tags.length) row.tags = parsed.tags;
      if (parsed.punycode) row.punycode = parsed.punycode;
      results.push(row);
      // Chrome/Edge store detail URLs carry the extension ID as the last path
      // segment; surface it as its own pivot row (_dedupeResults collapses it
      // with a standalone occurrence of the same ID).
      if (/(^|\.)chromewebstore\.google\.com$/i.test(parsed.host) ||
          /(^|\.)microsoftedge\.microsoft\.com$/i.test(parsed.host)) {
        const seg = parsed.value.split(/[?#]/)[0].split('/').filter(Boolean).pop() || '';
        if (/^[a-p]{32}$/.test(seg)) {
          this._addResult(results, 'Extension ID', seg, 'extension');
        }
      }
      // Integer / hex / octal hosts (http://0x7f000001/) -> dotted IPv4.
      const numericIp = this._normalizeNumericHost(parsed.host);
      if (numericIp) {
        results.push({ type: 'IPv4', value: numericIp, category: 'ip', original: parsed.host, tags: ['obfuscated-ip'] });
      }
    }
    // Scheme-less webhook / exfil endpoints (t.me/x, discord.com/api/webhooks/...).
    for (const m of text.matchAll(this.patterns.exfilBare)) {
      if (this._inSpans(ctx.spans.url, m.index)) continue;
      const raw = this._cutUrl(text, m.index, m[0]);
      if (/\/$/.test(raw) && !/ngrok/i.test(raw)) continue;
      const parsed = this._parseUrl('https://' + raw);
      if (!parsed) continue;
      this._addSpan(ctx, 'url', m.index, m.index + raw.length);
      ctx.hosts.add(parsed.host);
      const tags = parsed.tags.includes('exfil') ? parsed.tags : parsed.tags.concat('exfil');
      results.push({ type: 'URL', value: parsed.value, category: 'url', original: raw, tags });
    }
  }

  _extractDomains(text, results, ctx) {
    const hosts = (ctx && ctx.hosts) || new Set();
    const urlSpans = ctx && ctx.spans ? ctx.spans.url : [];
    const seen = new Set();
    for (const m of text.matchAll(this.patterns.domain)) {
      const lower = m[0].toLowerCase();
      // Inside a URL only a nested host counts (?u=evil.com, //evil.com);
      // path segments like /report.pl are not domains.
      if (this._inSpans(urlSpans, m.index)) {
        const before = text.slice(Math.max(0, m.index - 2), m.index);
        if (!/(?:=|\/\/|@)$/.test(before)) continue;
      }
      if (seen.has(lower)) continue;
      seen.add(lower);
      // EX-2: suppress only an exact URL/email hostname (Set lookup), never
      // a substring; evil.com survives next to https://notevil.com/.
      if (hosts.has(lower)) continue;
      if (this._isFilenameLikeDomain(lower)) continue;
      if (!this.isValidDomain(lower)) continue;
      const row = { type: 'Domain', value: lower, category: 'domain' };
      const tags = this._hostTags(lower);
      if (tags.length) row.tags = tags;
      const puny = this._punycodeHost(lower);
      if (puny) row.punycode = puny;
      results.push(row);
    }
  }

  _dedupeResults(results) {
    // Dedupe lives here so every consumer (list, stats, graph, exports, Ask-AI prompt) sees one row per IOC.
    // URLs (host already lowercased, path case kept) and a few case-bearing
    // types dedupe exactly; everything else case-insensitively.
    const seen = new Set();
    const exactTypes = this._caseSensitiveIocTypes || (this._caseSensitiveIocTypes = new Set(['Unix Path', 'JWT', 'User-Agent']));
    return results.filter(r => {
      const v = String(r.value).trim();
      const key = (r.category === 'url' || exactTypes.has(r.type)) ? v : v.toLowerCase();
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  }

  // Helper function to validate domains and reduce false positives
  isValidDomain(domain) {
    if (!domain || domain.length > 253) return false;

    // Cache compiled regex patterns as class properties
    if (!this._domainExcludePatterns) {
      this._domainExcludePatterns = [
        /^[a-z]\.[a-z]$/i, // Single char domains like "a.b"
        /\.(local|localhost|internal|corp|lan)$/i, // Internal domains
        /^\d+\.\d+$/, // Version numbers like 1.2
        /^\d+\.\d+\.\d+$/, // Version numbers like 1.2.3
        /\.(jpg|png|gif|svg|pdf|doc|docx|xls|xlsx|zip|rar|tar|gz)$/i, // File extensions
      ];
      // Unicode labels allowed (EX-6); same ranges as patterns.domain.
      this._labelPattern = /^[a-z0-9\u00c0-\u00d6\u00d8-\u00f6\u00f8-\u024f\u0300-\u036f\u0370-\u03ff\u0400-\u04ff\u0530-\u058f\u0590-\u05ff\u0600-\u06ff\u0900-\u0dff\u0e00-\u0eff\u10a0-\u10ff\u1100-\u11ff\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af-]+$/i;
    }

    const labels = domain.toLowerCase().split('.');
    if (labels.length < 2) return false;
    let tld = labels[labels.length - 1];
    if (/[^\x00-\x7f]/.test(tld)) {
      // Unicode TLD: the IANA list holds the xn-- form.
      const puny = this._punycodeHost(domain.toLowerCase());
      tld = puny ? puny.split('.').pop() : tld;
    }

    // Check against TLD list - use fallback for common TLDs if full list not loaded
    if (this.tlds && this.tlds.size > 100) {
      if (!this.tlds.has(tld)) {
        return false;
      }
    } else {
      // Fallback: accept common TLDs if full list not yet loaded
      const commonTlds = new Set(['com', 'net', 'org', 'edu', 'gov', 'mil', 'io', 'co', 'uk', 'de', 'jp', 'fr', 'au', 'ru', 'ch', 'it', 'nl', 'ca', 'cn', 'br', 'us', 'info', 'biz']);
      if (!commonTlds.has(tld)) {
        return false;
      }
    }

    // Check exclusion patterns
    for (const pattern of this._domainExcludePatterns) {
      if (pattern.test(domain)) {
        return false;
      }
    }

    // Validate each label
    for (const label of labels) {
      if (!label || label.length > 63) return false;
      if (label.startsWith('-') || label.endsWith('-')) return false;
      if (!this._labelPattern.test(label)) return false;
    }

    return true;
  }

  // Helper function to validate IP addresses (IPv4 and IPv6)
  isValidIP(ip) {
    if (!ip) return false;

    // Check if it's an IPv4 address
    if (ip.includes('.')) {
      const parts = ip.split('.');
      if (parts.length !== 4) return false;

      for (const part of parts) {
        const num = parseInt(part, 10);
        if (isNaN(num) || num < 0 || num > 255) return false;
        if (part.length > 1 && part.startsWith('0')) return false;
      }

      if (ip === '0.0.0.0' || ip === '255.255.255.255') return false;
      return true;
    }

    // Check if it's an IPv6 address
    if (ip.includes(':')) {
      return this.isValidIPv6(ip);
    }

    return false;
  }

  // Helper function to validate IPv6 addresses
  isValidIPv6(ip) {
    if (!ip || typeof ip !== 'string') return false;

    // Basic format checks
    if (!ip.includes(':')) return false;
    if (ip.length < 2) return false;

    // Check for zone index (e.g., %eth0) - remove it for validation
    const zoneIndex = ip.indexOf('%');
    const addr = zoneIndex > 0 ? ip.substring(0, zoneIndex) : ip;
    // "::" and other all-zero forms are not indicators (EX-9).
    if (/^[0:]*$/.test(addr)) return false;

    // Handle IPv4-mapped IPv6 addresses (::ffff:192.168.1.1)
    if (addr.includes('.')) {
      const ipv4Part = addr.substring(addr.lastIndexOf(':') + 1);
      if (!this.isValidIP(ipv4Part)) return false;

      // Replace IPv4 part with placeholder for further validation
      const ipv6Part = addr.substring(0, addr.lastIndexOf(':') + 1) + '0:0';
      return this.validateIPv6Hex(ipv6Part);
    }

    return this.validateIPv6Hex(addr);
  }

  // Validate the hex portions of an IPv6 address
  validateIPv6Hex(addr) {
    // Must have exactly one :: or exactly 7 colons
    const doubleColonCount = (addr.match(/::/g) || []).length;
    const colonCount = (addr.match(/:/g) || []).length;

    if (doubleColonCount > 1) return false;  // Can't have more than one ::

    if (doubleColonCount === 1) {
      // With ::, we can have 1-7 colons total
      if (colonCount < 1 || colonCount > 7) return false;
    } else {
      // Without ::, must have exactly 7 colons
      if (colonCount !== 7) return false;
    }

    // Validate each hex group
    const groups = addr.split(':');
    let nonEmptyGroups = 0;

    for (const group of groups) {
      if (group === '') continue;  // Empty group is part of ::
      if (group.length > 4) return false;  // Max 4 hex digits
      if (!/^[0-9a-fA-F]+$/.test(group)) return false;  // Must be hex
      nonEmptyGroups++;
    }

    // With ::, total groups (including implied) must be 8
    if (doubleColonCount === 1) {
      if (nonEmptyGroups >= 8) return false;
    } else {
      // Without ::, must have exactly 8 groups
      if (groups.length !== 8) return false;
    }

    return true;
  }

  // === extract: IOC type table and extraction helpers ===
  // Ordered type table for every regex-driven IOC type except URL and Domain
  // (those need cross-type host logic, see _extractUrls/_extractDomains).
  // Order is dedupe priority: _dedupeResults keeps the first row per value,
  // so labelled/specific types (JA3, cert thumbprint, KV fields) precede the
  // generic hash/path rows they would otherwise duplicate.
  // Entry: { type, category, re, norm?, validate?(m, ctx), skip?: [spanKey], mark?: spanKey }
  // validate returns null to drop, or {value, type?, category?, ...extra} (or an array).
  _iocTypeTable() {
    if (this._iocTable) return this._iocTable;
    const P = this.patterns;
    const up = v => v.toUpperCase();
    const low = v => v.toLowerCase();
    this._iocTable = [
      { type: 'Hostname', category: 'host', re: P.kvField, validate: (m, ctx) => this._validateKvField(m, ctx) },
      { type: 'JA3', category: 'fingerprint', re: P.ja3, validate: m => ({ type: m[1].toLowerCase() === 'ja3s' ? 'JA3S' : 'JA3', value: m[2].toLowerCase() }) },
      { type: 'Cert Thumbprint', category: 'fingerprint', re: P.certThumbprint, mark: 'thumbprint', validate: m => ({ value: m[1].replace(/:/g, '').toLowerCase() }) },
      { type: 'User-Agent', category: 'useragent', re: P.userAgent, validate: m => this._cleanUserAgent(m[1] || m[2]) },
      { type: 'ASN', category: 'asn', re: P.asn, validate: m => this._validateAsn(m[1] || m[2]) },
      { type: 'IPv4', category: 'ip', re: P.ipv4, validate: (m, ctx) => this._validateIPv4Match(m, ctx) },
      { type: 'IPv4', category: 'ip', re: P.labelledIntIp, validate: m => this._validateLabelledIntIp(m[1]) },
      { type: 'IPv6', category: 'ip', re: P.ipv6, validate: (m, ctx) => this._validateIPv6Match(m, ctx) },
      // EX-5: an email inside a URL authority is userinfo, not a mailbox.
      { type: 'Email', category: 'email', re: P.email, skip: ['auth'], validate: (m, ctx) => {
        ctx.hosts.add(m[0].slice(m[0].lastIndexOf('@') + 1).toLowerCase());
        return { value: m[0] };
      } },
      { type: 'CVE', category: 'cve', re: P.cve, norm: up },
      { type: 'CWE', category: 'cwe', re: P.cwe, norm: up },
      { type: 'MITRE', category: 'mitre', re: P.mitre, norm: up },
      { type: 'MITRE Tactic', category: 'mitre', re: P.mitreTactic },
      { type: 'MITRE Software', category: 'mitre', re: P.mitreSoftware },
      { type: 'MITRE Group', category: 'mitre', re: P.mitreGroup },
      { type: 'Bitcoin', category: 'crypto', re: P.btc, validate: m => (m[0].startsWith('bc1') || [0, 5].includes(this._base58CheckVersion(m[0]))) ? { value: m[0] } : null },
      { type: 'Litecoin', category: 'crypto', re: P.ltc, validate: m => (m[0].startsWith('ltc1') || [48, 50].includes(this._base58CheckVersion(m[0]))) ? { value: m[0] } : null },
      { type: 'Bitcoin Cash', category: 'crypto', re: P.bch, norm: low },
      { type: 'Tron', category: 'crypto', re: P.trx, validate: m => this._base58CheckVersion(m[0]) === 0x41 ? { value: m[0] } : null },
      { type: 'Monero', category: 'crypto', re: P.xmr },
      { type: 'Ethereum', category: 'crypto', re: P.eth, norm: low },
      { type: 'MAC', category: 'mac', re: P.mac, skip: ['thumbprint'], norm: up },
      { type: 'Extension ID', category: 'extension', re: P.extensionId },
      { type: 'JWT', category: 'token', re: P.jwt },
      { type: 'AWS Access Key', category: 'cloud', re: P.awsAccessKey },
      { type: 'AWS ARN', category: 'cloud', re: P.awsArn, validate: m => ({ value: this._trimTrailing(m[0]) }) },
      { type: 'AWS Instance ID', category: 'cloud', re: P.awsInstanceId },
      { type: 'SID', category: 'identity', re: P.sid },
      { type: 'GUID', category: 'guid', re: P.guid, norm: up },
      { type: 'Windows Path', category: 'file', re: P.quotedPath, skip: ['url'], mark: 'quoted', validate: m => this._validateQuotedPath(m[2]) },
      { type: 'Registry Key', category: 'registry', re: P.registry, skip: ['quoted'], validate: m => ({ value: this._trimTrailing(m[0]) }) },
      { type: 'Named Pipe', category: 'file', re: P.namedPipe, skip: ['quoted'], validate: m => ({ value: this._trimTrailing(m[0]) }) },
      { type: 'Windows Path', category: 'file', re: P.winPath, skip: ['quoted', 'url'], validate: (m, ctx) => this._validatePathMatch(m, ctx) },
      { type: 'Unix Path', category: 'file', re: P.unixPath, skip: ['quoted', 'url'], validate: (m, ctx) => this._validatePathMatch(m, ctx) },
      { type: 'Filename', category: 'file', re: P.filename, skip: ['quoted', 'url'], validate: m => this._validateFilename(m[0]) },
      { type: 'TLSH', category: 'fingerprint', re: P.tlsh, norm: up },
      { type: 'ssdeep', category: 'fingerprint', re: P.ssdeep, validate: m => this._validateSsdeep(m) },
      { type: 'JA4', category: 'fingerprint', re: P.ja4, norm: low },
      { type: 'SHA512', category: 'hash', re: P.sha512, norm: low },
      // SHA384 has no hash-lookup provider; kept out of the enrichable 'hash' category.
      { type: 'SHA384', category: 'fingerprint', re: P.sha384, norm: low },
      { type: 'SHA256', category: 'hash', re: P.sha256, norm: low },
      { type: 'SHA1', category: 'hash', re: P.sha1, norm: low },
      { type: 'MD5', category: 'hash', re: P.md5, norm: low },
      { type: 'Onion', category: 'onion', re: P.onion, skip: ['url'], norm: low },
    ];
    return this._iocTable;
  }

  _runIocTable(text, results, ctx, table) {
    for (const entry of table) {
      for (const m of text.matchAll(entry.re)) {
        if (entry.skip && entry.skip.some(k => this._inSpans(ctx.spans[k], m.index))) continue;
        const out = entry.validate ? entry.validate(m, ctx) : { value: entry.norm ? entry.norm(m[0]) : m[0] };
        if (!out) continue;
        let added = false;
        for (const o of Array.isArray(out) ? out : [out]) {
          if (!o || !o.value) continue;
          results.push(Object.assign({ type: entry.type, category: entry.category }, o));
          added = true;
        }
        if (added && entry.mark) this._addSpan(ctx, entry.mark, m.index, m.index + m[0].length);
      }
    }
  }

  _addSpan(ctx, key, start, end) {
    const list = ctx.spans[key] || (ctx.spans[key] = []);
    if (list.length && list[list.length - 1][0] > start) list.unsorted = true;
    list.push([start, end]);
  }

  // Binary search over [start, end) spans: is idx inside any of them?
  _inSpans(spans, idx) {
    if (!spans || !spans.length) return false;
    if (spans.unsorted) {
      spans.sort((a, b) => a[0] - b[0]);
      spans.unsorted = false;
    }
    let lo = 0;
    let hi = spans.length - 1;
    let hit = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (spans[mid][0] <= idx) { hit = mid; lo = mid + 1; } else hi = mid - 1;
    }
    return hit >= 0 && idx < spans[hit][1];
  }

  // EX-1: strip trailing sentence punctuation and unbalanced closers, keep
  // balanced ones (https://x.com/a(b)c).
  _trimTrailing(value) {
    let v = value;
    const openers = { ')': '(', ']': '[', '}': '{', '>': '<' };
    for (;;) {
      if (!v) return v;
      const last = v[v.length - 1];
      if (/[.,;:!?'"\u201d\u2019\u00bb\u203a\u2026]/.test(last)) { v = v.slice(0, -1); continue; }
      const open = openers[last];
      if (open) {
        let balance = 0;
        for (const ch of v) {
          if (ch === open) balance++;
          else if (ch === last) balance--;
        }
        if (balance < 0) { v = v.slice(0, -1); continue; }
      }
      return v;
    }
  }

  // A URL opened by a quote ends at the matching quote ('http://x/a.ps1').
  _cutUrl(text, index, raw) {
    const closers = { '"': '"', "'": "'", '\u201c': '\u201d', '\u2018': '\u2019', '\u00ab': '\u00bb' };
    const closer = index > 0 ? closers[text[index - 1]] : null;
    let v = raw;
    if (closer) {
      const k = v.indexOf(closer);
      if (k > 0) v = v.slice(0, k);
    }
    return this._trimTrailing(v);
  }

  // Parse a candidate URL; returns null when there is no usable host.
  // The host (not userinfo, not path) is lowercased for dedupe (EX-9).
  _parseUrl(raw) {
    const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i.exec(raw);
    if (!m) return null;
    const scheme = m[1].toLowerCase();
    const authority = m[2];
    const at = authority.lastIndexOf('@');
    const userinfo = at >= 0 ? authority.slice(0, at + 1) : '';
    const hostport = authority.slice(at + 1);
    let host = hostport;
    let port = '';
    if (hostport.startsWith('[')) {
      const end = hostport.indexOf(']');
      if (end < 0) return null;
      host = hostport.slice(0, end + 1);
      port = hostport.slice(end + 1);
    } else {
      const colon = hostport.lastIndexOf(':');
      if (colon >= 0) { host = hostport.slice(0, colon); port = hostport.slice(colon); }
    }
    if (port && !/^:\d{1,5}$/.test(port)) return null;
    // file:///etc/passwd has no host: not a network IOC.
    if (!host) return null;
    if (!/^(?:\[[0-9a-z:.%]+\]|[\w.~%\u00c0-\uffff-]+)$/i.test(host) || !/[a-z0-9\u00c0-\uffff]/i.test(host)) return null;
    const hostLower = host.toLowerCase();
    const rest = raw.slice(m[0].length);
    const value = `${scheme}://${userinfo}${hostLower}${port}${rest}`;
    const bareHost = hostLower.replace(/^\[|\]$/g, '');
    return {
      value,
      host: bareHost,
      authorityLength: m[0].length,
      tags: this._urlTags(scheme, bareHost, rest),
      punycode: this._punycodeHost(bareHost)
    };
  }

  _hostTags(host) {
    const tags = [];
    if (/(?:^|\.)(?:blob\.core\.windows\.net|s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|storage\.googleapis\.com)$/.test(host)) tags.push('cloud-storage');
    if (/(?:^|\.)ngrok(?:-free)?\.(?:io|app|dev)$|^transfer\.sh$/.test(host)) tags.push('exfil');
    return tags;
  }

  // Tags for webhook / exfil endpoints, mining pools and cloud storage URLs.
  _urlTags(scheme, host, rest) {
    const tags = this._hostTags(host);
    const hp = host + rest.toLowerCase();
    if (!tags.includes('exfil') &&
        /^(?:(?:www\.)?discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot|t\.me\/|telegram\.me\/|(?:www\.)?pastebin\.com\/)/.test(hp)) {
      tags.push('exfil');
    }
    if (scheme === 's3' || scheme === 'gs') { if (!tags.includes('cloud-storage')) tags.push('cloud-storage'); }
    if (scheme.startsWith('stratum')) tags.push('mining-pool');
    return tags;
  }

  // Unicode host -> xn-- form (metadata only; the Unicode value is kept).
  _punycodeHost(host) {
    if (!host || !/[^\x00-\x7f]/.test(host)) return null;
    try {
      const h = new URL(`http://${host}/`).hostname;
      return h && h !== host ? h : null;
    } catch (e) {
      return null;
    }
  }

  // http://0x7f000001/, http://2130706433/, http://0177.0.0.1/ -> dotted IPv4.
  _normalizeNumericHost(host) {
    if (!host || !/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(host)) return null;
    if (this.isValidIP(host)) return null; // already canonical dotted-decimal
    try {
      const h = new URL(`http://${host}/`).hostname;
      return /^\d+\.\d+\.\d+\.\d+$/.test(h) && this.isValidIP(h) ? h : null;
    } catch (e) {
      return null;
    }
  }

  // ip=0x7f000001 / dst: 2130706433 (labelled only; bare integers are too noisy).
  _validateLabelledIntIp(raw) {
    const n = /^0x/i.test(raw) ? parseInt(raw.slice(2), 16) : Number(raw);
    if (!Number.isFinite(n) || n < 0 || n > 0xffffffff) return null;
    const ip = [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
    return this.isValidIP(ip) ? { value: ip, original: raw, tags: ['obfuscated-ip'] } : null;
  }

  _validateIPv4Match(m, ctx) {
    const v = m[0];
    const i = m.index;
    const end = i + v.length;
    const text = ctx.text;
    if (!this.isValidIP(v)) return null;
    // EX-9: part of a longer dotted run (1.2.3.4.5, OIDs) or a version string.
    if (/^\.\d/.test(text.slice(end, end + 2))) return null;
    if (i >= 2 && /\d\.$/.test(text.slice(i - 2, i))) return null;
    if (/(?:^|[^a-z])(?:v|ver|version|build|release|rev|revision|firmware|fw)\.?[\s:=#]*$/i.test(text.slice(Math.max(0, i - 16), i))) return null;
    const inUrl = this._inSpans(ctx.spans.url, i);
    const tail = text.slice(end, end + 7);
    // EX-8: CIDR is its own row; the network address is not a host IOC.
    const cidr = /^\/(\d{1,2})(?!\d)/.exec(tail);
    if (cidr && !inUrl && Number(cidr[1]) <= 32) {
      return { type: 'CIDR', category: 'network', value: `${v}/${Number(cidr[1])}` };
    }
    const out = [{ value: v }];
    // EX-8: IP:port keeps the bare IP (enrichable) and adds an IP:Port row.
    const port = /^:(\d{1,5})(?!\d)/.exec(tail);
    if (port && !inUrl && Number(port[1]) > 0 && Number(port[1]) <= 65535) {
      out.push({ type: 'IP:Port', category: 'network', value: `${v}:${Number(port[1])}`, ip: v, port: Number(port[1]) });
    }
    return out;
  }

  _validateIPv6Match(m, ctx) {
    const v = m[0];
    if (!this.isValidIPv6(v)) return null;
    const end = m.index + v.length;
    // Code scope operators look like compressed IPv6: std::vector, a::b,
    // [Convert]::FromBase64String, arn:aws:s3:::bucket. Reject a candidate
    // glued to identifier characters, any ':::' run, and short all-letter
    // forms (real addresses with fewer than 3 groups carry a digit: ::1, fe80::1).
    const prev = m.index > 0 ? ctx.text[m.index - 1] : '';
    const next = ctx.text[end] || '';
    if (/[A-Za-z_\])]/.test(prev) || /[G-Zg-z_(]/.test(next)) return null;
    if (/:::/.test(ctx.text.slice(Math.max(0, m.index - 1), end + 1))) return null;
    const groups = v.split('%')[0].split(':').filter(Boolean).length;
    if (groups < 3 && !/\d/.test(v)) return null;
    const cidr = /^\/(\d{1,3})(?!\d)/.exec(ctx.text.slice(end, end + 5));
    if (cidr && Number(cidr[1]) <= 128 && !this._inSpans(ctx.spans.url, m.index)) {
      return { type: 'CIDR', category: 'network', value: `${v.toLowerCase()}/${Number(cidr[1])}` };
    }
    return { value: v.toLowerCase() };
  }

  _validateAsn(digits) {
    const n = Number(digits);
    if (!Number.isFinite(n) || n < 1 || n > 4294967295) return null;
    return { value: `AS${n}` };
  }

  _cleanUserAgent(raw) {
    if (!raw) return null;
    // Unquoted values end at the next key=value field or a tab.
    let v = raw.split(/\t|\s+[A-Za-z_][\w.-]*=/)[0].trim();
    v = v.replace(/["',;]+$/, '').trim();
    if (v.length < 3 || !/[A-Za-z]/.test(v)) return null;
    return { value: v };
  }

  // Hostname= / User= / Image= style alert fields -> Hostname / Username / FilePath.
  _validateKvField(m, ctx) {
    if (this._inSpans(ctx.spans.url, m.index)) return null;
    const key = m[1].toLowerCase();
    let v = (m[2] || m[3] || m[4] || '').trim();
    if (!v || /^(?:-|n\/a|null|none|unknown)$/i.test(v)) return null;
    if (['hostname', 'computer', 'computername', 'devicename', 'workstationname'].includes(key)) {
      v = this._trimTrailing(v);
      if (!/^[\w.-]{1,255}$/.test(v)) return null;
      // A public FQDN belongs to the Domain extractor (enrichable).
      if (this.isValidDomain(v.toLowerCase())) return null;
      return { type: 'Hostname', category: 'host', value: v };
    }
    if (['subjectusername', 'targetusername', 'username', 'user', 'accountname'].includes(key)) {
      v = this._trimTrailing(v);
      if (!v || v.length > 104 || /[=<>]/.test(v)) return null;
      return { type: 'Username', category: 'identity', value: v };
    }
    // Image / ParentImage / ...: unquoted values may still hold a known
    // spaced segment (C:\Program Files\...), so re-match with the path regex.
    if (m[4]) {
      const sticky = this._winPathSticky || (this._winPathSticky = new RegExp(this.patterns.winPath.source, 'y'));
      sticky.lastIndex = m.index + m[0].length - m[4].length;
      const pm = sticky.exec(ctx.text);
      if (pm && pm[0].length > v.length) v = pm[0];
    }
    v = this._trimTrailing(v);
    if (!/^(?:[A-Za-z]:\\|\\\\|%[A-Za-z_][\w()]*%\\|\/)/.test(v)) return null;
    return { type: 'FilePath', category: 'file', value: v };
  }

  _validateQuotedPath(v) {
    // Only quoted paths that need the quotes (contain spaces) and are not a
    // whole command line ("C:\x.exe /c whoami").
    if (!/\s/.test(v) || /\s[-/]\S/.test(v)) return null;
    const value = v.trim();
    if (/^(?:HKLM|HKCU|HKCR|HKCC|HKU|HKEY_)/i.test(value)) return { type: 'Registry Key', category: 'registry', value };
    if (/^\\\\\.\\pipe\\/i.test(value)) return { type: 'Named Pipe', category: 'file', value };
    if (value.startsWith('/')) return { type: 'Unix Path', category: 'file', value };
    return { value };
  }

  _validatePathMatch(m, ctx) {
    let v = m[0];
    // Cut at a closing quote when the path was opened by one.
    const prev = m.index > 0 ? ctx.text[m.index - 1] : '';
    if ((prev === '"' || prev === "'") && v.includes(prev)) v = v.slice(0, v.indexOf(prev));
    v = this._trimTrailing(v);
    if (v.startsWith('/')) {
      // Root plus at least one more segment (/tmp/x, not /tmp/).
      if (!/^\/(?:dev\/shm|[^/]+)\/[^/]/.test(v)) return null;
    } else if (/^[A-Za-z]:\\$|^%[^%]+%\\$/.test(v)) {
      return null;
    }
    return { value: v };
  }

  // EX-9: filename-like stems (readme, config, setup, lib*) on extensions
  // that double as TLDs (.md .sh .so .py ...).
  _looksLikeFilenameStem(stem) {
    return /^(?:lib[a-z0-9-]*|readme|changelog|license|licence|contributing|config|configure|setup|install|installer|uninstall|index|main|build|make|run|start|stop|test|tests|update|upgrade|script|scripts|deploy|init|entrypoint|docker-entrypoint|bootstrap|app|util|utils|helper|helpers|server|client|package|manage|settings|models|views|mod|notes|todo|agents|claude|payload|exploit|shell|backdoor|miner|dropper|loader|stager|launcher|cmd|run-[a-z0-9-]+|start-[a-z0-9-]+|install-[a-z0-9-]+)$/.test(stem);
  }

  _isFilenameLikeDomain(domain) {
    const labels = domain.split('.');
    if (labels.length !== 2) return false;
    const fileExtTlds = this._fileExtTlds || (this._fileExtTlds = new Set(['md', 'sh', 'so', 'py', 'rs', 'pl', 'ps', 'pm', 'app', 'one', 'mov', 'cc', 'zip']));
    return fileExtTlds.has(labels[1]) && this._looksLikeFilenameStem(labels[0]);
  }

  _validateFilename(v) {
    const lower = v.toLowerCase();
    const labels = lower.split('.');
    const ext = labels[labels.length - 1];
    // Product names, not files.
    if (ext === 'js' && /^(?:node|next|nuxt|vue|react|angular|express|three|d3|chart|ember|backbone|socket\.io|moment|p5|anime|alpine|solid|deno|nest|meteor|knockout|handlebars|underscore|require|ext|preact|svelte)\.js$/.test(lower)) return null;
    // .sh / .app / .one are also TLDs: only a filename-looking stem counts.
    if (['sh', 'app', 'one'].includes(ext) && !(labels.length === 2 && (this._looksLikeFilenameStem(labels[0]) || labels[0].includes('_')))) return null;
    return { value: v };
  }

  _validateSsdeep(m) {
    const block = Number(m[1]);
    const unit = block / 3;
    // Block sizes are 3 * 2^n; chunk must carry letters (rules out timestamps).
    if (!Number.isInteger(unit) || unit < 1 || (unit & (unit - 1)) !== 0) return null;
    if (m[2].length < 6 || !/[A-Za-z]/.test(m[2])) return null;
    return { value: m[0] };
  }

  // Base58Check (BTC/LTC legacy, TRX): version byte, or -1 when the
  // checksum fails. Cuts random base58-shaped false positives.
  _base58CheckVersion(addr) {
    const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    const bytes = [];
    for (const ch of addr) {
      let carry = alphabet.indexOf(ch);
      if (carry < 0) return -1;
      for (let j = 0; j < bytes.length; j++) {
        carry += bytes[j] * 58;
        bytes[j] = carry & 0xff;
        carry >>= 8;
      }
      while (carry) { bytes.push(carry & 0xff); carry >>= 8; }
    }
    for (const ch of addr) { if (ch === '1') bytes.push(0); else break; }
    const data = Uint8Array.from(bytes.reverse());
    if (data.length !== 25) return -1;
    const payload = data.slice(0, 21);
    const check = this._sha256(this._sha256(payload));
    for (let i = 0; i < 4; i++) if (check[i] !== data[21 + i]) return -1;
    return data[0];
  }

  // Synchronous SHA-256 (crypto.subtle is async; extraction is sync).
  _sha256(data) {
    const K = this._sha256K || (this._sha256K = Uint32Array.from([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]));
    const len = data.length;
    const total = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    buf.set(data);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 4, (len * 8) >>> 0);
    dv.setUint32(total - 8, Math.floor((len * 8) / 0x100000000));
    const H = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const W = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let i = 0; i < 64; i++) {
        const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i]);
    return out;
  }
  // === end extract ===

  // === Window controls ===
  // Single reconciler for layout-affecting body classes.
  applyWindowLayout() {
    document.body.classList.toggle('floating', this.floatMode);
    document.body.classList.toggle('panel', this.panelMode);
    document.body.classList.toggle('nav-sidebar', this.navLayout === 'sidebar');
  }

  clampWindowSize(width, height, minW = 380, minH = 420, maxW = 2400, maxH = 1600) {
    const clamp = (v, min, max) => Math.min(max, Math.max(min, Math.round(Number(v) || 0)));
    return { width: clamp(width, minW, maxW), height: clamp(height, minH, maxH) };
  }

  // Drag grip that resizes the floating window. Geometry is persisted by the
  // background's onBoundsChanged listener — Firefox lacks it, so size is
  // simply not remembered there.
  _setupResizeGrip() {
    const grip = document.getElementById('floatResizeGrip');
    if (!grip || !this.floatMode) return;
    let dragging = false;
    let startX = 0, startY = 0, startW = 0, startH = 0;
    let inFlight = null;
    let lastTarget = null;
    const applySize = (width, height) => {
      if (inFlight) { lastTarget = { width, height }; return; }
      inFlight = Promise.resolve(chrome.windows?.update(this._floatWindowId, { width, height }))
        .catch(() => {})
        .finally(() => {
          inFlight = null;
          // Moves that arrived mid-flight are coalesced into one final update.
          if (dragging && lastTarget) {
            const { width: w, height: h } = lastTarget;
            lastTarget = null;
            applySize(w, h);
          }
        });
    };
    grip.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      dragging = true;
      startX = e.clientX;
      startY = e.clientY;
      startW = window.innerWidth;
      startH = window.innerHeight;
      try { grip.setPointerCapture(e.pointerId); } catch (err) { /* best-effort */ }
      e.preventDefault();
    });
    grip.addEventListener('pointermove', (e) => {
      if (!dragging) return;
      const { width, height } = this.clampWindowSize(
        startW + (e.clientX - startX),
        startH + (e.clientY - startY)
      );
      applySize(width, height);
    });
    const endDrag = (e) => {
      if (!dragging) return;
      dragging = false;
      try { grip.releasePointerCapture(e.pointerId); } catch (err) { /* not captured */ }
    };
    grip.addEventListener('pointerup', endDrag);
    grip.addEventListener('pointercancel', endDrag);
  }

  async toggleFloat() {
    try {
      const response = await chrome.runtime.sendMessage({ action: 'toggleFloat' });
      if (response && response.success) {
        if (response.action === 'opened') {
          this.showNotification('Floating window opened', 'success');
          // Close the popup after a short delay
          setTimeout(() => window.close(), 500);
        } else if (response.action === 'closed') {
          this.showNotification('Floating window closed', 'info');
        }
      }
    } catch (e) {
      this.showNotification('Error toggling floating window', 'error');
    }
  }

  // Chrome side panel (feature-detected; Firefox has no chrome.sidePanel).
  // open() requires a user gesture and the target window id.
  async _openSidePanel() {
    if (!chrome.sidePanel?.open || !chrome.windows?.getCurrent) return;
    try {
      const win = await chrome.windows.getCurrent();
      if (win) await chrome.sidePanel.open({ windowId: win.id });
    } catch (e) {
      this.showNotification('Error opening the side panel', 'error');
    }
  }

  closeWindow() {
    window.close();
  }

  // === Custom OSINT Sources Management ===
  async loadCustomOsintSources() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get(['customOsintSources'], (res) => {
          const stored = Array.isArray(res.customOsintSources) ? res.customOsintSources : [];
          // Stored sources are re-validated on load (UI-8): an old or
          // hand-edited javascript:/http: template is disabled, not rendered.
          let disabled = 0;
          this.customOsintSources = stored
            .filter((src) => src && typeof src === 'object')
            .map((src) => {
              const safe = this._isSafeOsintUrl(src.url);
              if (!safe) disabled++;
              return Object.assign(SocOsintTpl.migrateSource(src), { disabled: !safe });
            });
          if (disabled) {
            this.showNotification(`${disabled} custom OSINT source(s) disabled: only https:// URLs are allowed. Edit them in Settings.`, 'error');
          }
          resolve();
        });
      } catch (e) {
        console.error('Failed to load custom OSINT sources:', e);
        this.customOsintSources = [];
        resolve();
      }
    });
  }

  saveCustomOsintSources() {
    try {
      this._storageSet({ customOsintSources: this.customOsintSources }, 'Failed to save OSINT sources');
      // Clear OSINT links cache when custom sources change
      this._osintLinksCache.clear();
      // Update bulk preference selector to reflect current custom sources
      this.updateBulkPreferenceOptions();
    } catch (e) {
      console.error('Failed to save custom OSINT sources:', e);
    }
  }

  // Move a custom OSINT source up or down in the list
  moveCustomOsintSource(index, direction) {
    const newIndex = index + direction;
    if (newIndex < 0 || newIndex >= this.customOsintSources.length) return;
    const item = this.customOsintSources.splice(index, 1)[0];
    this.customOsintSources.splice(newIndex, 0, item);
    this.saveCustomOsintSources();
    this.displayCustomOsintSources();
    this.showNotification('OSINT source order updated', 'success');
  }

  // Make a custom OSINT source the default bulk preference
  makeCustomDefault(index) {
    const source = this.customOsintSources[index];
    if (!source) return;
    const name = source.name;
    // Persist as bulkLinkPreference
    chrome.storage.local.get(['socSettings'], (res) => {
      const s = res.socSettings || {};
      s.bulkLinkPreference = name;
      this._storageSet({ socSettings: s }, 'Failed to save the link preference').then((ok) => {
        if (!ok) return;
        // Update select if present
        const sel = document.getElementById('bulkLinkPreference');
        if (sel) sel.value = name;
        this.showNotification(`${name} set as preferred link`, 'success');
      });
    });
  }

  // Update the bulk preference select element to include current custom sources
  updateBulkPreferenceOptions() {
    const sel = document.getElementById('bulkLinkPreference');
    if (!sel) return;

    // Preserve current selection
    const current = sel.value;

    // Keep base/default options (first group)
    const baseOptions = [
      { v: 'VirusTotal', t: 'VirusTotal' },
      { v: 'urlscan', t: 'urlscan' },
      { v: 'AbuseIPDB', t: 'AbuseIPDB' },
      { v: 'Pulsedive', t: 'Pulsedive' },
      { v: 'Shodan', t: 'Shodan' },
      { v: 'ThreatFox', t: 'ThreatFox' },
      { v: 'MalwareBazaar', t: 'MalwareBazaar' },
      { v: 'URLhaus', t: 'URLhaus' },
      { v: 'Hybrid Analysis', t: 'Hybrid Analysis' },
      { v: 'CustomFirst', t: 'Custom (first)' }
    ];

    // Build new options list
    sel.innerHTML = '';
    for (const o of baseOptions) {
      const opt = document.createElement('option');
      opt.value = o.v;
      opt.textContent = o.t;
      sel.appendChild(opt);
    }

    if (this.customOsintSources && this.customOsintSources.length > 0) {
      // Separator (disabled)
      const sep = document.createElement('option');
      sep.disabled = true;
      sep.textContent = '--- Custom Sources ---';
      sel.appendChild(sep);

      // Add each custom source by name in current order
      for (const src of this.customOsintSources) {
        const opt = document.createElement('option');
        opt.value = src.name;
        opt.textContent = `Custom: ${src.name}`;
        sel.appendChild(opt);
      }
    }

    // Restore previous selection if possible
    try { sel.value = current; } catch (e) { /* ignore */ }
  }

  displayCustomOsintSources() {
    const container = document.getElementById('osintSourcesList');
    if (!container) return;

    if (this.customOsintSources.length === 0) {
      container.innerHTML = `
        <div class="empty-state">
          <i class="fa-solid fa-globe"></i>
          <div>No custom OSINT sources configured</div>
          <div class="empty-state-sub">Add your first source to get started</div>
        </div>
      `;
      return;
    }

    const html = this.customOsintSources.map((source, index) => `
      <div class="osint-source-item" draggable="true" data-osint-index="${index}">
        <div class="osint-source-header">
          <div class="osint-source-name">${this.escapeHtml(source.name)}</div>
          ${source.disabled ? '<div class="osint-source-type is-disabled" title="Only https:// URLs are allowed. Edit the source to re-enable it.">disabled: https only</div>' : ''}
          <div class="osint-source-type">${this.escapeHtml(SocOsintTpl.typesLabel(source.types))}</div>
        </div>
        <div class="osint-source-url">${this.escapeHtml(source.url)}</div>
        <div class="osint-source-actions">
          <button class="btn btn-secondary btn-small" data-osint-action="edit"><i class="fa-solid fa-edit"></i> Edit</button>
          <button class="btn btn-secondary btn-small" data-osint-action="up"><i class="fa-solid fa-arrow-up"></i> Up</button>
          <button class="btn btn-secondary btn-small" data-osint-action="down"><i class="fa-solid fa-arrow-down"></i> Down</button>
          <button class="btn btn-secondary btn-small" data-osint-action="default"><i class="fa-solid fa-star"></i> Make default</button>
          <button class="btn btn-secondary btn-small" data-osint-action="delete"><i class="fa-solid fa-trash"></i> Delete</button>
        </div>
      </div>
    `).join('');

    container.innerHTML = html;

    // Event delegation — MV3 extension-page CSP blocks inline onclick handlers.
    if (this._osintListClickHandler) {
      container.removeEventListener('click', this._osintListClickHandler);
    }
    this._osintListClickHandler = (e) => {
      const btn = e.target.closest('[data-osint-action]');
      if (!btn) return;
      const item = btn.closest('.osint-source-item');
      if (!item) return;
      const index = parseInt(item.dataset.osintIndex, 10);
      if (!Number.isFinite(index)) return;
      switch (btn.dataset.osintAction) {
        case 'edit': this.editCustomOsintSource(index); break;
        case 'up': this.moveCustomOsintSource(index, -1); break;
        case 'down': this.moveCustomOsintSource(index, 1); break;
        case 'default': this.makeCustomDefault(index); break;
        case 'delete': this.deleteCustomOsintSource(index); break;
      }
    };
    container.addEventListener('click', this._osintListClickHandler);

    // Also refresh bulk preference options to include current custom sources
    this.updateBulkPreferenceOptions();

    // Setup drag-and-drop handlers for items
    const items = Array.from(container.querySelectorAll('.osint-source-item'));
    items.forEach(item => {
      item.addEventListener('dragstart', (e) => {
        item.classList.add('dragging');
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/osint-index', item.dataset.osintIndex || '');
      });

      item.addEventListener('dragover', (e) => {
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
      });

      item.addEventListener('drop', (e) => {
        e.preventDefault();
        const srcIdx = parseInt(e.dataTransfer.getData('text/osint-index'), 10);
        const dstIdx = parseInt(item.dataset.osintIndex, 10);
        if (!Number.isFinite(srcIdx) || !Number.isFinite(dstIdx)) return;
        if (srcIdx === dstIdx) return;
        // Reorder array: move src to position of dst
        const srcItem = this.customOsintSources.splice(srcIdx, 1)[0];
        // If source comes before destination and we removed it, destination index decreases by 1
        const insertIndex = (srcIdx < dstIdx) ? dstIdx - 1 : dstIdx;
        this.customOsintSources.splice(insertIndex, 0, srcItem);
        this.saveCustomOsintSources();
        this.displayCustomOsintSources();
      });

      item.addEventListener('dragend', () => {
        item.classList.remove('dragging');
      });
    });
  }

  addCustomOsintSource() {
    this.showOsintEditor();
  }

  editCustomOsintSource(index) {
    const source = this.customOsintSources[index];
    if (!source) return;

    this.showOsintEditor(source, index);
  }

  deleteCustomOsintSource(index) {
    if (confirm('Are you sure you want to delete this OSINT source?')) {
      this.customOsintSources.splice(index, 1);
      this.saveCustomOsintSources();
      this.displayCustomOsintSources();
      this.showNotification('OSINT source deleted', 'success');
    }
  }

  showOsintEditor(source = null, editIndex = null) {
    const editor = document.getElementById('osintEditor');
    const nameInput = document.getElementById('osintNameInput');
    const urlInput = document.getElementById('osintUrlInput');

    if (source) {
      nameInput.value = source.name;
      urlInput.value = source.url;
    } else {
      nameInput.value = '';
      urlInput.value = '';
    }
    this._osintRenderTypePicker(source ? source.types : 'all');

    editor.style.display = 'block';
    editor.dataset.editIndex = editIndex !== null ? editIndex : '';
    nameInput.focus();
  }

  closeOsintEditor() {
    const editor = document.getElementById('osintEditor');
    editor.style.display = 'none';
    delete editor.dataset.editIndex;
  }

  saveCustomOsintSource() {
    const nameInput = document.getElementById('osintNameInput');
    const urlInput = document.getElementById('osintUrlInput');
    const editor = document.getElementById('osintEditor');

    const name = nameInput.value.trim();
    const types = this._osintReadTypePicker();
    const url = urlInput.value.trim();

    if (!name || !url) {
      this.showNotification('Name and URL are required', 'error');
      return;
    }

    const tplCheck = SocOsintTpl.validateTemplate(url);
    if (!tplCheck.ok) {
      this.showNotification(tplCheck.error, 'error');
      return;
    }

    // https only (UI-8): block javascript:/data:/http: from being stored and
    // later turned into a clickable link. Checked again on load and at
    // link-build time.
    if (!this._isSafeOsintUrl(url)) {
      this.showNotification('URL must start with https://', 'error');
      return;
    }

    const source = { name, types, url };
    const editIndex = editor.dataset.editIndex;

    if (editIndex !== '') {
      // Edit existing source
      this.customOsintSources[parseInt(editIndex)] = source;
      this.showNotification('OSINT source updated', 'success');
    } else {
      // Add new source
      this.customOsintSources.push(source);
      this.showNotification('OSINT source added', 'success');
    }

    this.saveCustomOsintSources();
    this.displayCustomOsintSources();
    this.closeOsintEditor();
  }

  // === popup: audit fixes (init, privacy, overlays, Ask AI, OSINT guard) ===

  // Run one init step; log and continue on failure so a single bad record
  // cannot abort init (UI-1).
  async _initStep(name, fn) {
    try {
      return await fn();
    } catch (e) {
      console.error(`init: ${name} failed:`, e);
      return undefined;
    }
  }

  // Run a regex in regex_worker.js with a REGEX_TIMEOUT_MS budget (UI-3).
  // Resolves { matches, truncated, error } or { timedOut: true }; resolves
  // null when a newer run superseded this one. Falls back to the in-thread
  // runRegex only where Worker is unavailable (e.g. the Node test harness).
  _runRegexAsync(pattern, flags, text, maxMatches = 500, timeoutMs = REGEX_TIMEOUT_MS) {
    this._cancelRegexRun();
    if (typeof Worker !== 'function') {
      return Promise.resolve(this.runRegex(pattern, flags, text, maxMatches));
    }
    let worker = this._regexWorker;
    if (!worker) {
      try {
        worker = new Worker('regex_worker.js');
      } catch (e) {
        console.warn('Regex worker unavailable, running in the popup:', e);
        return Promise.resolve(this.runRegex(pattern, flags, text, maxMatches));
      }
      this._regexWorker = worker;
    }
    this._regexRunId = (this._regexRunId || 0) + 1;
    const id = this._regexRunId;
    return new Promise((resolve) => {
      let timer = null;
      const finish = (result) => {
        clearTimeout(timer);
        if (this._regexPending && this._regexPending.id === id) this._regexPending = null;
        resolve(result);
      };
      timer = setTimeout(() => {
        // A catastrophic pattern never yields; only terminate() stops it.
        this._terminateRegexWorker();
        finish({ matches: [], truncated: false, error: null, timedOut: true });
      }, timeoutMs);
      worker.onmessage = (ev) => {
        const d = (ev && ev.data) || {};
        if (d.id !== id) return;
        finish({ matches: Array.isArray(d.matches) ? d.matches : [], truncated: !!d.truncated, error: d.error || null });
      };
      worker.onerror = (ev) => {
        this._terminateRegexWorker();
        finish({ matches: [], truncated: false, error: (ev && ev.message) || 'Regex worker failed' });
      };
      this._regexPending = { id, cancel: () => finish(null) };
      try {
        worker.postMessage({ id, pattern, flags, text, maxMatches });
      } catch (e) {
        this._terminateRegexWorker();
        finish({ matches: [], truncated: false, error: e && e.message ? e.message : String(e) });
      }
    });
  }

  // Drop an in-flight regex run. The worker may be stuck backtracking, so it
  // is terminated rather than reused.
  _cancelRegexRun() {
    const pending = this._regexPending;
    if (!pending) return;
    this._regexPending = null;
    this._terminateRegexWorker();
    pending.cancel();
  }

  _terminateRegexWorker() {
    const w = this._regexWorker;
    this._regexWorker = null;
    if (w) {
      try { w.terminate(); } catch (e) { /* already gone */ }
    }
  }

  // e.code based Alt+digit (UI-13); e.key fallback for synthetic events.
  _altDigit(e) {
    const m = /^(?:Digit|Numpad)([1-9])$/.exec((e && e.code) || '');
    if (m) return m[1];
    return e && /^[1-9]$/.test(e.key) ? e.key : null;
  }

  // WAI-ARIA tabs: Left/Right/Home/End move focus and selection.
  _onTabKeydown(e, btn) {
    const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End'];
    if (!keys.includes(e.key)) return;
    const tabs = Array.from(document.querySelectorAll('.tab-btn'));
    const i = tabs.indexOf(btn);
    if (i < 0 || !tabs.length) return;
    let next = i;
    if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === 'ArrowRight') next = (i + 1) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    e.preventDefault();
    this.switchTab(tabs[next].dataset.tab);
    try { tabs[next].focus(); } catch (err) {}
  }

  // Ctrl/Cmd+Enter triggers the primary action of the focused field only
  // (UI-9). Fields without a primary button do nothing.
  _handleCtrlEnter(e) {
    const id = e && e.target && e.target.id;
    const actions = {
      iocInput: () => this.analyzeIOCs(),
      transformInput: () => this.runTextTool(),
      cmdLineInput: () => this.runCommandLineTool(),
      urlUnfurlInput: () => this.renderUrlUnfurl(),
      snippetNameInput: () => this.saveSnippetFromEditor(),
      snippetContentInput: () => this.saveSnippetFromEditor(),
      osintNameInput: () => this.saveCustomOsintSource(),
      osintUrlInput: () => this.saveCustomOsintSource()
    };
    const fn = id && actions[id];
    if (!fn) return false;
    if (typeof e.preventDefault === 'function') e.preventDefault();
    fn();
    return true;
  }

  // Close the topmost open overlay; true when Escape was consumed (UI-5).
  _closeTopOverlay() {
    const shown = (id, display) => {
      const el = document.getElementById(id);
      return el && el.style && el.style.display === display ? el : null;
    };
    // The consent dialog handles its own Escape (capture listener).
    if (shown('consentModal', 'flex')) return true;
    const menu = document.getElementById('graphNodeContextMenu');
    if (menu && menu.parentElement) {
      menu.parentElement.removeChild(menu);
      return true;
    }
    const dropdowns = Array.from(document.querySelectorAll('.dropdown.open') || []);
    if (dropdowns.length) {
      dropdowns.forEach((d) => d.classList.remove('open'));
      return true;
    }
    if (shown('keyboardShortcutsModal', 'flex')) { this.hideKeyboardShortcuts(); return true; }
    const cache = shown('pdnsAsnCacheModal', 'flex');
    if (cache) { cache.style.display = 'none'; return true; }
    if (shown('snippetEditor', 'block')) { this.closeSnippetEditor(); return true; }
    if (shown('osintEditor', 'block')) { this.closeOsintEditor(); return true; }
    return false;
  }

  // Escape-clear with an ~8 s Undo toast that restores input and results.
  _clearWithUndo() {
    const input = document.getElementById('iocInput');
    const snapshot = {
      input: input ? input.value : '',
      iocs: Array.isArray(this.lastIOCs) ? this.lastIOCs : null,
      rawInput: this.lastIOCInput || ''
    };
    this.clearIOCs();
    if (snapshot.input || (snapshot.iocs && snapshot.iocs.length)) this._showUndoClear(snapshot);
  }

  _showUndoClear(snapshot) {
    this._dismissUndoClear();
    this._undoSnapshot = snapshot;
    const toast = document.createElement('div');
    toast.className = 'notification info persistent undo-toast';
    toast.setAttribute('role', 'status');
    const label = document.createElement('span');
    label.textContent = 'Analysis cleared. ';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-small undo-clear-btn';
    btn.textContent = 'Undo';
    btn.addEventListener('click', () => this._undoClear());
    toast.appendChild(label);
    toast.appendChild(btn);
    document.body.appendChild(toast);
    this._undoToast = toast;
    this._undoTimer = setTimeout(() => this._dismissUndoClear(), 8000);
  }

  _dismissUndoClear() {
    clearTimeout(this._undoTimer);
    this._undoTimer = null;
    if (this._undoToast) {
      try { this._undoToast.remove(); } catch (e) {}
    }
    this._undoToast = null;
    this._undoSnapshot = null;
  }

  _undoClear() {
    const snap = this._undoSnapshot;
    this._dismissUndoClear();
    if (!snap) return false;
    const input = document.getElementById('iocInput');
    if (input) input.value = snap.input;
    this.lastIOCs = snap.iocs;
    this.lastIOCInput = snap.rawInput;
    if (snap.iocs && snap.iocs.length) this.displayIOCResults(snap.iocs);
    this._persistAnalysis({ savedIOCInput: snap.input, lastAnalysisResults: snap.iocs || [] });
    this.showNotification('Analysis restored', 'success');
    return true;
  }

  // Persist the analyst's input / results; lastError checked (UI-6, UI-14).
  // A no-op when "Remember pasted input" is off. The timestamp drives the
  // "forget after N hours" expiry.
  _persistAnalysis(fields) {
    if (!this.rememberInput) return Promise.resolve(false);
    return this._storageSet(Object.assign({}, fields, { savedIOCInputAt: Date.now() }), 'Failed to save the analysis');
  }

  _removeStoredSession() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.remove(['savedIOCInput', 'lastAnalysisResults', 'savedIOCInputAt'], () => {
          const err = chrome.runtime && chrome.runtime.lastError;
          if (err) console.warn('Failed to clear stored input:', err.message || err);
          resolve(!err);
        });
      } catch (e) {
        console.warn('Failed to clear stored input:', e);
        resolve(false);
      }
    });
  }

  // True when saved input is older than the configured retention. Data
  // without a timestamp predates the setting and is treated as expired.
  _sessionExpired(savedAt) {
    const hours = Number(this.rememberInputHours);
    if (!(hours > 0)) return false;
    if (typeof savedAt !== 'number') return true;
    return Date.now() - savedAt > hours * 3600000;
  }

  // Restore the saved input and last results, honouring "Remember pasted
  // input" and its expiry; stale or unwanted data is deleted instead.
  _restoreSession() {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get(['savedIOCInput', 'lastAnalysisResults', 'savedIOCInputAt'], (res) => {
          try {
            res = res || {};
            const results = Array.isArray(res.lastAnalysisResults) ? res.lastAnalysisResults : [];
            if (!res.savedIOCInput && !results.length) return;
            if (!this.rememberInput || this._sessionExpired(res.savedIOCInputAt)) {
              this._removeStoredSession();
              return;
            }
            const iocInput = document.getElementById('iocInput');
            if (iocInput && typeof res.savedIOCInput === 'string') iocInput.value = res.savedIOCInput;
            if (results.length) {
              this.lastIOCs = results;
              this.lastIOCInput = typeof res.savedIOCInput === 'string' ? res.savedIOCInput : '';
              this.displayIOCResults(this.lastIOCs);
            }
          } catch (e) {
            console.error('Failed to restore the saved analysis:', e);
          } finally {
            resolve();
          }
        });
      } catch (e) {
        console.error('Failed to read the saved analysis:', e);
        resolve();
      }
    });
  }

  // Settings > Privacy: remember-input toggle, retention, clear button.
  _setupPrivacyControls() {
    document.getElementById('rememberInputToggle')?.addEventListener('change', (e) => {
      this.rememberInput = !!e.target.checked;
      this.saveSettings();
      if (!this.rememberInput) {
        this._removeStoredSession();
        this.showNotification('Pasted input will no longer be saved', 'success');
      }
    });
    document.getElementById('rememberInputHours')?.addEventListener('change', (e) => {
      const hours = Number(e.target.value);
      this.rememberInputHours = Number.isFinite(hours) && hours >= 0 ? hours : 24;
      this.saveSettings();
    });
    document.getElementById('askAiSendLiveToggle')?.addEventListener('change', (e) => {
      this.askAiSendLive = !!e.target.checked;
      this.saveSettings();
    });
    document.getElementById('clearStoredInputBtn')?.addEventListener('click', async () => {
      const ok = await this._removeStoredSession();
      this.showNotification(ok ? 'Stored input and results cleared' : 'Could not clear stored input', ok ? 'success' : 'error');
    });
  }

  // chrome.storage.local.set with a lastError check (UI-14). Resolves true on
  // success. Errors are logged and, when a message is given, shown.
  _storageSet(payload, errorMessage) {
    return new Promise((resolve) => {
      try {
        chrome.storage.local.set(payload, () => {
          const err = chrome.runtime && chrome.runtime.lastError;
          if (err) {
            console.warn('storage.set failed:', err.message || err);
            if (errorMessage) this.showNotification(`${errorMessage}: ${err.message || err}`, 'error');
            resolve(false);
            return;
          }
          resolve(true);
        });
      } catch (e) {
        console.warn('storage.set threw:', e);
        if (errorMessage) this.showNotification(errorMessage, 'error');
        resolve(false);
      }
    });
  }

  // Custom OSINT URL templates must be absolute https:// URLs (UI-8).
  _isSafeOsintUrl(url) {
    if (typeof url !== 'string') return false;
    const trimmed = url.trim();
    if (!/^https:\/\//i.test(trimmed)) return false;
    try {
      const u = new URL(trimmed.replace(/\{\{IOC\}\}/g, 'ioc'));
      return u.protocol === 'https:' && !!u.hostname;
    } catch (e) {
      return false;
    }
  }

  // "Submit live urlscan scan" (contract with WS bg): sends
  // { action: 'urlscanSubmit', url } and renders the reply, escaped.
  async _submitUrlscan(btn) {
    const url = (btn && btn.getAttribute && btn.getAttribute('data-url')) || '';
    if (!url) return null;
    const ok = await this._ensureConsent('enrichment');
    if (!ok) return null;
    const out = btn.parentElement && btn.parentElement.querySelector
      ? btn.parentElement.querySelector('.urlscan-submit-result')
      : null;
    btn.disabled = true;
    if (out) out.textContent = 'Submitting to urlscan.io…';
    const res = await new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ action: 'urlscanSubmit', url }, (reply) => {
          const err = chrome.runtime.lastError;
          resolve(err ? { status: 'error', errorMessage: err.message || String(err) } : reply);
        });
      } catch (e) {
        resolve({ status: 'error', errorMessage: e && e.message ? e.message : String(e) });
      }
    });
    btn.disabled = false;
    if (out) out.innerHTML = this._renderUrlscanSubmitResult(res);
    return res;
  }

  _renderUrlscanSubmitResult(res) {
    const err = (msg) => `<div class="settings-hint error">${this.escapeHtml(msg)}</div>`;
    if (!res || typeof res !== 'object') return err('No response from the background worker.');
    if (res.status === 'error') {
      return err([res.errorMessage, res.errorCode && `code: ${res.errorCode}`].filter(Boolean).join(' | ') || 'urlscan submission failed');
    }
    const data = res.data && typeof res.data === 'object' ? res.data : res;
    const lines = Object.entries(data)
      .filter(([, v]) => v !== null && v !== undefined && v !== '' && typeof v !== 'function')
      .slice(0, 8)
      .map(([k, v]) => {
        const display = typeof v === 'object' ? JSON.stringify(v) : String(v);
        return `<span class="source-data-line"><b>${this.escapeHtml(k)}:</b> ${this.escapeHtml(display.slice(0, 120))}</span>`;
      }).join('');
    // background's normalizeUrlscanResult puts the human report page in
    // data.scanLink; apiUrl is the JSON API endpoint, last resort only.
    const candidates = [data.scanLink, data.reportUrl, data.resultUrl, data.result, res.apiUrl];
    const link = candidates.find((u) => typeof u === 'string' && u.startsWith('https://'));
    const linkHtml = link
      ? `<a class="source-link" href="${this.escapeHtml(link)}" target="_blank" rel="noopener noreferrer"><i class="fa-solid fa-arrow-up-right-from-square"></i> Scan result</a>`
      : '';
    return `<div class="source-data">${lines || '<span class="settings-hint">Submitted</span>'}</div>${linkHtml}`;
  }

  // === end popup ===

  // === f-enrich: MD5 file hashing + RDAP/DNS provider toggles ===
  // Files above this size get a warning: the whole file is read into memory
  // once (Web Crypto needs one buffer) and three digests run over it.
  static get FENRICH_LARGE_FILE_BYTES() { return 500 * 1024 * 1024; }

  _fenrichSizeWarning(size) {
    return Number(size) > SOCToolkit.FENRICH_LARGE_FILE_BYTES
      ? ' - large file (>500 MB): hashing reads it all into memory and may be slow'
      : '';
  }

  async _fenrichFileMd5(arrayBuffer) {
    try {
      const md5 = typeof SocMD5 !== 'undefined' ? SocMD5 : null;
      if (!md5) return 'MD5 unavailable';
      return await md5.hashArrayBuffer(arrayBuffer);
    } catch (error) {
      console.error('Error calculating MD5:', error);
      return 'Error calculating hash';
    }
  }

  // Same storage contract as the built-in provider list (enrichmentProviders[pid]).
  _fenrichWireProviderToggles() {
    const ids = ['rdap', 'dns'];
    chrome.storage.local.get(['enrichmentProviders'], (res) => {
      const saved = (res && res.enrichmentProviders) || {};
      ids.forEach((pid) => {
        const input = document.getElementById(`providerToggle_${pid}`);
        if (!input) return;
        input.checked = saved[pid] !== false;
        input.addEventListener('change', () => {
          chrome.storage.local.get(['enrichmentProviders'], (r2) => {
            const prefs = (r2 && r2.enrichmentProviders) || {};
            prefs[pid] = input.checked;
            this._storageSet({ enrichmentProviders: prefs }, 'Failed to save provider settings');
          });
        });
      });
    });
  }
  // === end f-enrich ===

  // === allowlist: context labels and low-priority suppression ===
  // Thin glue over features/allowlist.js (SocAllowlist). Every match gets a
  // context badge (CDN, Cloud, Vendor, Internal, Reserved, Allowlist, Shared
  // hosting) with the detail beside it. Only low-priority matches are muted
  // and kept out of auto/bulk enrichment, the graph and Copy All /
  // export-all unless the matching toggle is on; CDN and shared hosting are
  // context only by default. Nothing is removed. Config lives in
  // chrome.storage.local `allowlist` (key names predate the rename).
  _allowlistApi() {
    return typeof SocAllowlist !== 'undefined' ? SocAllowlist : null;
  }

  _allowlistCompiled() {
    const api = this._allowlistApi();
    if (!api) return null;
    if (!this._allowlist) this._allowlist = api.compile(api.DEFAULTS);
    return this._allowlist;
  }

  _allowlistConfig() {
    const c = this._allowlistCompiled();
    return c ? c.config : null;
  }

  _allowlistMatch(ioc) {
    const c = this._allowlistCompiled();
    return c ? c.match(ioc) : null;
  }

  _allowlistIsLowPriority(ioc) {
    const m = this._allowlistMatch(ioc);
    return !!(m && m.lowPriority);
  }

  _allowlistFilter(iocs) {
    return (iocs || []).filter((ioc) => !this._allowlistIsLowPriority(ioc));
  }

  _allowlistGraphIocs(iocs) {
    const cfg = this._allowlistConfig();
    return cfg && cfg.graphKnownGood ? iocs : this._allowlistFilter(iocs);
  }

  _allowlistIsLowPriorityRow(row) {
    return !!(row && row.classList && typeof row.classList.contains === 'function' && row.classList.contains('low-priority'));
  }

  // Accepts a row (.ioc-item) or an element inside one.
  _allowlistKeepForExport(el) {
    const cfg = this._allowlistConfig();
    if (!cfg || cfg.includeKnownGood || !el) return true;
    const isRow = el.classList && typeof el.classList.contains === 'function' && el.classList.contains('ioc-item');
    const row = isRow ? el : (typeof el.closest === 'function' ? el.closest('.ioc-item') : null);
    return !this._allowlistIsLowPriorityRow(row);
  }

  _allowlistEmptyExportMessage(fallback) {
    const cfg = this._allowlistConfig();
    const low = Array.from(document.querySelectorAll('.ioc-item.low-priority')).length;
    if (cfg && !cfg.includeKnownGood && low > 0) {
      return `${fallback}: only low-priority IOCs (turn on "Include low-priority in Copy All and exports" in Settings > Context labels)`;
    }
    return fallback;
  }

  _allowlistRowVisible(item) {
    const cfg = this._allowlistConfig();
    return !(cfg && cfg.hideKnownGood && this._allowlistIsLowPriorityRow(item));
  }

  // Neutral context badge (label) with the detail beside it and in the tooltip.
  _allowlistBadgeHtml(match) {
    if (!match) return '';
    const label = this.escapeHtml(match.label || '');
    const detail = this.escapeHtml(match.detail || match.reason || '');
    const scope = match.lowPriority ? 'low-priority' : 'context only, not suppressed';
    return `<span class="context-badge" data-label="${label}" title="${label}: ${detail} (${scope})">${label}</span>` +
      `<span class="context-detail">${detail}</span>`;
  }

  // Header toggle "Hide low-priority (N)" and per-row "Add to allowlist".
  _allowlistAfterRender(iocs) {
    this._allowlistLowPriorityCount = (iocs || []).filter((ioc) => this._allowlistIsLowPriority(ioc)).length;
    this._allowlistRefreshHeader();
    document.querySelectorAll('.allowlist-add-btn').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
        this._allowlistAddFromRow(btn.closest('.ioc-item'));
      });
    });
  }

  _allowlistRefreshHeader() {
    const btn = document.getElementById('allowlistHideToggle');
    if (!btn) return;
    const cfg = this._allowlistConfig();
    const n = this._allowlistLowPriorityCount || 0;
    const on = !!(cfg && cfg.hideKnownGood);
    btn.hidden = n === 0;
    btn.textContent = `Hide low-priority (${n})`;
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    btn.classList.toggle('active', on);
  }

  _allowlistToggleHide() {
    const cfg = this._allowlistConfig();
    return cfg ? this._allowlistSave({ hideKnownGood: !cfg.hideKnownGood }) : Promise.resolve(false);
  }

  async _allowlistAddFromRow(item) {
    const api = this._allowlistApi();
    if (!api || !item) return;
    const value = this.fangText(item.getAttribute('data-value') || '');
    if (!value) return;
    const known = (this.lastIOCs || []).find((ioc) => ioc.value === value);
    const ioc = known || { value, category: item.getAttribute('data-type') || '', type: item.querySelector('.ioc-type')?.textContent || '' };
    const line = api.entryForIoc(ioc);
    if (!line) return;
    const cfg = this._allowlistConfig();
    const { entries, added } = api.mergeEntries(cfg.entries, line);
    const ok = await this._allowlistSave({ entries });
    if (ok) this.showNotification(added ? `Added ${line} to the allowlist` : `${line} is already in the allowlist`, 'success');
  }

  _allowlistSetup() {
    const api = this._allowlistApi();
    if (!api) return;
    const el = (id) => document.getElementById(id);

    // Results-header toggle, built here so popup.html keeps one allowlist block.
    const controls = document.querySelector('#iocResults .ioc-controls') || document.querySelector('.ioc-controls');
    if (controls && !el('allowlistHideToggle')) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.id = 'allowlistHideToggle';
      btn.className = 'btn btn-small';
      btn.title = 'Hide or show low-priority IOCs (your allowlist, Internal, Reserved, Vendor, Cloud)';
      btn.hidden = true;
      btn.addEventListener('click', () => this._allowlistToggleHide());
      controls.appendChild(btn);
    }

    const toggles = {
      allowlistEnabled: (v) => ({ enabled: v }),
      allowlistIncludeKnownGood: (v) => ({ includeKnownGood: v }),
      allowlistGraphKnownGood: (v) => ({ graphKnownGood: v }),
      allowlistBuiltinPrivateIps: (v) => ({ builtins: { privateIps: v } }),
      allowlistBuiltinLocalNames: (v) => ({ builtins: { localNames: v } }),
      allowlistBuiltinMajorInfra: (v) => ({ builtins: { majorInfra: v } }),
      allowlistCdnLowPriority: (v) => ({ cdnLowPriority: v }),
    };
    Object.entries(toggles).forEach(([id, patch]) => {
      el(id)?.addEventListener('change', (e) => this._allowlistSave(patch(!!e.target.checked)));
    });
    el('allowlistSaveBtn')?.addEventListener('click', () => {
      this._allowlistSave({ entries: el('allowlistEntries')?.value || '' }).then((ok) => {
        if (ok) this.showNotification('Allowlist saved', 'success');
      });
    });
    el('allowlistExportBtn')?.addEventListener('click', () => this._allowlistExport());
    el('allowlistImportBtn')?.addEventListener('click', () => el('allowlistImportFile')?.click());
    el('allowlistImportFile')?.addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (file) this._allowlistImportFile(file);
      e.target.value = '';
    });

    try {
      chrome.storage.onChanged?.addListener((changes, area) => {
        if (area === 'local' && changes && changes[api.STORAGE_KEY]) {
          this._allowlistApply(changes[api.STORAGE_KEY].newValue);
        }
      });
    } catch (e) { /* not available in every context */ }

    this._allowlistLoad();
  }

  _allowlistLoad() {
    const api = this._allowlistApi();
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get([api.STORAGE_KEY], (res) => {
          this._allowlistApply(res && res[api.STORAGE_KEY]);
          resolve();
        });
      } catch (e) {
        console.warn('allowlist load failed:', e);
        resolve();
      }
    });
  }

  // Compile a stored config, sync the settings card and re-mark the results.
  _allowlistApply(stored) {
    const api = this._allowlistApi();
    if (!api) return;
    const before = this._allowlist ? JSON.stringify(this._allowlist.config) : '';
    this._allowlist = api.compile(stored);
    this._allowlistRenderSettings();
    if (JSON.stringify(this._allowlist.config) === before) return;
    if (Array.isArray(this.lastIOCs) && this.lastIOCs.length) {
      this.displayIOCResults(this.lastIOCs);
    } else {
      this._allowlistRefreshHeader();
    }
  }

  async _allowlistSave(patch) {
    const api = this._allowlistApi();
    if (!api) return false;
    const cur = this._allowlistConfig();
    const next = api.normalizeConfig(Object.assign({}, cur, patch, {
      builtins: Object.assign({}, cur.builtins, patch && patch.builtins),
    }));
    const ok = await this._storageSet({ [api.STORAGE_KEY]: next }, 'Failed to save the allowlist');
    if (ok) this._allowlistApply(next);
    return ok;
  }

  _allowlistRenderSettings() {
    const c = this._allowlist;
    if (!c) return;
    const cfg = c.config;
    const el = (id) => document.getElementById(id);
    const setCheck = (id, v) => { const x = el(id); if (x) x.checked = !!v; };
    setCheck('allowlistEnabled', cfg.enabled);
    setCheck('allowlistIncludeKnownGood', cfg.includeKnownGood);
    setCheck('allowlistGraphKnownGood', cfg.graphKnownGood);
    setCheck('allowlistBuiltinPrivateIps', cfg.builtins.privateIps);
    setCheck('allowlistBuiltinLocalNames', cfg.builtins.localNames);
    setCheck('allowlistBuiltinMajorInfra', cfg.builtins.majorInfra);
    setCheck('allowlistCdnLowPriority', cfg.cdnLowPriority);
    const ta = el('allowlistEntries');
    if (ta) ta.value = cfg.entries;
    const errs = el('allowlistErrors');
    if (errs) {
      errs.hidden = c.errors.length === 0;
      errs.textContent = c.errors.length
        ? `${c.errors.length} line(s) ignored: ` + c.errors.slice(0, 5).map((e) => `line ${e.line} "${e.text}": ${e.reason}`).join('; ')
        : '';
    }
    const status = el('allowlistStatus');
    if (status) status.textContent = `${c.rules.length} entr${c.rules.length === 1 ? 'y' : 'ies'} active`;
  }

  _allowlistExport() {
    const api = this._allowlistApi();
    if (!api) return;
    const blob = new Blob([api.exportText(this._allowlistConfig())], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `soc-allowlist-${new Date().toISOString().split('T')[0]}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  _allowlistImportText(text) {
    const api = this._allowlistApi();
    if (!api) return Promise.resolve(0);
    const { entries, added } = api.mergeEntries(this._allowlistConfig().entries, String(text || ''));
    return this._allowlistSave({ entries }).then((ok) => {
      if (ok) this.showNotification(`Imported ${added} allowlist entr${added === 1 ? 'y' : 'ies'}`, 'success');
      return ok ? added : 0;
    });
  }

  _allowlistImportFile(file) {
    if (file.size > 1024 * 1024) {
      this.showNotification('Allowlist file is too large (max 1 MB)', 'error');
      return;
    }
    const reader = new FileReader();
    reader.onload = (ev) => this._allowlistImportText(ev.target && ev.target.result);
    reader.onerror = () => this.showNotification('Could not read the allowlist file', 'error');
    reader.readAsText(file);
  }
  // === end allowlist ===

  // === f-export: STIX 2.1 / MISP / enriched exports ===
  // Builds CSV/JSON/MD/STIX/MISP through features/export_formats.js. Returns
  // null for other formats (or when the module is missing) so exportIOCs
  // keeps its own branches.
  _fexportBuild(format, iocs) {
    const X = globalThis.SocExport;
    if (!X || !X.FORMATS[format]) return null;
    const rows = iocs.map((i) => {
      // Rows may show a defanged value; exports and enrichment use the live one.
      const value = X.shouldDefang(i) ? this.fangText(i.value) : i.value;
      const stored = this.enrichmentByIoc && this.enrichmentByIoc.get(value);
      const ctx = this._allowlistMatch({ value, type: i.type, category: i.category });
      const context = ctx ? { label: ctx.label, detail: ctx.detail, lowPriority: !!ctx.lowPriority } : null;
      return { value, type: i.type, category: i.category, enrichment: stored ? stored.result : null, context };
    });
    return X.build(format, rows, {
      defang: X.resolveDefang(format, this._fexportDefang),
      csvCell: toCsvCell,
    });
  }

  _fexportSetDefang(format, on) {
    const X = globalThis.SocExport;
    if (!X || !X.FORMATS[format]) return Promise.resolve(false);
    this._fexportDefang = Object.assign({}, this._fexportDefang, { [format]: Boolean(on) });
    const prefs = this._fexportDefang;
    return new Promise((resolve) => {
      // Read-modify-write: socSettings is shared with other settings writers.
      chrome.storage.local.get(['socSettings'], (res) => {
        const s = Object.assign({}, res && res.socSettings);
        s.exportOptions = Object.assign({}, s.exportOptions, { defang: Object.assign({}, prefs) });
        this._storageSet({ socSettings: s }, 'Failed to save the export option').then(resolve);
      });
    });
  }

  _fexportInit() {
    const X = globalThis.SocExport;
    this._fexportDefang = Object.assign({}, X ? X.DEFAULT_DEFANG : {});
    const box = document.getElementById('exportDefangOptions');
    // Toggling a checkbox must not close the Actions dropdown.
    if (box) box.addEventListener('click', (e) => e.stopPropagation());
    const inputs = () => Array.from((box && box.querySelectorAll('input[data-defang-format]')) || []);
    const sync = () => inputs().forEach((input) => {
      const fmt = input.getAttribute('data-defang-format');
      input.checked = X ? X.resolveDefang(fmt, this._fexportDefang) : false;
    });
    inputs().forEach((input) => input.addEventListener('change', () => {
      this._fexportSetDefang(input.getAttribute('data-defang-format'), input.checked);
    }));
    sync();
    try {
      chrome.storage.local.get(['socSettings'], (res) => {
        const saved = res && res.socSettings && res.socSettings.exportOptions && res.socSettings.exportOptions.defang;
        if (saved && typeof saved === 'object') {
          for (const [fmt, on] of Object.entries(saved)) {
            if (typeof on === 'boolean' && X && X.FORMATS[fmt]) this._fexportDefang[fmt] = on;
          }
        }
        sync();
      });
    } catch (e) {
      console.warn('export options load failed:', e);
    }
  }
  // === end f-export ===

  // === f-redact: Ask AI redaction + prompt preview ===
  _loadAskAiRedactionDefaults() {
    return new Promise((resolve) => {
      const R = globalThis.SocRedact;
      try {
        chrome.storage.local.get([R.STORAGE_KEY], (res) => resolve(R.normalizeOptions(res && res[R.STORAGE_KEY])));
      } catch (e) {
        resolve(R.normalizeOptions(null));
      }
    });
  }

  _setupAskAiRedaction() {
    const R = globalThis.SocRedact;
    if (!R) return;
    // The modal lives inside the Settings block of popup.html; re-parent it so
    // it is visible from every tab.
    const modal = document.getElementById('askAiPreviewModal');
    try { if (modal && document.body && modal.parentElement !== document.body) document.body.appendChild(modal); } catch (e) {}
    this._loadAskAiRedactionDefaults().then((opts) => {
      for (const c of R.CLASSES) {
        const box = document.getElementById(`askAiRedactDefault_${c}`);
        if (!box) continue;
        box.checked = opts[c];
        box.addEventListener('change', async () => {
          const cur = await this._loadAskAiRedactionDefaults();
          cur[c] = !!box.checked;
          const ok = await this._storageSet({ [R.STORAGE_KEY]: cur }, 'Could not save redaction defaults');
          if (ok) this.showNotification('Ask AI redaction defaults saved', 'success');
        });
      }
    });
  }

  // Shows the redacted prompt and resolves { prompt, truncatedChars, open }
  // for Copy / Copy & open, or null on Cancel / Esc. The placeholder mapping
  // is rendered here only; it never enters the prompt or storage.
  async _askAiPreview(iocs, raw, template, live) {
    const R = globalThis.SocRedact;
    const modal = document.getElementById('askAiPreviewModal');
    const text = document.getElementById('askAiPreviewText');
    if (!R || !modal || !text) {
      this.showNotification('Ask AI preview unavailable', 'error');
      return null;
    }
    const opts = await this._loadAskAiRedactionDefaults();
    const el = (id) => document.getElementById(id);
    const copyBtn = el('askAiPreviewCopyBtn');
    const openBtn = el('askAiPreviewCopyOpenBtn');
    const ack = el('askAiRedactSecretAck');
    const labels = { secrets: 'secret', usernames: 'user', internalIps: 'internal IP', internalHosts: 'internal host', emails: 'email' };
    let current = null;

    const render = () => {
      const r = R.redactAll(iocs, raw, opts);
      const info = TriagePrompt.buildTriagePromptInfo(r.iocs, r.raw, template, { defang: !live, skipLinks: R.isPlaceholder });
      current = { prompt: info.prompt, truncatedChars: info.truncatedChars };
      text.value = info.prompt;
      for (const c of R.CLASSES) {
        const n = el(`askAiRedact_${c}Count`);
        if (n) n.textContent = r.detected[c] ? `(${r.detected[c]} found)` : '';
      }
      // Secrets can only go out unredacted after an explicit acknowledgment.
      const unredacted = !opts.secrets ? r.detected.secrets : 0;
      const warn = el('askAiRedactSecretWarning');
      if (warn) warn.style.display = unredacted ? 'block' : 'none';
      const warnText = el('askAiRedactSecretWarningText');
      if (warnText) {
        warnText.textContent = unredacted
          ? `Warning: ${unredacted} secret${unredacted === 1 ? '' : 's'} (keys, tokens, passwords) will be sent unredacted.`
          : '';
      }
      const blocked = unredacted > 0 && !(ack && ack.checked);
      for (const b of [copyBtn, openBtn]) if (b) b.disabled = blocked;
      const parts = R.CLASSES.filter((c) => r.counts[c]).map((c) => `${r.counts[c]} ${labels[c]}${r.counts[c] === 1 ? '' : 's'}`);
      let summary = parts.length ? `Redacted: ${parts.join(', ')}.` : 'Nothing redacted.';
      if (info.truncatedChars > 0) summary += ` Alert text truncated (${info.truncatedChars} chars left out).`;
      const sum = el('askAiPreviewSummary');
      if (sum) sum.textContent = summary;
      const map = el('askAiRedactMapping');
      if (map) {
        map.innerHTML = r.mapping.length
          ? '<table class="mapping-table"><thead><tr><th>Placeholder</th><th>Original</th></tr></thead><tbody>' +
            r.mapping.map((m) => `<tr><td><code>${this.escapeHtml(m.placeholder)}</code></td><td><code>${this.escapeHtml(m.original)}</code></td></tr>`).join('') +
            '</tbody></table>'
          : '<span>No placeholders.</span>';
      }
    };

    return new Promise((resolve) => {
      const boxes = R.CLASSES.map((c) => [c, el(`askAiRedact_${c}`)]).filter(([, b]) => b);
      const onToggle = (c, b) => () => {
        opts[c] = !!b.checked;
        if (c === 'secrets' && ack) ack.checked = false;
        render();
      };
      const toggleHandlers = boxes.map(([c, b]) => { b.checked = opts[c]; const h = onToggle(c, b); b.addEventListener('change', h); return [b, h]; });
      if (ack) ack.checked = false;
      const onAck = () => render();
      const previousFocus = document.activeElement;
      const finish = (decision) => {
        try { modal.style.display = 'none'; } catch (e) {}
        for (const [b, h] of toggleHandlers) b.removeEventListener('change', h);
        if (ack) ack.removeEventListener('change', onAck);
        for (const [b, h] of buttons) if (b) b.removeEventListener('click', h);
        document.removeEventListener('keydown', onKey, true);
        try { if (previousFocus && typeof previousFocus.focus === 'function') previousFocus.focus(); } catch (e) {}
        // The mapping is display-only; drop it with the dialog.
        const map = el('askAiRedactMapping');
        if (map) map.innerHTML = '';
        resolve(decision);
      };
      const pick = (open) => () => {
        if ((copyBtn && copyBtn.disabled) || !current) return;
        finish(Object.assign({ open }, current));
      };
      const cancel = () => finish(null);
      const buttons = [[copyBtn, pick(false)], [openBtn, pick(true)], [el('askAiPreviewCancelBtn'), cancel], [el('askAiPreviewCloseBtn'), cancel]];
      const onKey = (ev) => {
        // Capture phase: no global shortcut (Esc-clear, Alt+digit) acts behind the dialog.
        ev.stopPropagation();
        if (ev.key === 'Escape') { ev.preventDefault(); cancel(); }
      };
      for (const [b, h] of buttons) if (b) b.addEventListener('click', h);
      if (ack) ack.addEventListener('change', onAck);
      document.addEventListener('keydown', onKey, true);
      render();
      modal.style.display = 'flex';
      try { (el('askAiPreviewCancelBtn') || text).focus(); } catch (e) {}
    });
  }
  // === end f-redact ===

  // === f-cases: named investigations ===
  // Logic lives in features/investigations.js (globalThis.SocCases); this is
  // storage I/O (key `investigations`) and UI glue for the IOC tab Cases card.
  _setupCases() {
    const C = globalThis.SocCases;
    if (!C) return;
    this._cases = [];
    this._activeCaseId = null;
    this._caseIncludeTouched = false;
    this._casePendingEnriched = 0;
    const el = (id) => document.getElementById(id);
    el('caseSaveBtn')?.addEventListener('click', () => this._casesSave(false));
    el('caseSaveNewBtn')?.addEventListener('click', () => this._casesSave(true));
    el('caseIncludeInput')?.addEventListener('change', () => { this._caseIncludeTouched = true; });
    el('casesCard')?.addEventListener('toggle', () => this._casesSyncInputDefault());
    el('caseImportBtn')?.addEventListener('click', () => el('caseImportFile')?.click());
    el('caseImportFile')?.addEventListener('change', (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      if (file.size > C.LIMITS.maxImportBytes) {
        this.showNotification(`Case file is too large (max ${Math.round(C.LIMITS.maxImportBytes / 1024)} KB)`, 'error');
        e.target.value = '';
        return;
      }
      const reader = new FileReader();
      reader.onload = (ev) => { this._casesImportText(ev.target.result); e.target.value = ''; };
      reader.readAsText(file);
    });
    el('caseCompareBtn')?.addEventListener('click', () => this._casesCompareSelected());
    el('caseCompareCopyBtn')?.addEventListener('click', () => {
      const out = el('caseCompareOutput');
      if (out && out.textContent) this.copyToClipboard(out.textContent);
    });
    el('casesList')?.addEventListener('click', (e) => {
      const btn = e.target && e.target.closest ? e.target.closest('button[data-case-action]') : null;
      if (!btn) return;
      const id = btn.dataset.caseId;
      const action = btn.dataset.caseAction;
      if (action === 'open') this._casesOpen(id);
      else if (action === 'rename') this._casesStartRename(id);
      else if (action === 'duplicate') this._casesDuplicate(id);
      else if (action === 'export') this._casesExport(id);
      else if (action === 'delete') this._casesDelete(id);
      else if (action === 'timeline') this._casesToggleTimeline(id);
    });
    this._casesInstallHooks();
    return this._casesLoad();
  }

  // Timeline hooks: wrap the instance methods so analyses and enrichments
  // of the open case land on its timeline without touching those methods.
  _casesInstallHooks() {
    const analyze = this.analyzeIOCs;
    this.analyzeIOCs = (...args) => {
      const out = analyze.apply(this, args);
      if (this._activeCaseId && Array.isArray(this.lastIOCs)) {
        const n = this.lastIOCs.length;
        this._casesTouch(this._activeCaseId, 'analyzed', `${n} IOC${n === 1 ? '' : 's'}`);
      }
      return out;
    };
    const record = this._recordEnrichment;
    this._recordEnrichment = (...args) => {
      const out = record.apply(this, args);
      if (this._activeCaseId) {
        this._casePendingEnriched++;
        clearTimeout(this._caseEnrichTimer);
        this._caseEnrichTimer = setTimeout(() => this._casesFlushEnriched(), 1500);
      }
      return out;
    };
    const clear = this.clearIOCs;
    this.clearIOCs = (...args) => {
      this._casesSetActive(null);
      return clear.apply(this, args);
    };
  }

  // Fold new enrichment summaries into the open case and log one event.
  _casesFlushEnriched() {
    const C = globalThis.SocCases;
    const count = this._casePendingEnriched;
    this._casePendingEnriched = 0;
    const c = C.findCase(this._cases, this._activeCaseId);
    if (!c || !count) return Promise.resolve(false);
    const now = Date.now();
    const enrichment = Object.assign({}, c.enrichment, C.summarizeEnrichment(this.enrichmentByIoc, c.iocs));
    const next = C.appendEvent(Object.assign({}, c, { enrichment, updatedAt: now }), 'enriched', now, `${count} result${count === 1 ? '' : 's'}`);
    return this._casesCommit(C.upsert(this._cases, next), 'Failed to update the case');
  }

  _casesLoad() {
    const C = globalThis.SocCases;
    return new Promise((resolve) => {
      try {
        chrome.storage.local.get([C.STORAGE_KEY], (res) => {
          const err = chrome.runtime && chrome.runtime.lastError;
          if (err) console.warn('Failed to load cases:', err.message || err);
          this._cases = C.sortCases(C.normalizeStore(res && res[C.STORAGE_KEY]));
          this._casesRender();
          resolve(this._cases);
        });
      } catch (e) {
        console.warn('Failed to load cases:', e);
        resolve([]);
      }
    });
  }

  // Persist a { ok, cases, error } result from SocCases; caps and lastError
  // surface as notifications. Resolves true when stored.
  async _casesCommit(result, errorMessage) {
    const C = globalThis.SocCases;
    if (!result.ok) {
      this.showNotification(result.error, 'error');
      return false;
    }
    const ok = await this._storageSet({ [C.STORAGE_KEY]: C.toStore(result.cases) }, errorMessage || 'Failed to save cases');
    if (ok) {
      this._cases = result.cases;
      this._casesRender();
    }
    return ok;
  }

  _casesSyncInputDefault() {
    const box = document.getElementById('caseIncludeInput');
    if (box && !this._caseIncludeTouched) box.checked = this.rememberInput !== false;
    const hint = document.getElementById('caseInputHint');
    if (hint) hint.hidden = this.rememberInput !== false;
  }

  // Raw input is saved only when the box is ticked. It defaults to the
  // "Remember pasted input" setting, so with that off cases hold IOCs only.
  _casesIncludeInput() {
    this._casesSyncInputDefault();
    const box = document.getElementById('caseIncludeInput');
    return !!(box && box.checked);
  }

  _casesSnapshot() {
    const input = document.getElementById('iocInput');
    const el = (id) => document.getElementById(id);
    return {
      name: el('caseNameInput')?.value || '',
      tags: el('caseTagsInput')?.value || '',
      notes: el('caseNotesInput')?.value || '',
      input: (input && input.value) || this.lastIOCInput || '',
      includeInput: this._casesIncludeInput(),
      iocs: Array.isArray(this.lastIOCs) ? this.lastIOCs : [],
      enrichment: this.enrichmentByIoc,
      now: Date.now(),
    };
  }

  async _casesSave(asNew) {
    const C = globalThis.SocCases;
    const snap = this._casesSnapshot();
    if (!snap.iocs.length && !(snap.includeInput && snap.input.trim())) {
      this.showNotification('Nothing to save: analyze some input first', 'error');
      return null;
    }
    const existing = !asNew && C.findCase(this._cases, this._activeCaseId);
    const c = existing ? C.updateCase(existing, snap) : C.createCase(snap);
    if (!existing && this._cases.some((x) => x.name === c.name)) {
      // Same name as another case: keep both, distinguishable.
      c.name = C.normalizeName(`${c.name} (${new Date(c.createdAt).toISOString().slice(11, 19)})`);
    }
    const ok = await this._casesCommit(C.upsert(this._cases, c), 'Failed to save the case');
    if (!ok) return null;
    this._casesSetActive(c.id);
    this.showNotification(existing ? `Case "${c.name}" updated` : `Case "${c.name}" saved`, 'success');
    return c;
  }

  _casesSetActive(id) {
    const changed = this._activeCaseId !== (id || null);
    this._activeCaseId = id || null;
    // The list marks the open case; _casesCommit renders before callers set
    // the new id (Save as new, Open), so re-render when it moves.
    if (changed) this._casesRender();
    const c = id ? globalThis.SocCases.findCase(this._cases, id) : null;
    const label = document.getElementById('casesActiveLabel');
    if (label) label.textContent = c ? `Open: ${this.truncateText(c.name, 30)}` : '';
    const el = (x) => document.getElementById(x);
    if (c) {
      if (el('caseNameInput')) el('caseNameInput').value = c.name;
      if (el('caseTagsInput')) el('caseTagsInput').value = c.tags.join(', ');
      if (el('caseNotesInput')) el('caseNotesInput').value = c.notes;
    }
  }

  // Restore a case into the IOC tab: input (if saved), results, enrichment chips.
  _casesOpen(id) {
    const C = globalThis.SocCases;
    const c = C.findCase(this._cases, id);
    if (!c) return false;
    const input = document.getElementById('iocInput');
    if (input) input.value = c.inputSaved ? c.input : '';
    const iocs = c.iocs.map((i) => Object.assign({}, i, i.tags ? { tags: i.tags.slice() } : {}));
    this._enrichmentRemainder = {};
    this._refreshEnrichRemainingItem();
    this._osintLinksCache.clear();
    for (const [value, stored] of C.enrichmentToResults(c.enrichment)) {
      if (!this.enrichmentByIoc.has(value)) this.enrichmentByIoc.set(value, stored);
    }
    this.lastIOCs = iocs;
    this.lastIOCInput = c.inputSaved ? c.input.trim() : '';
    this.clearGraph();
    this.displayIOCResults(iocs);
    this._persistAnalysis({ lastAnalysisResults: iocs, savedIOCInput: c.inputSaved ? c.input : '' });
    this._caseIncludeTouched = true;
    const box = document.getElementById('caseIncludeInput');
    if (box) box.checked = c.inputSaved;
    this._casesSetActive(c.id);
    this.showNotification(`Opened case "${c.name}"`, 'success');
    return true;
  }

  _casesStartRename(id) {
    const c = globalThis.SocCases.findCase(this._cases, id);
    const rowEl = Array.from(document.querySelectorAll('[data-case-row]')).find((r) => r.dataset.caseRow === id);
    const row = rowEl && rowEl.querySelector('.case-name');
    if (!c || !row) return;
    const input = document.createElement('input');
    input.className = 'settings-input';
    input.value = c.name;
    input.maxLength = globalThis.SocCases.LIMITS.maxNameLength;
    input.setAttribute('aria-label', 'New case name');
    let done = false;
    const finish = (commit) => {
      if (done) return;
      done = true;
      if (commit && input.value.trim() && input.value !== c.name) this._casesRename(id, input.value);
      else this._casesRender();
    };
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); finish(true); }
      else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); finish(false); }
    });
    input.addEventListener('blur', () => finish(true));
    row.textContent = '';
    row.appendChild(input);
    input.focus();
    input.select();
  }

  async _casesRename(id, name) {
    const C = globalThis.SocCases;
    const ok = await this._casesCommit(C.rename(this._cases, id, name, Date.now()), 'Failed to rename the case');
    if (ok && id === this._activeCaseId) this._casesSetActive(id);
    return ok;
  }

  async _casesDuplicate(id) {
    const C = globalThis.SocCases;
    const res = C.duplicate(this._cases, id, Date.now());
    const ok = await this._casesCommit(res, 'Failed to duplicate the case');
    if (ok) this.showNotification(`Duplicated as "${res.copy.name}"`, 'success');
    return ok ? res.copy : null;
  }

  async _casesDelete(id) {
    const C = globalThis.SocCases;
    const { cases, removed } = C.remove(this._cases, id);
    if (!removed) return false;
    const ok = await this._casesCommit({ ok: true, cases, error: null }, 'Failed to delete the case');
    if (!ok) return false;
    if (this._activeCaseId === id) this._casesSetActive(null);
    this._casesShowUndoDelete(removed);
    return true;
  }

  _casesShowUndoDelete(removed) {
    this._casesDismissUndo();
    const toast = document.createElement('div');
    toast.className = 'notification info persistent undo-toast';
    toast.setAttribute('role', 'status');
    const label = document.createElement('span');
    label.textContent = `Case "${this.truncateText(removed.name, 30)}" deleted. `;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-small undo-clear-btn';
    btn.textContent = 'Undo';
    btn.addEventListener('click', () => this._casesUndoDelete());
    toast.appendChild(label);
    toast.appendChild(btn);
    document.body.appendChild(toast);
    this._caseUndo = { toast, removed, timer: setTimeout(() => this._casesDismissUndo(), 8000) };
  }

  _casesDismissUndo() {
    const u = this._caseUndo;
    this._caseUndo = null;
    if (!u) return;
    clearTimeout(u.timer);
    try { u.toast.remove(); } catch (e) {}
  }

  async _casesUndoDelete() {
    const u = this._caseUndo;
    this._casesDismissUndo();
    if (!u) return false;
    const ok = await this._casesCommit(globalThis.SocCases.restore(this._cases, u.removed), 'Failed to restore the case');
    if (ok) this.showNotification(`Case "${u.removed.name}" restored`, 'success');
    return ok;
  }

  _casesTouch(id, type, detail) {
    const C = globalThis.SocCases;
    if (!C.findCase(this._cases, id)) return Promise.resolve(false);
    return this._casesCommit(C.touch(this._cases, id, type, Date.now(), detail), 'Failed to update the case');
  }

  async _casesExport(id) {
    const C = globalThis.SocCases;
    const c = C.findCase(this._cases, id);
    if (!c) return null;
    const json = C.exportCase(c, Date.now());
    downloadFile(C.exportFilename(c), json);
    await this._casesTouch(id, 'exported', 'JSON');
    return json;
  }

  async _casesImportText(text) {
    const C = globalThis.SocCases;
    const res = C.parseImport(String(text ?? ''), { now: Date.now(), existing: this._cases });
    if (!res.ok) {
      this.showNotification(`Case import failed: ${res.error}`, 'error');
      return null;
    }
    const ok = await this._casesCommit(C.upsert(this._cases, res.case), 'Failed to import the case');
    if (!ok) return null;
    this.showNotification(`Imported case "${res.case.name}"`, 'success');
    return res.case;
  }

  _casesCompare(idA, idB) {
    const C = globalThis.SocCases;
    const a = C.findCase(this._cases, idA);
    const b = C.findCase(this._cases, idB);
    if (!a || !b) return null;
    const result = C.compare(a, b);
    return { result, text: C.formatComparison(result, a.name, b.name) };
  }

  _casesCompareSelected() {
    const a = document.getElementById('caseCompareA')?.value;
    const b = document.getElementById('caseCompareB')?.value;
    if (!a || !b || a === b) {
      this.showNotification('Pick two different cases to compare', 'error');
      return null;
    }
    const cmp = this._casesCompare(a, b);
    if (!cmp) return null;
    const out = document.getElementById('caseCompareOutput');
    if (out) { out.textContent = cmp.text; out.hidden = false; }
    const copy = document.getElementById('caseCompareCopyBtn');
    if (copy) copy.hidden = false;
    return cmp;
  }

  _casesToggleTimeline(id) {
    this._caseTimelineOpen = this._caseTimelineOpen === id ? null : id;
    this._casesRender();
  }

  _casesRender() {
    const C = globalThis.SocCases;
    const list = document.getElementById('casesList');
    const count = document.getElementById('casesCount');
    if (count) count.textContent = `(${this._cases.length}/${C.LIMITS.maxCases})`;
    this._casesSyncInputDefault();
    if (list) {
      if (!this._cases.length) {
        list.innerHTML = '<div class="settings-hint">No saved cases. Analyze something, name it and press Save case.</div>';
      } else {
        const fmt = (t) => new Date(t).toISOString().slice(0, 16).replace('T', ' ');
        const icon = { open: 'fa-folder-open', rename: 'fa-pen', duplicate: 'fa-clone', export: 'fa-file-export', timeline: 'fa-clock-rotate-left', delete: 'fa-trash' };
        list.innerHTML = this._cases.map((c) => {
          const id = this.escapeHtml(c.id);
          const name = this.escapeHtml(c.name);
          const buttons = ['open', 'rename', 'duplicate', 'export', 'timeline', 'delete'].map((a) =>
            `<button type="button" class="btn btn-secondary btn-small btn-icon" data-case-action="${a}" data-case-id="${id}" title="${a[0].toUpperCase() + a.slice(1)} ${name}" aria-label="${a[0].toUpperCase() + a.slice(1)} ${name}"><i class="fa-solid ${icon[a]}" aria-hidden="true"></i></button>`).join('');
          const tags = c.tags.length ? ` · ${c.tags.map((t) => this.escapeHtml(t)).join(', ')}` : '';
          const active = c.id === this._activeCaseId ? ' <b>(open)</b>' : '';
          const timeline = this._caseTimelineOpen === c.id
            ? `<ol class="settings-hint case-timeline">${c.events.map((e) =>
              `<li>${this.escapeHtml(fmt(e.at))} ${this.escapeHtml(e.type)}${e.detail ? ': ' + this.escapeHtml(e.detail) : ''}</li>`).join('')}</ol>`
            : '';
          return `<div class="snippet-item case-row" role="listitem" data-case-row="${id}">
            <div class="case-row-head">
              <span class="case-name">${name}${active}</span>
              <span class="case-actions">${buttons}</span>
            </div>
            <div class="settings-hint">${c.iocs.length} IOC${c.iocs.length === 1 ? '' : 's'} · ${Object.keys(c.enrichment).length} enriched · ${c.inputSaved ? 'input saved' : 'IOCs only'} · updated ${this.escapeHtml(fmt(c.updatedAt))}${tags}</div>
            ${c.notes ? `<div class="settings-hint case-notes">${this.escapeHtml(this.truncateText(c.notes, 160))}</div>` : ''}
            ${timeline}
          </div>`;
        }).join('');
      }
    }
    for (const selId of ['caseCompareA', 'caseCompareB']) {
      const sel = document.getElementById(selId);
      if (!sel) continue;
      const prev = sel.value;
      sel.innerHTML = this._cases.map((c) => `<option value="${this.escapeHtml(c.id)}">${this.escapeHtml(this.truncateText(c.name, 40))}</option>`).join('');
      if (prev && this._cases.some((c) => c.id === prev)) sel.value = prev;
      else if (selId === 'caseCompareB' && this._cases[1]) sel.value = this._cases[1].id;
    }
  }
  // === end f-cases ===

  // === f-osint: custom OSINT placeholders, type picker, recommended pack ===

  // Render the per-source IOC type checkboxes into #osintTypesPicker.
  _osintRenderTypePicker(types) {
    const box = document.getElementById('osintTypesPicker');
    if (!box) return;
    const selected = new Set(SocOsintTpl.typesList(types));
    const all = selected.has('all');
    box.innerHTML = SocOsintTpl.CATEGORIES.map((c) => `
      <label class="settings-radio"><input type="checkbox" data-osint-type="${this.escapeHtml(c.value)}"${!all && selected.has(c.value) ? ' checked' : ''}> ${this.escapeHtml(c.label)}</label>`).join('');
  }

  // Checked categories, normalised for storage ('all' when none checked).
  _osintReadTypePicker() {
    const box = document.getElementById('osintTypesPicker');
    const checked = box ? Array.from(box.querySelectorAll('input[data-osint-type]:checked')) : [];
    return SocOsintTpl.normalizeTypes(checked.map((i) => i.dataset.osintType));
  }

  // Append the curated source pack, skipping names/URLs already configured.
  addRecommendedOsintSources() {
    const { list, added } = SocOsintTpl.mergeRecommended(this.customOsintSources);
    if (!added) {
      this.showNotification('All recommended sources are already added', 'info');
      return 0;
    }
    this.customOsintSources = list;
    this.saveCustomOsintSources();
    this.displayCustomOsintSources();
    this.showNotification(`Added ${added} recommended OSINT source(s)`, 'success');
    return added;
  }

  // === end f-osint ===

  // === IOC Graph Visualization ===
  generateIOCGraph(iocs) {
    iocs = this._allowlistGraphIocs(iocs);
    const graphContainer = document.getElementById('iocGraph');
    if (!graphContainer || !this.enableGraph) return;

    // Destroy existing graph to prevent memory leaks
    if (this.iocGraph) {
      this.iocGraph.destroy();
      this.iocGraph = null;
    }

    // Build nodes and edges for visualization
    const nodes = new vis.DataSet();
    const edges = new vis.DataSet();
    const nodeMap = new Map();

    // Create nodes for each IOC
    iocs.forEach((ioc, index) => {
      const nodeId = `ioc_${index}`;
      nodeMap.set(ioc.value, nodeId);

      nodes.add({
        id: nodeId,
        label: this.truncateText(ioc.value, 20),
        group: ioc.category,
        title: `${ioc.type}: ${ioc.value}`,
        font: { size: 12 }
      });
    });

    // Create edges based on relationships
    this.detectIOCRelationships(iocs).forEach(relationship => {
      const sourceNode = nodeMap.get(relationship.source);
      const targetNode = nodeMap.get(relationship.target);

      if (sourceNode && targetNode) {
        edges.add({
          from: sourceNode,
          to: targetNode,
          label: relationship.type,
          font: { size: 10 }
        });
      }
    });

    // Configure visualization options (colors come from the active theme)
    const themed = this._graphThemeOptions();
    const options = {
      nodes: {
        shape: 'dot',
        size: 16,
        font: themed.nodes.font,
        color: themed.nodes.color,
        borderWidth: 2
      },
      edges: {
        color: themed.edges.color,
        font: themed.edges.font,
        width: 2,
        arrows: { to: { enabled: true, scaleFactor: 0.5 } }
      },
      groups: themed.groups,
      physics: {
        enabled: true,
        stabilization: { iterations: 100 }
      },
      interaction: {
        hover: true,
        tooltipDelay: 200
      }
    };

    // Show graph container and render
    graphContainer.classList.add('active');
    this.graphNodes = nodes;
    this.graphEdges = edges;
    this.iocGraph = new vis.Network(graphContainer, { nodes, edges }, options);

    // Add double-click handler to enrich passive DNS for domain nodes
    this.iocGraph.on('doubleClick', (params) => {
      try {
        if (params.nodes && params.nodes.length) {
          const nodeId = params.nodes[0];
          const node = this.graphNodes.get(nodeId);
          if (node && node.group === 'domain') {
            const domainValue = (node.title && node.title.includes(':')) ? node.title.split(':').slice(1).join(':').trim() : node.label;
            // Ask background to enrich passive DNS (VirusTotal fallback)
            chrome.runtime.sendMessage({ action: 'passiveDnsEnrich', domain: domainValue }, (response) => {
              void chrome.runtime.lastError;
              if (!response) return;
              if (response.fallback === 'web') {
                this.showNotification('Passive DNS', 'Opened VirusTotal web UI for manual lookup');
                return;
              }

              const records = response.records || [];
              // Add resulting IP nodes and edges
              records.forEach((rec) => {
                if (!rec || !rec.ip) return;
                const ipId = `ip_${rec.ip.replace(/[^0-9a-fA-F\.:]/g, '_')}`;
                if (!this.graphNodes.get(ipId)) {
                  this.graphNodes.add({ id: ipId, label: rec.ip, group: 'ip', title: `ip: ${rec.ip}` });
                }

                // Edge metadata: lastSeen if available
                const edgeId = `edge_${nodeId}_${ipId}`;
                if (!this.graphEdges.get(edgeId)) {
                  const edgeObj = { id: edgeId, from: nodeId, to: ipId, label: 'passive-dns', title: rec.lastSeen ? `lastSeen: ${rec.lastSeen}` : '' };
                  // Use dashed line for historical data
                  if (rec.lastSeen) edgeObj.dashes = true;
                  this.graphEdges.add(edgeObj);
                }
              });

              this.showNotification('Passive DNS Enriched', `${records.length} records added to graph`);
            });
          }
        }
      } catch (e) {
        console.error('Passive DNS handler error:', e);
      }
    });

    // Right-click handler to show a small context menu for nodes.
    // vis-network emits `oncontext` for right-clicks (its `click` event only
    // fires for button 0), and the native contextmenu must be preventDefault'ed
    // or the OS menu wins. For `oncontext`, params.event IS the native event
    // (no .srcEvent — that only exists on hammer-wrapped events), params.nodes
    // holds the current selection (not the node under the pointer), and
    // params.pointer.DOM is the documented getNodeAt() input.
    this._removeGraphContextIfExists = () => {
      const existing = document.getElementById('graphNodeContextMenu');
      if (existing && existing.parentElement) existing.parentElement.removeChild(existing);
    };

    this.iocGraph.on('oncontext', (params) => {
      try {
        const ev = params.event;
        if (!ev || ev.type !== 'contextmenu') return;
        ev.preventDefault();

        // Remove any existing menu first
        this._removeGraphContextIfExists();

        if (!params.pointer || !params.pointer.DOM) return;
        const nodeId = this.iocGraph.getNodeAt(params.pointer.DOM);
        if (!nodeId) return;
        const node = this.graphNodes.get(nodeId);
        if (!node) return;

        // Build menu items based on node type
        const items = [];
        if (node.group === 'domain') {
          items.push({ id: 'domain-agent-enrich', label: 'Enrich Domain (Agents)' });
          items.push({ id: 'pdns', label: 'Enrich Passive DNS' });
          items.push({ id: 'open-vt', label: 'Open in VirusTotal' });
          items.push({ id: 'open-cyberchef', label: 'Open in CyberChef' });
        } else if (node.group === 'ip') {
          items.push({ id: 'ip-agent-enrich', label: 'Enrich IP (Agents)' });
          items.push({ id: 'asn', label: 'Lookup ASN' });
          items.push({ id: 'open-vt', label: 'Open in VirusTotal' });
          items.push({ id: 'open-cyberchef', label: 'Open in CyberChef' });
        } else if (['hash', 'md5', 'sha1', 'sha256', 'sha512'].includes(node.group)) {
          items.push({ id: 'hash-agent-enrich', label: 'Enrich Hash (Agents)' });
          items.push({ id: 'open-vt', label: 'Open in VirusTotal' });
          items.push({ id: 'open-cyberchef', label: 'Open in CyberChef' });
        } else if (node.group === 'url') {
          if (/^https?:\/\//i.test(this.getNodeValue(node))) items.push({ id: 'url-agent-enrich', label: 'Enrich URL (Agents)' });
          items.push({ id: 'open-vt', label: 'Open in VirusTotal' });
          items.push({ id: 'open-cyberchef', label: 'Open in CyberChef' });
        } else {
          items.push({ id: 'open-cyberchef', label: 'Open in CyberChef' });
        }

        // Create menu element (viewport-safe placement and keyboard accessible)
        const menu = document.createElement('div');
        menu.id = 'graphNodeContextMenu';
        menu.setAttribute('role', 'menu');
        menu.tabIndex = -1;
        menu.style.position = 'fixed';
        menu.style.zIndex = 9999;
        menu.style.background = 'var(--bg-accent)';
        menu.style.border = '1px solid var(--border-primary)';
        menu.style.padding = '6px';
        menu.style.borderRadius = '6px';
        menu.style.boxShadow = '0 6px 18px rgba(0,0,0,0.4)';
        // initial placement
        let left = ev.clientX;
        let top = ev.clientY;
        const vw = Math.max(document.documentElement.clientWidth || 0, window.innerWidth || 0);
        const vh = Math.max(document.documentElement.clientHeight || 0, window.innerHeight || 0);
        const estimatedWidth = 220;
        const estimatedHeight = items.length * 36 + 12;
        if (left + estimatedWidth > vw) left = Math.max(8, vw - estimatedWidth - 8);
        if (top + estimatedHeight > vh) top = Math.max(8, vh - estimatedHeight - 8);
        menu.style.left = `${left}px`;
        menu.style.top = `${top}px`;

        items.forEach((it, idx) => {
          const el = document.createElement('div');
          el.textContent = it.label;
          el.style.padding = '6px 10px';
          el.style.cursor = 'pointer';
          el.style.color = 'var(--text-primary)';
          el.tabIndex = 0;
          el.setAttribute('role', 'menuitem');
          el.dataset.menuIndex = idx;
          el.addEventListener('click', (e) => {
            e.stopPropagation();
            this._removeGraphContextIfExists();
            if (it.id === 'pdns') {
              const domainValue = (node.title && node.title.includes(':')) ? node.title.split(':').slice(1).join(':').trim() : node.label;
              chrome.runtime.sendMessage({ action: 'passiveDnsEnrich', domain: domainValue }, (response) => {
                void chrome.runtime.lastError;
                if (!response) return;
                if (response.fallback === 'web') {
                  this.showNotification('Passive DNS', 'Opened VirusTotal web UI for manual lookup');
                  return;
                }
                const records = response.records || [];
                records.forEach((rec) => {
                  if (!rec || !rec.ip) return;
                  const ipId = `ip_${rec.ip.replace(/[^0-9a-fA-F\.:]/g, '_')}`;
                  if (!this.graphNodes.get(ipId)) {
                    this.graphNodes.add({ id: ipId, label: rec.ip, group: 'ip', title: `ip: ${rec.ip}` });
                  }
                  const edgeId = `edge_${nodeId}_${ipId}`;
                  if (!this.graphEdges.get(edgeId)) {
                    const edgeObj = { id: edgeId, from: nodeId, to: ipId, label: 'passive-dns', title: rec.lastSeen ? `lastSeen: ${rec.lastSeen}` : '' };
                    if (rec.lastSeen) edgeObj.dashes = true;
                    this.graphEdges.add(edgeObj);
                  }
                });
                this.showNotification('Passive DNS Enriched', `${records.length} records added to graph`);
              });
            } else if (it.id === 'ip-agent-enrich') {
              const ipValue = this.getNodeValue(node);
              this.triggerIpEnrichment(ipValue, nodeId);
            } else if (it.id === 'hash-agent-enrich') {
              const hashValue = this.getNodeValue(node);
              this.triggerHashEnrichment(hashValue, nodeId);
            } else if (it.id === 'domain-agent-enrich') {
              const domainValue = this.getNodeValue(node);
              this.triggerDomainEnrichment(domainValue, nodeId);
            } else if (it.id === 'url-agent-enrich') {
              const urlValue = this.getNodeValue(node);
              this.triggerUrlEnrichment(urlValue, nodeId);
            } else if (it.id === 'asn') {
              const ipValue = this.getNodeValue(node);
              chrome.runtime.sendMessage({ action: 'asnEnrich', ip: ipValue }, (resp) => {
                void chrome.runtime.lastError;
                if (!resp) return;
                if (resp.fallback === 'web') {
                  this.showNotification('ASN', 'Opened ipinfo web UI for manual lookup');
                  return;
                }
                const asn = resp.asn;
                if (asn && (asn.number || asn.name)) {
                  const idLabel = asn.number || ('ASN_' + (asn.name || '').replace(/\s+/g, '_'));
                  const asnId = `asn_${idLabel}`;
                  if (!this.graphNodes.get(asnId)) {
                    const titleParts = [];
                    if (asn.number) titleParts.push(asn.number);
                    if (asn.name) titleParts.push(asn.name);
                    if (asn.prefix) titleParts.push(asn.prefix);
                    if (asn.registry) titleParts.push(asn.registry);
                    this.graphNodes.add({ id: asnId, label: asn.number || (asn.name || 'ASN'), group: 'asn', title: `ASN: ${titleParts.join(' | ')}` });
                  }
                  const edgeId = `edge_${nodeId}_${asnId}`;
                  if (!this.graphEdges.get(edgeId)) {
                    this.graphEdges.add({ id: edgeId, from: nodeId, to: asnId, label: 'belongs-to' });
                  }
                  this.showNotification('ASN Added', `${asn.number || ''} ${asn.name || ''}`);
                } else {
                  this.showNotification('ASN Lookup', 'No ASN info found');
                }
              });
            } else if (it.id === 'open-vt') {
              const val = (node.title && node.title.includes(':')) ? node.title.split(':').slice(1).join(':').trim() : node.label;
              const vtLink = /^https?:\/\//i.test(val)
                ? `https://www.virustotal.com/gui/url/${vtUrlId(val)}`
                : `https://www.virustotal.com/gui/search/${encodeURIComponent(val)}`;
              window.open(vtLink, '_blank');
            } else if (it.id === 'open-cyberchef') {
              const val = (node.title && node.title.includes(':')) ? node.title.split(':').slice(1).join(':').trim() : node.label;
              chrome.storage.local.get(['cyberchefUrl'], (res) => {
                const cyberchefUrl = res.cyberchefUrl || 'https://gchq.github.io/CyberChef';
                // CyberChef expects Base64 encoded UTF-8 input
                const encodedInput = utf8ToBase64(val);
                window.open(`${cyberchefUrl}/#input=${encodedInput}`, '_blank');
              });
            }
          });
          menu.appendChild(el);
        });

        document.body.appendChild(menu);

        // Keyboard navigation for menu
        const itemsEls = Array.from(menu.querySelectorAll('[role="menuitem"]'));
        let focusedIndex = 0;
        const focusItem = (i) => {
          if (i < 0) i = itemsEls.length - 1;
          if (i >= itemsEls.length) i = 0;
          itemsEls.forEach((el, idx) => el.style.background = idx === i ? 'var(--bg-accent-dark)' : 'transparent');
          itemsEls[i].focus();
          focusedIndex = i;
        };
        if (itemsEls.length) focusItem(0);
        const keyHandler = (e) => {
          if (e.key === 'ArrowDown') { e.preventDefault(); focusItem(focusedIndex + 1); }
          else if (e.key === 'ArrowUp') { e.preventDefault(); focusItem(focusedIndex - 1); }
          else if (e.key === 'Enter') { e.preventDefault(); itemsEls[focusedIndex].click(); }
          else if (e.key === 'Escape') {
            // Claim the Escape so the global handler does not also clear the analysis (UI-5).
            e.preventDefault(); e.stopPropagation();
            this._removeGraphContextIfExists();
          }
        };
        menu.addEventListener('keydown', keyHandler);

        // Close on next click anywhere
        setTimeout(() => {
          document.addEventListener('click', this._removeGraphContextIfExists, { once: true });
        }, 10);
      } catch (e) {
        console.error('Graph context menu error:', e);
      }
    });
  }

  detectIOCRelationships(iocs) {
    const relationships = [];

    // Group IOCs by category for more efficient matching
    const urlIOCs = [];
    const domainIOCs = [];
    const emailIOCs = [];

    for (const ioc of iocs) {
      if (ioc.category === 'url') urlIOCs.push(ioc);
      else if (ioc.category === 'domain') domainIOCs.push(ioc);
      else if (ioc.category === 'email') emailIOCs.push(ioc);
    }

    // Exact host match (or a parent domain), never a substring: since EX-2
    // keeps evil.com next to https://notevil.com/x, a substring test drew a
    // false edge between them in the graph and the Obsidian export.
    const hostMatches = (host, domain) => {
      const h = String(host || '').toLowerCase();
      const d = String(domain || '').toLowerCase();
      return !!h && !!d && (h === d || h.endsWith('.' + d));
    };

    // URL to domain relationships
    for (const url of urlIOCs) {
      const parsed = this._parseUrl(String(url.value));
      for (const domain of domainIOCs) {
        if (parsed && hostMatches(parsed.host, domain.value)) {
          relationships.push({
            source: url.value,
            target: domain.value,
            type: 'contains'
          });
        }
      }
    }

    // Email to domain relationships
    for (const email of emailIOCs) {
      const emailHost = String(email.value).slice(String(email.value).lastIndexOf('@') + 1);
      for (const domain of domainIOCs) {
        if (hostMatches(emailHost, domain.value)) {
          relationships.push({
            source: email.value,
            target: domain.value,
            type: 'uses'
          });
        }
      }
    }

    return relationships;
  }

  getNodeValue(node) {
    if (!node) return '';
    if (node.title && node.title.includes(':')) {
      const parts = node.title.split(':');
      parts.shift();
      const candidate = parts.join(':').trim();
      if (candidate) return candidate;
    }
    return (node.label || '').toString().trim();
  }

  buildEnrichmentErrorMessage(res) {
    if (!res) return 'Enrichment failed: no response received (possible network or extension error).';
    const details = [];
    if (typeof res.errorMessage === 'string' && res.errorMessage.trim()) details.push(res.errorMessage.trim());
    if (res.errorCode) details.push(`code: ${res.errorCode}`);
    if (res.statusCode) details.push(`status: ${res.statusCode}`);
    if (!details.length && typeof res.status === 'string' && res.status.trim() && res.status !== 'error') {
      details.push(`status: ${res.status.trim()}`);
    }
    if (!details.length) return 'Enrichment failed due to an unknown error.';
    return `Enrichment failed: ${details.join(' | ')}`;
  }

  async triggerIpEnrichment(ipValue, nodeId) {
    const ok = await this._ensureConsent('enrichment'); if (!ok) return;
    try {
      this.showNotification('Enriching IP...', 'info');
    } catch (e) {
      // Continue enrichment even if the initial notification fails, but log for diagnostics.
      console.error('Failed to show "Enriching IP..." notification', e);
    }
    chrome.runtime.sendMessage({ action: 'agentEnrich', iocType: 'ip', ioc: ipValue }, (res) => {
      void chrome.runtime.lastError;
      if (!res || res.status === 'error') {
        const message = this.buildEnrichmentErrorMessage(res);
        this.showNotification(message, 'error');
        return;
      }
      this.applyAgentResultToGraph(res, nodeId, ipValue);
      this.showEnrichmentPanel(res);
      this.showNotification(`IP enriched: ${this._evidenceLine(res, { max: 3 })}`, 'success');
    });
  }

  applyAgentResultToGraph(result, ipNodeId, ipValue) {
    if (!this.graphNodes || !this.graphEdges) return;
    const nodes = Array.isArray(result.nodes) ? result.nodes : [];
    const edges = Array.isArray(result.edges) ? result.edges : [];

    const canonicalIoc = result && typeof result.ioc === 'string'
      ? result.ioc.trim()
      : (result && result.ioc != null ? String(result.ioc).trim() : null);
    const canonicalIpValue = typeof ipValue === 'string'
      ? ipValue.trim()
      : (ipValue != null ? String(ipValue).trim() : null);

    nodes.forEach((n) => {
      if (!n || !n.id) return;
      if (!this.graphNodes.get(n.id)) {
        this.graphNodes.add({
          id: n.id,
          label: n.label || n.id,
          group: n.type || 'unknown',
          title: n.type ? `${n.type}: ${n.label || n.id}` : n.label || n.id
        });
      }
    });

    edges.forEach((edge) => {
      if (!edge) return;
      const fromMatchesCanonical =
        (canonicalIoc != null && edge.from === canonicalIoc) ||
        (canonicalIpValue != null && edge.from === canonicalIpValue);
      const toMatchesCanonical =
        (canonicalIoc != null && edge.to === canonicalIoc) ||
        (canonicalIpValue != null && edge.to === canonicalIpValue);
      const fromId = fromMatchesCanonical ? ipNodeId : edge.from;
      const toId = toMatchesCanonical ? ipNodeId : edge.to;
      const effectiveLabel = edge.label || 'enrich';
      const edgeDescriptor = {
        from: fromId,
        to: toId,
        label: effectiveLabel,
        source: edge.properties?.source || ''
      };
      const computedEdgeId = 'edge_' + FNV1A.hash(JSON.stringify(edgeDescriptor));
      const edgeId = edge.id || computedEdgeId;
      if (!this.graphEdges.get(edgeId)) {
        this.graphEdges.add({
          id: edgeId,
          from: fromId,
          to: toId,
          label: effectiveLabel,
          title: edge.properties?.source || effectiveLabel,
          dashes: edge.dashes || false
        });
      }
    });
  }

  async triggerHashEnrichment(hashValue, nodeId) {
    const ok = await this._ensureConsent('enrichment'); if (!ok) return;
    this.showNotification('Enriching hash...', 'info');
    chrome.runtime.sendMessage({ action: 'agentEnrich', iocType: 'hash', ioc: hashValue }, (res) => {
      void chrome.runtime.lastError;
      if (!res || res.status === 'error') {
        this.showNotification(this.buildEnrichmentErrorMessage(res), 'error');
        return;
      }
      this.applyAgentResultToGraph(res, nodeId, hashValue);
      this.showEnrichmentPanel(res);
      this.showNotification(`Hash enriched: ${this._evidenceLine(res, { max: 3 })}`, 'success');
    });
  }

  async triggerDomainEnrichment(domainValue, nodeId) {
    const ok = await this._ensureConsent('enrichment'); if (!ok) return;
    this.showNotification('Enriching domain...', 'info');
    chrome.runtime.sendMessage({ action: 'agentEnrich', iocType: 'domain', ioc: domainValue }, (res) => {
      void chrome.runtime.lastError;
      if (!res || res.status === 'error') {
        this.showNotification(this.buildEnrichmentErrorMessage(res), 'error');
        return;
      }
      this.applyAgentResultToGraph(res, nodeId, domainValue);
      this.showEnrichmentPanel(res);
      const subs = res.summary?.subdomains || 0;
      const ips = res.summary?.resolvedIPs || 0;
      this.showNotification(`Domain enriched (${ips} IPs, ${subs} subdomains)`, 'success');
    });
  }

  async triggerUrlEnrichment(urlValue, nodeId) {
    const ok = await this._ensureConsent('enrichment'); if (!ok) return;
    this.showNotification('Enriching URL...', 'info');
    chrome.runtime.sendMessage({ action: 'agentEnrich', iocType: 'url', ioc: urlValue }, (res) => {
      void chrome.runtime.lastError;
      if (!res || res.status === 'error') {
        this.showNotification(this.buildEnrichmentErrorMessage(res), 'error');
        return;
      }
      this.applyAgentResultToGraph(res, nodeId, urlValue);
      this.showEnrichmentPanel(res);
      this.showNotification(`URL enriched: ${this._evidenceLine(res, { max: 3 })}`, 'success');
    });
  }

  showEnrichmentPanel(result) {
    const panel = document.getElementById('enrichmentDetailPanel');
    const iocLabel = document.getElementById('enrichmentPanelIoc');
    const verdictBadge = document.getElementById('enrichmentVerdictBadge');
    const factsEl = document.getElementById('enrichmentFacts');
    const sourceCards = document.getElementById('enrichmentSourceCards');
    const timestamp = document.getElementById('enrichmentTimestamp');
    const body = document.getElementById('enrichmentPanelBody');
    const chevron = document.getElementById('enrichmentPanelChevron');
    if (!panel) return;

    if (iocLabel) iocLabel.textContent = `${result.iocType?.toUpperCase() || 'IOC'}: ${result.ioc || ''}`;
    // No merged verdict: the badge counts sources that answered, and the
    // facts list says what each one reported, attributed.
    const facts = this._evidenceFacts(result);
    if (verdictBadge) {
      const answered = facts.filter((f) => f.status === 'success').length;
      verdictBadge.textContent = `${answered}/${facts.length} sources answered`;
      verdictBadge.className = 'enrichment-verdict-badge unknown';
    }
    if (factsEl) {
      factsEl.innerHTML = facts.length
        ? facts.map((f) => `<div class="enrichment-fact ${this.escapeHtml(f.status)}"><span class="enrichment-fact-source">${this.escapeHtml(f.name)}</span><span class="enrichment-fact-text">${this.escapeHtml(f.fact)}</span></div>`).join('')
        : '<div class="settings-hint">No sources returned data.</div>';
    }

    if (timestamp) {
      const t = result.timestamp ? new Date(result.timestamp) : new Date();
      timestamp.textContent = t.toLocaleTimeString();
    }

    if (sourceCards) {
      const sources = Array.isArray(result.sources) ? result.sources : [];
      sourceCards.innerHTML = sources.map((s) => {
        const statusClass = s.status || 'error';
        const dataLines = s.data ? Object.entries(s.data)
          .filter(([, v]) => v !== null && v !== undefined && v !== '')
          .slice(0, 6)
          .map(([k, v]) => {
            const display = typeof v === 'object' ? JSON.stringify(v) : String(v);
            return `<span class="source-data-line"><b>${this.escapeHtml(k)}:</b> ${this.escapeHtml(display.slice(0, 80))}<button class="source-copy-btn" data-copy="${this.escapeHtml(display)}" title="Copy value" aria-label="Copy ${this.escapeHtml(k)}"><i class="fa-solid fa-copy" aria-hidden="true"></i></button></span>`;
          })
          .join('') : '';
        // Defense-in-depth: only render apiUrl if it is an https:// deep link, so a
        // future provider cannot accidentally turn the Source button into a
        // javascript: URL via attribute interpolation.
        const safeApiUrl = (typeof s.apiUrl === 'string' && s.apiUrl.startsWith('https://'))
          ? s.apiUrl
          : '';
        const apiLink = safeApiUrl
          ? `<a class="source-link" href="${this.escapeHtml(safeApiUrl)}" target="_blank" rel="noopener noreferrer" title="${this.escapeHtml(safeApiUrl)}"><i class="fa-solid fa-arrow-up-right-from-square"></i> Source</a>`
          : '';
        const cachedBadge = s.cached ? '<span class="source-cached-badge">cached</span>' : '';
        const safeProvider = String(s.provider || 'src').replace(/[^a-z0-9]/gi, '_');
        const rawId = `raw_${safeProvider}_${Date.now()}`;
        const rawJson = JSON.stringify(s.data || {}, null, 2).slice(0, 2000);
        // urlscan live scans are opt-in (contract with WS bg): the background
        // only searches existing scans and sets canSubmit when a live scan is
        // possible. Submitting makes urlscan.io fetch the URL.
        const submitUrl = String(result.ioc || (s.data && s.data.url) || '');
        const urlscanSubmit = String(s.provider || '').toLowerCase() === 'urlscan' && s.canSubmit === true && submitUrl
          ? `<div class="urlscan-submit">
    <div class="settings-hint warn">urlscan.io will visit this URL; the owner may notice.</div>
    <button type="button" class="btn btn-small urlscan-submit-btn" data-url="${this.escapeHtml(submitUrl)}">Submit live urlscan scan</button>
    <div class="urlscan-submit-result" role="status"></div>
  </div>`
          : '';
        return `
<div class="enrichment-source-card">
  <div class="source-header">
    <span class="source-name">${this.escapeHtml(s.displayName || s.provider || 'Unknown')}</span>
    <span class="source-status ${this.escapeHtml(statusClass)}">${this.escapeHtml(statusClass)}</span>
  </div>
  ${s.status === 'error' ? `<div class="settings-hint error">${this.escapeHtml(s.errorMessage || 'Unknown error')}</div>` : ''}
  <div class="source-data">${dataLines || '<span class="settings-hint">No data</span>'}</div>
  <div class="source-meta">
    ${apiLink}
    ${cachedBadge}
    <button class="enrichment-raw-toggle" data-raw-target="${this.escapeHtml(rawId)}">View JSON</button>
  </div>
  ${urlscanSubmit}
  <pre class="enrichment-raw-json" id="${this.escapeHtml(rawId)}">${this.escapeHtml(rawJson)}</pre>
</div>`;
      }).join('');

      // Wire up the View JSON toggle buttons via addEventListener instead of
      // inline onclick attributes — keeps CSP-friendly and removes any XSS risk
      // from attribute interpolation.
      sourceCards.querySelectorAll('.enrichment-raw-toggle').forEach((btn) => {
        btn.addEventListener('click', () => {
          const targetId = btn.getAttribute('data-raw-target');
          if (!targetId) return;
          const el = document.getElementById(targetId);
          if (!el) return;
          el.classList.toggle('open');
          btn.textContent = el.classList.contains('open') ? 'Hide JSON' : 'View JSON';
        });
      });

      sourceCards.querySelectorAll('.urlscan-submit-btn').forEach((btn) => {
        btn.addEventListener('click', (ev) => {
          ev.stopPropagation();
          this._submitUrlscan(btn);
        });
      });

      sourceCards.querySelectorAll('.source-copy-btn').forEach((btn) => {
        btn.addEventListener('click', (ev) => {
          ev.stopPropagation();
          const text = btn.getAttribute('data-copy') || '';
          if (!text) return;
          navigator.clipboard.writeText(text).then(() => {
            this.showNotification('Copied to clipboard', 'success');
          }).catch(() => {
            this.showNotification('Copy failed', 'error');
          });
        });
      });
    }

    panel.style.display = 'block';
    if (body) body.classList.add('open');
    if (chevron) chevron.style.transform = 'rotate(90deg)';

    panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });

    panel._lastResult = result;
  }

  updateGraphVisibility() {
    const graphContainer = document.getElementById('iocGraph');
    const enableGraphToggle = document.getElementById('enableGraphToggle');

    if (enableGraphToggle) {
      enableGraphToggle.checked = this.enableGraph;
    }

    if (graphContainer) {
      if (this.enableGraph) {
        graphContainer.classList.add('active');
      } else {
        graphContainer.classList.remove('active');
      }
    }
  }

  _syncExpandAllLinksState() {
    const links = Array.from(document.querySelectorAll('.ioc-item .osint-links'));
    if (!links.length) return;
    const anyHidden = links.some((el) => el.hidden);
    const btn = document.getElementById('expandAllLinksBtn');
    const label = document.getElementById('expandAllLinksLabel');
    if (btn) {
      btn.setAttribute('aria-expanded', anyHidden ? 'false' : 'true');
      btn.classList.toggle('collapsed', anyHidden);
    }
    if (label) label.textContent = anyHidden ? 'Expand all links' : 'Collapse all links';
  }

  _toggleAllOsintLinks() {
    const links = Array.from(document.querySelectorAll('.ioc-item .osint-links'));
    if (!links.length) return;
    const anyHidden = links.some((el) => el.hidden);
    links.forEach((el) => { el.hidden = !anyHidden; });
    this.linksExpanded = anyHidden;
    this.saveSettings();
    this._syncExpandAllLinksState();
  }

  _applyGraphCollapsed() {
    const btn = document.getElementById('graphCollapseBtn');
    const container = document.getElementById('iocGraph');
    if (btn) {
      btn.setAttribute('aria-expanded', this.graphCollapsed ? 'false' : 'true');
      btn.classList.toggle('collapsed', this.graphCollapsed);
    }
    if (!container) return;
    if (this.graphCollapsed) {
      container.classList.remove('active');
    } else if (this.iocGraph) {
      container.classList.add('active');
    }
  }

  _toggleGraphCollapsed() {
    this.graphCollapsed = !this.graphCollapsed;
    this.saveSettings();
    this._applyGraphCollapsed();
    // Collapsed sessions never rendered the graph (lazy); regenerate on expand.
    if (!this.graphCollapsed && this.enableGraph && !this.iocGraph && this.lastIOCs && this.lastIOCs.length) {
      this.generateIOCGraph(this.lastIOCs);
    }
  }

  clearGraph() {
    const graphContainer = document.getElementById('iocGraph');

    // Destroy the existing graph instance
    if (this.iocGraph) {
      this.iocGraph.destroy();
      this.iocGraph = null;
    }

    // Clear the graph container
    if (graphContainer) {
      graphContainer.innerHTML = '';
      graphContainer.classList.remove('active');
    }

    this.showNotification('Graph visualization cleared', 'success');
  }

  // === Tools Tab ===
  populateToolSelects() {
    const opSel = document.getElementById('transformOp');
    if (opSel) {
      opSel.innerHTML = this.TEXT_TOOLS
        .map(t => `<option value="${this.escapeHtml(t.id)}">${this.escapeHtml(t.label)}</option>`)
        .join('');
    }
    const presetSel = document.getElementById('regexPresetSelect');
    if (presetSel) {
      presetSel.innerHTML = '<option value="">Custom…</option>' + this.REGEX_PRESETS
        .map(p => `<option value="${this.escapeHtml(p.id)}">${this.escapeHtml(p.label)}</option>`)
        .join('');
    }
  }

  async shaText(text, algorithm) {
    const hashBuffer = await crypto.subtle.digest(algorithm, new TextEncoder().encode(String(text)));
    return this.bufferToHex(hashBuffer);
  }

  async runTextTool() {
    const inputEl = document.getElementById('transformInput');
    const opSel = document.getElementById('transformOp');
    const outputEl = document.getElementById('transformOutput');
    const errorEl = document.getElementById('transformError');
    if (!inputEl || !opSel || !outputEl || !errorEl) return;
    const tool = this.TEXT_TOOLS.find(t => t.id === opSel.value);
    if (!tool) return;
    try {
      outputEl.textContent = await tool.fn(inputEl.value);
      errorEl.textContent = '';
      errorEl.style.display = 'none';
    } catch (e) {
      // Tool failures are analyst-input problems — show them, never throw.
      outputEl.textContent = '';
      errorEl.textContent = e && e.message ? e.message : String(e);
      errorEl.style.display = 'block';
    }
  }

  copyTransformOutput() {
    const outputEl = document.getElementById('transformOutput');
    if (outputEl && outputEl.textContent) this.copyToClipboard(outputEl.textContent);
  }

  useTransformOutputAsInput() {
    const inputEl = document.getElementById('transformInput');
    const outputEl = document.getElementById('transformOutput');
    if (inputEl && outputEl) inputEl.value = outputEl.textContent;
  }

  // === Tool cards: collapsible (details) + drag-resizable body ===
  // State lives in socSettings.toolCards: { filehash: { open: true, height: 0 }, ... }

  _normalizeToolCards(stored) {
    const cards = {};
    for (const id of this.TOOL_CARD_IDS) {
      const c = (stored && stored[id]) || {};
      const h = Number(c.height) || 0;
      // Clamp persisted heights here, at the boundary — the drag path
      // clamps too, but stored values must never bypass the table.
      cards[id] = { open: c.open !== false, height: h > 0 ? this.clampCardHeight(h) : 0 };
    }
    return cards;
  }

  // Single reconciler: push persisted card state onto the DOM.
  applyToolCardState() {
    for (const id of this.TOOL_CARD_IDS) {
      const details = document.getElementById(`toolCard_${id}`);
      if (!details) continue;
      const state = this.toolCards[id];
      // Only transition when the state actually differs: assigning
      // details.open fires a real toggle event, which would write the
      // just-loaded state straight back to storage on every popup open.
      if (details.open !== state.open) details.open = state.open;
      const body = document.getElementById(`toolCardBody_${id}`);
      if (body) body.style.height = state.height > 0 ? state.height + 'px' : '';
    }
  }

  _onToolCardToggle(id) {
    const details = document.getElementById(`toolCard_${id}`);
    if (!details) return;
    // No-op guard: skip the storage write when nothing changed (also
    // covers toggle events fired by applyToolCardState during load).
    if (this.toolCards[id] && this.toolCards[id].open === details.open) return;
    this.toolCards[id] = Object.assign({}, this.toolCards[id], { open: details.open });
    this.saveSettings();
  }

  clampCardHeight(height, min = 120, max = 900) {
    return Math.min(max, Math.max(min, Math.round(Number(height) || 0)));
  }

  _setupToolCardResize(id) {
    const grip = document.getElementById(`toolGrip_${id}`);
    const body = document.getElementById(`toolCardBody_${id}`);
    if (!grip || !body) return;
    let dragging = false;
    let startY = 0;
    let startH = 0;
    grip.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      dragging = true;
      startY = e.clientY;
      startH = body.offsetHeight || parseInt(body.style.height, 10) || 0;
      try { grip.setPointerCapture(e.pointerId); } catch (err) { /* best-effort */ }
      e.preventDefault();
    });
    grip.addEventListener('pointermove', (e) => {
      if (!dragging) return;
      body.style.height = this.clampCardHeight(startH + (e.clientY - startY)) + 'px';
    });
    const endDrag = (e) => {
      if (!dragging) return;
      dragging = false;
      try { grip.releasePointerCapture(e.pointerId); } catch (err) { /* not captured */ }
      this.toolCards[id] = Object.assign({}, this.toolCards[id], { height: parseInt(body.style.height, 10) || 0 });
      this.saveSettings();
    };
    grip.addEventListener('pointerup', endDrag);
    grip.addEventListener('pointercancel', endDrag);
    // Keyboard path for the separator role: arrows resize by 20px steps.
    grip.tabIndex = 0;
    grip.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
      e.preventDefault();
      const cur = parseInt(body.style.height, 10) || body.offsetHeight || 0;
      const next = this.clampCardHeight(cur + (e.key === 'ArrowUp' ? 20 : -20));
      body.style.height = next + 'px';
      this.toolCards[id] = Object.assign({}, this.toolCards[id], { height: next });
      this.saveSettings();
    });
  }

  // Pure regex core: never throws — invalid patterns come back as { error }.
  // Match collection caps at maxMatches: broad patterns over large pastes
  // used to be paced by the removed Run button; live matching needs the cap.
  runRegex(pattern, flags, text, maxMatches = 500) {
    const matches = [];
    try {
      const re = new RegExp(pattern, flags || 'g');
      if (re.global) {
        let m;
        while ((m = re.exec(text)) !== null) {
          matches.push({ text: m[0], index: m.index, groups: m.slice(1) });
          if (m[0] === '') re.lastIndex++;
          if (matches.length >= maxMatches) break;
        }
      } else {
        const m = re.exec(text);
        if (m) matches.push({ text: m[0], index: m.index, groups: m.slice(1) });
      }
      return { matches, truncated: matches.length >= maxMatches, error: null };
    } catch (e) {
      return { matches: [], truncated: false, error: e && e.message ? e.message : String(e) };
    }
  }

  applyRegexPreset(presetId) {
    const preset = this.REGEX_PRESETS.find(p => p.id === presetId);
    if (!preset) return;
    const patternEl = document.getElementById('regexPatternInput');
    const flagsEl = document.getElementById('regexFlagsInput');
    if (patternEl) patternEl.value = preset.pattern;
    if (flagsEl) flagsEl.value = preset.flags || 'g';
    this._queueRegexTool();
  }

  // Live matching: coalesce input bursts into one run.
  _queueRegexTool() {
    this.debounce('regexTool', () => this.runRegexTool(), 150);
  }

  runRegexTool() {
    const pattern = document.getElementById('regexPatternInput')?.value ?? '';
    const flags = document.getElementById('regexFlagsInput')?.value || 'g';
    let text = document.getElementById('regexTextInput')?.value ?? '';
    const out = document.getElementById('regexResults');
    if (!out) return Promise.resolve();
    // One-line SR announcement: the match list itself stays out of the
    // live region so screen readers hear a summary, not the whole dump.
    const status = document.getElementById('regexStatus');
    const announce = (msg) => { if (status) status.textContent = msg; };
    const row = (label, value) => `<div class="settings-shortcut-row"><span>${this.escapeHtml(label)}</span><span>${this.escapeHtml(value)}</span></div>`;
    // Empty pattern matches at every index — render the neutral state
    // instead of one row per character position.
    if (!pattern.trim()) {
      this._cancelRegexRun();
      out.innerHTML = '';
      announce('enter a pattern to test');
      return Promise.resolve();
    }
    const textCapped = text.length > REGEX_TEXT_LIMIT;
    if (textCapped) text = text.slice(0, REGEX_TEXT_LIMIT);
    const capNote = textCapped ? ` (input capped at ${REGEX_TEXT_LIMIT} chars)` : '';
    // Off the main thread with a time budget (UI-3).
    return this._runRegexAsync(pattern, flags, text).then((result) => {
      if (!result) return; // superseded by a newer run
      const { matches, truncated, error, timedOut } = result;
      if (timedOut) {
        const msg = `Pattern timed out after ${REGEX_TIMEOUT_MS} ms; simplify it (nested quantifiers) or shorten the text`;
        out.innerHTML = `<div class="settings-shortcut-row error"><span>Timeout</span><span>${this.escapeHtml(msg)}</span></div>`;
        announce(`Pattern timed out${capNote}`);
        return;
      }
      if (error) {
        out.innerHTML = `<div class="settings-shortcut-row error"><span>Error</span><span>${this.escapeHtml(error)}</span></div>`;
        announce(`Error: ${error}`);
        return;
      }
      announce(`${matches.length} matches${truncated ? ' (showing first 500)' : ''}${capNote}`);
      if (!matches.length) {
        out.innerHTML = '';
        return;
      }
      const rows = matches.map((m, i) => {
        // row() escapes once; escaping groups here too rendered &amp;amp; (UI-10).
        const groups = m.groups.length
          ? ` — groups: ${m.groups.map(g => (g == null ? '' : String(g))).join(', ')}`
          : '';
        return row(`#${i + 1} @ index ${m.index}`, m.text + groups);
      }).join('');
      out.innerHTML = rows;
    });
  }

  // Pure URL core using the URL API; never throws.
  unfurlUrl(url) {
    try {
      const u = new URL(String(url).trim());
      const params = [];
      u.searchParams.forEach((value, name) => params.push([name, value]));
      return {
        parts: {
          scheme: u.protocol.replace(':', ''),
          host: u.hostname,
          port: u.port || (u.protocol === 'https:' ? '443' : u.protocol === 'http:' ? '80' : ''),
          path: u.pathname,
          fragment: u.hash.replace(/^#/, '')
        },
        params,
        error: null
      };
    } catch (e) {
      return { parts: null, params: [], error: 'Invalid URL: ' + (e && e.message ? e.message : e) };
    }
  }

  renderUrlUnfurl() {
    const inputEl = document.getElementById('urlUnfurlInput');
    const out = document.getElementById('urlUnfurlResults');
    if (!inputEl || !out) return;
    const firstLine = inputEl.value.split('\n').map(l => l.trim()).find(Boolean) || '';
    const { parts, params, error } = this.unfurlUrl(this.fangText(firstLine));
    if (error) {
      out.innerHTML = `<div class="settings-shortcut-row error"><span>Error</span><span>${this.escapeHtml(error)}</span></div>`;
      return;
    }
    const row = (label, value) => `<div class="settings-shortcut-row"><span>${this.escapeHtml(label)}</span><span>${this.escapeHtml(value)}</span></div>`;
    const rows = [
      row('scheme', parts.scheme),
      row('host', parts.host),
      row('port', parts.port),
      row('path', parts.path),
      row('fragment', parts.fragment)
    ].concat(params.map(([name, value]) => row(name, value)));
    out.innerHTML = rows.join('');
  }

  renderExtractedUrls() {
    const inputEl = document.getElementById('urlUnfurlInput');
    const out = document.getElementById('urlUnfurlResults');
    if (!inputEl || !out) return;
    // Refang first so defanged indicators still extract, matching the IOC input.
    // patterns.url is only a candidate; extractIOCs trims trailing
    // punctuation, quotes and userinfo the same way the IOC tab does.
    const urls = this.extractIOCs(this.fangText(inputEl.value))
      .filter((ioc) => ioc.category === 'url')
      .map((ioc) => ioc.value);
    const row = (label, value) => `<div class="settings-shortcut-row"><span>${this.escapeHtml(label)}</span><span>${this.escapeHtml(value)}</span></div>`;
    out.innerHTML = row('URLs found', String(urls.length)) +
      urls.map(u => row('', u)).join('');
  }

  // === Command Line Analyzer ===
  // Heuristic triage for people who do not want to read command lines:
  // normalize obvious obfuscation, match the rule bank, explain every hit
  // in plain English. Verdicts are advisory, never a claim.

  // Cheap gate for the "Analyze as command line" offer in the IOC header:
  // one strong interpreter/LOLBin token, or an obvious shell/pipe shape.
  looksLikeCommandLine(text) {
    const t = String(text || '').toLowerCase();
    if (t.length < 12) return false;
    if (/\b(powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec|schtasks|wmic|vssadmin|wscript|cscript|installutil|regasm|regsvcs|msxsl|nltest|klist|dsquery)\b/.test(t)) return true;
    if (/\b(wevtutil|ntdsutil|psexec|paexec|rclone|mavinject|msbuild|adfind|cmdkey|icacls|fsutil|bcdedit|xmrig|osascript|launchctl|csrutil|spctl|dscl|setcap|iptables)(?:\.exe)?\s/.test(t)) return true;
    if (/(?:^|\s)(?:cmd)(?:\.exe)?\s+\/[ck]\b/.test(t)) return true;
    if (/\b(?:curl|wget)\b[^|;\n]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/.test(t)) return true;
    if (/\b(?:bash|sh|zsh|dash|ksh)\b\s+-c\b/.test(t)) return true;
    if (/\/dev\/tcp\/|\w\^\w\^\w/.test(t)) return true;
    return false;
  }

  // Undo the cheap obfuscation tricks so the rule bank can match through
  // them, and record each trick as its own finding. Carets (cmd.exe) and
  // backticks (PowerShell) are simply deleted; case tricks are handled by
  // the rules' /i flags and reported here.
  _normalizeCommandLine(raw) {
    const findings = [];
    let text = String(raw || '');
    const caretHits = (text.match(/\^/g) || []).length;
    if (caretHits >= 2) {
      findings.push({ sev: 'medium', tactic: 'Defense evasion', title: 'Caret insertion (cmd.exe)', why: 'cmd.exe removes carets before running, so c^u^r^l means "curl". The rules below matched the caret-stripped text.' });
      text = text.replace(/\^/g, '');
    }
    if (/`\w/.test(text)) {
      findings.push({ sev: 'medium', tactic: 'Defense evasion', title: 'Backtick escaping (PowerShell)', why: 'PowerShell ignores backticks inside names. Here they break up recognizable words.' });
      text = text.replace(/`/g, '');
    }
    // Mixed-case spelling of well-known tokens (iNvOkE-eXpReSsIoN): the
    // lowercase text contains the token but the original spelling never
    // appears in plain or ALL-CAPS form.
    const lower = text.toLowerCase();
    for (const token of ['powershell', 'invoke-expression', 'iex', 'certutil', 'curl', 'wget', 'cmd.exe', 'mshta', 'rundll32', 'regsvr32', 'schtasks', 'bash']) {
      const i = lower.indexOf(token);
      if (i < 0) continue;
      const spelling = text.slice(i, i + token.length);
      if (spelling !== token && spelling !== token.toUpperCase() && /[a-z]/.test(spelling) && /[A-Z]/.test(spelling)) {
        findings.push({ sev: 'medium', tactic: 'Defense evasion', title: 'Mixed-case spelling', why: `The command "${token}" is spelled "${spelling}". Mixed case only helps hide from pattern matching.` });
        break; // one finding is enough to make the point
      }
    }
    const envVars = new Set(text.match(/%[a-z_][a-z0-9_]*%/gi) || []);
    if (envVars.size >= 2) {
      findings.push({ sev: 'medium', tactic: 'Defense evasion', title: 'Environment-variable assembly', why: `Parts of the command sit inside ${envVars.size} %variables%. Expand them before judging the line.` });
    }
    return { text, findings };
  }

  // Try to decode Base64(-url) blobs >= 40 chars embedded in a command.
  // PowerShell -EncodedCommand payloads are UTF-16LE, so both UTF-8 and
  // UTF-16LE are attempted; a decode counts when it is mostly printable.
  // gzip/zlib payloads (magic bytes) are inflated first, and raw deflate is
  // tried when the text mentions DeflateStream. maxBytes bounds the
  // decoded output, maxBlobs the number of results.
  _tryDecodeBase64Blobs(text, { maxBlobs = 10, maxBytes = 200 * 1024 } = {}) {
    const out = [];
    const src = String(text);
    const deflateHint = /deflatestream/i.test(src);
    let attempts = 0;
    for (const m of src.matchAll(/[A-Za-z0-9+/_-]{40,}={0,2}/g)) {
      if (out.length >= maxBlobs || maxBytes <= 0 || ++attempts > 50) break;
      let bin;
      try { bin = atob(m[0].replace(/-/g, '+').replace(/_/g, '/')); } catch (e) { continue; }
      const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
      let hit = null;
      const gzip = bytes.length > 18 && bytes[0] === 0x1f && bytes[1] === 0x8b;
      const zlib = bytes.length > 6 && (bytes[0] & 0x0f) === 8 && ((bytes[0] << 8) | bytes[1]) % 31 === 0;
      if (gzip || zlib) {
        const inflated = this._cmdlineInflate(bytes, gzip ? 'gzip' : 'zlib', maxBytes);
        if (inflated) hit = this._cmdlinePrintableDecode(inflated, gzip ? 'gzip' : 'deflate');
      }
      if (!hit) hit = this._cmdlinePrintableDecode(bytes, 'base64');
      if (!hit && deflateHint) {
        const inflated = this._cmdlineInflate(bytes, 'raw', maxBytes);
        if (inflated) hit = this._cmdlinePrintableDecode(inflated, 'deflate');
      }
      if (!hit) continue;
      const decoded = hit.decoded.slice(0, maxBytes);
      maxBytes -= decoded.length;
      out.push({ blob: m[0], decoded, enc: hit.enc, kind: hit.kind });
    }
    return out;
  }

  // Run the rule bank over one piece of text (no decoding, no global IOC
  // pass). Returns the normalized text, obfuscation findings and matches.
  _matchCommandLineRules(raw) {
    const { text, findings } = this._normalizeCommandLine(raw);
    const rawText = String(raw);
    const matched = [];
    for (const rule of this.CMDLINE_RULES) {
      // Prefer the normalized text; fall back to the raw text so the
      // obfuscation-artifact rules (carets, backticks) can still fire —
      // normalization strips exactly the characters they look for.
      let src = text;
      let m = this._cmdlineRuleExec(rule, src);
      if (!m && rawText !== text) {
        src = rawText;
        m = this._cmdlineRuleExec(rule, src);
      }
      if (!m) continue;
      // Pivot: indicators near the matched span get OSINT links in the UI.
      // The URL often sits inside the parens the pattern stops at, so look
      // at a window around the match, not just the matched text. Long
      // matches (a 100 KB blob) are clipped so the pivot stays cheap.
      const window = src.slice(Math.max(0, m.index - 80), m.index + Math.min(m[0].length, 400) + 80);
      // Network indicators are the pivot; paths/filenames only fill the
      // remaining slots (sort is stable, so source order holds per rank).
      const rank = { url: 0, ip: 1, domain: 2, network: 3, email: 4, onion: 5, hash: 6 };
      const hitIocs = this.extractIOCs(window)
        .map((ioc, i) => ({ ioc, i, r: rank[ioc.category] ?? 9 }))
        .sort((a, b) => a.r - b.r || a.i - b.i)
        .slice(0, 5)
        .map((x) => x.ioc);
      matched.push({ ...rule, snippet: m[0].slice(0, 120), iocs: hitIocs });
    }
    return { text, findings, matched };
  }

  analyzeCommandLine(raw, depth = 0) {
    let input = String(raw == null ? '' : raw);
    const notes = [];
    const maxInput = this.CMDLINE_MAX_INPUT || 128 * 1024;
    if (input.length > maxInput) {
      notes.push({ sev: 'info', tactic: 'Notes', title: 'Input truncated',
        why: `Only the first ${Math.round(maxInput / 1024)} KB of ${Math.round(input.length / 1024)} KB were analyzed.` });
      input = input.slice(0, maxInput);
    }
    const { text, findings, matched } = this._matchCommandLineRules(input);

    // Decode embedded payloads (Base64, gzip/deflate Base64, char-code
    // arrays, \x escapes), recursively, and run the rules against every
    // layer. Encoded cradles are the whole reason this matters.
    let decodedText = null;
    const layers = depth === 0 ? this._collectCommandLineLayers(text) : [];
    if (layers.length) {
      decodedText = layers[0].decoded;
      const seenTitles = new Set(findings.map((f) => f.title));
      layers.forEach((layer, i) => {
        const kindTitle = {
          base64: 'Decoded Base64 payload',
          gzip: 'Decompressed Base64 payload (gzip)',
          deflate: 'Decompressed Base64 payload (deflate)',
          charcode: 'Decoded char-code string',
          hex: 'Decoded hex escapes'
        }[layer.kind] || 'Decoded payload';
        findings.push({
          // The first decoded layer is the signal; further layers are shown
          // for reading but do not pile up score on their own.
          sev: i === 0 ? 'medium' : 'info',
          tactic: 'Decoded content',
          title: layer.depth > 1 ? `${kindTitle} (layer ${layer.depth})` : kindTitle,
          why: `Layer ${layer.depth}: the encoded block decodes${layer.enc ? ` (${layer.enc})` : ''} to the text below; the rules also ran against it.`,
          decodedText: layer.decoded.slice(0, 2000),
          layer: layer.depth
        });
        const sub = this._matchCommandLineRules(layer.decoded);
        for (const m2 of sub.matched) {
          if (!matched.some((m) => m.id === m2.id)) matched.push({ ...m2, via: `decoded layer ${layer.depth}` });
        }
        for (const f2 of sub.findings) {
          if (seenTitles.has(f2.title)) continue;
          seenTitles.add(f2.title);
          findings.push(f2);
        }
      });
      const deepest = Math.max(...layers.map((l) => l.depth));
      if (deepest > 1) {
        findings.push({ sev: 'medium', mitre: 'T1027', tactic: 'Defense evasion', title: 'Multi-layer encoding',
          why: `The payload is encoded ${deepest} layers deep. Wrapping an encoded payload in another encoding only serves to hide it.` });
      }
    }
    for (const n of notes) findings.push(n);

    // No verdict and no score: list what was observed, grouped by ATT&CK
    // tactic, most notable first (the internal weights only order the list).
    const weight = (h) => this.CMDLINE_SEVERITY_WEIGHT[h.sev] || 0;
    const ordered = matched.concat(findings)
      .map((h, i) => ({ h, i }))
      .sort((a, b) => weight(b.h) - weight(a.h) || a.i - b.i)
      .map((x) => x.h);
    // Techniques: rule matches and obfuscation findings. Decoded layers are
    // reading aids and info notes are context; neither counts.
    const observed = ordered.filter((h) => h.tactic !== 'Decoded content' && h.tactic !== 'Notes' && weight(h) > 0);
    const groupMap = new Map();
    for (const h of ordered) {
      const tactic = h.tactic || 'Other';
      if (!groupMap.has(tactic)) groupMap.set(tactic, []);
      groupMap.get(tactic).push(h);
    }
    const tacticRank = (t) => { const i = this.CMDLINE_TACTIC_ORDER.indexOf(t); return i === -1 ? 99 : i; };
    const groups = Array.from(groupMap, ([tactic, hits]) => ({ tactic, hits, top: Math.max(...hits.map(weight)) }))
      .sort((a, b) => {
        const tail = (t) => (t === 'Decoded content' || t === 'Notes' ? 1 : 0);
        return tail(a.tactic) - tail(b.tactic) || b.top - a.top || tacticRank(a.tactic) - tacticRank(b.tactic);
      })
      .map(({ tactic, hits }) => ({ tactic, hits }));
    const names = observed.slice(0, 4).map((h) => h.title);
    const summary = observed.length
      ? `Observed: ${observed.length} technique${observed.length === 1 ? '' : 's'} (${names.join(', ')}${observed.length > 4 ? ', ...' : ''})`
      : 'No known techniques matched. Absence of a match is not evidence of safety.';

    // Global indicator pivot: everything extractable from the (normalized,
    // and if present decoded) text, deduped by value.
    const seen = new Set();
    const iocs = [];
    for (const src of [text, ...layers.map((l) => l.decoded)]) {
      if (!src) continue;
      for (const ioc of this.extractIOCs(src)) {
        const k = ioc.value.toLowerCase();
        if (seen.has(k)) continue;
        seen.add(k);
        iocs.push(ioc);
      }
    }

    return { summary, observed, groups, matched, findings, iocs, decodedText, layers };
  }

  runCommandLineTool() {
    const inputEl = document.getElementById('cmdLineInput');
    if (!inputEl) return;
    this._renderCommandLineResults(this.analyzeCommandLine(inputEl.value));
  }

  _renderCommandLineResults(result) {
    const out = document.getElementById('cmdLineResults');
    const verdictEl = document.getElementById('cmdLineVerdict');
    if (!out) return;
    // A neutral summary line, no verdict chip and no score.
    if (verdictEl) verdictEl.innerHTML = `<span class="cmdline-summary">${this.escapeHtml(result.summary)}</span>`;
    const osintLinks = (ioc) => this.generateOSINTLinks(ioc.value, ioc.category)
      .map((l) => `<a class="osint-link" href="${this.escapeHtml(l.url)}" target="_blank" rel="noopener noreferrer" title="${this.escapeHtml(l.name)}">${this.escapeHtml(l.name)}</a>`)
      .join('');
    const iocRows = (iocs) => iocs
      .map((ioc) => `<div class="cmdline-ioc"><span class="cmdline-ioc-value">${this.escapeHtml(ioc.value)}</span><span class="cmdline-ioc-links">${osintLinks(ioc)}</span></div>`)
      .join('');

    // A URL near several matches would repeat per finding; show each value
    // once above the Indicators block, which lists them all.
    const shownValues = new Set();
    const findingHtml = (hit) => {
      const mitre = hit.mitre
        ? ` <a class="cmdline-mitre" href="https://attack.mitre.org/techniques/${this.escapeHtml(hit.mitre.replace('.', '/'))}/" target="_blank" rel="noopener noreferrer" title="MITRE ATT&CK technique">${this.escapeHtml(hit.mitre)}</a>`
        : '';
      const snippet = hit.snippet ? `<code class="cmdline-snippet">${this.escapeHtml(hit.snippet)}</code>` : '';
      const decoded = hit.decodedText ? `<pre class="cmdline-snippet cmdline-decoded">${this.escapeHtml(hit.decodedText)}</pre>` : '';
      const freshIocs = (hit.iocs || []).filter((i) => { const k = i.value.toLowerCase(); if (shownValues.has(k)) return false; shownValues.add(k); return true; });
      const iocs = freshIocs.length ? `<div class="osint-links cmdline-hit-iocs">${iocRows(freshIocs)}</div>` : '';
      return `<div class="cmdline-finding">
        <div class="cmdline-finding-head"><b>${this.escapeHtml(hit.title)}</b>${mitre}${hit.via ? ` <span class="cmdline-score">via ${this.escapeHtml(hit.via)}</span>` : ''}</div>
        <div class="cmdline-why">${this.escapeHtml(hit.why)}</div>
        ${snippet}
        ${decoded}
        ${iocs}
      </div>`;
    };
    const groups = Array.isArray(result.groups) ? result.groups : [];
    const findingsHtml = groups.map((g) => `<div class="cmdline-tactic" data-tactic="${this.escapeHtml(g.tactic)}">
        <div class="cmdline-tactic-head">${this.escapeHtml(g.tactic)} <span class="cmdline-tactic-count">(${g.hits.length})</span></div>
        ${g.hits.map(findingHtml).join('')}
      </div>`).join('');

    const iocs = result.iocs || [];
    const shown = iocs.slice(0, 10);
    const iocsHtml = iocs.length
      ? `<div class="cmdline-iocs-head">Indicators in this text${iocs.length > 10 ? ` (${iocs.length})` : ''}</div>` +
        `<div class="osint-links cmdline-global-iocs">${iocRows(shown)}</div>` +
        (iocs.length > 10 ? `<div class="settings-hint">+${iocs.length - 10} more in the IOC tab</div>` : '')
      : '';

    out.innerHTML = (findingsHtml ||
      '<div class="settings-hint">No known techniques matched. Absence of a match is not evidence of safety.</div>') + iocsHtml;
  }

  // Auto-offer in the IOC results header: shows the small "command line"
  // button only when the analyzed text actually looks like one.
  offerCommandLineAnalysis() {
    const btn = document.getElementById('cmdLineOfferBtn');
    if (!btn) return;
    const input = document.getElementById('iocInput');
    btn.hidden = !this.looksLikeCommandLine(input ? input.value : '');
  }

  _jumpToCommandLineAnalyzer() {
    const input = document.getElementById('iocInput');
    const target = document.getElementById('cmdLineInput');
    if (!target) return;
    this.switchTab('tools');
    const card = document.getElementById('toolCard_cmdline');
    if (card && !card.open) {
      card.open = true;
      this._onToolCardToggle('cmdline');
    }
    target.value = (input ? input.value : '');
    this.runCommandLineTool();
    target.scrollIntoView?.({ block: 'start' });
  }

  // === cmdline: decoding layers and rule helpers ===
  // Decode `bytes` as UTF-8 or UTF-16LE; accept only mostly-printable text.
  _cmdlinePrintableDecode(bytes, kind) {
    for (const enc of ['utf-8', 'utf-16le']) {
      let decoded;
      try { decoded = new TextDecoder(enc, { fatal: false }).decode(bytes); } catch (e) { continue; }
      if (decoded.trim().length < 8) continue;
      let printable = 0;
      for (let i = 0; i < decoded.length; i++) {
        const c = decoded.charCodeAt(i);
        if (c === 10 || c === 13 || c === 9 || (c >= 32 && c <= 126)) printable++;
      }
      if (printable / Math.max(decoded.length, 1) > 0.9) return { decoded, enc, kind };
    }
    return null;
  }

  // Minimal synchronous inflater (RFC 1951, gzip/zlib wrappers) so the
  // analyzer can read [IO.Compression.GzipStream]/DeflateStream payloads
  // without going async. Output is capped at maxOut bytes; malformed input
  // returns null.
  _cmdlineInflate(data, wrapper, maxOut) {
    let pos = 0;
    if (wrapper === 'gzip') {
      const flg = data[3];
      pos = 10;
      if (flg & 4) pos += 2 + (data[10] | (data[11] << 8));
      if (flg & 8) { while (pos < data.length && data[pos] !== 0) pos++; pos++; }
      if (flg & 16) { while (pos < data.length && data[pos] !== 0) pos++; pos++; }
      if (flg & 2) pos += 2;
    } else if (wrapper === 'zlib') {
      pos = 2;
    }
    const out = [];
    let bitbuf = 0;
    let bitcnt = 0;
    const bits = (n) => {
      while (bitcnt < n) {
        if (pos >= data.length) throw new Error('eof');
        bitbuf |= data[pos++] << bitcnt;
        bitcnt += 8;
      }
      const v = bitbuf & ((1 << n) - 1);
      bitbuf >>>= n;
      bitcnt -= n;
      return v;
    };
    const build = (lengths) => {
      const count = new Array(16).fill(0);
      const symbol = new Array(lengths.length).fill(0);
      for (const l of lengths) count[l]++;
      count[0] = 0;
      const offs = new Array(16).fill(0);
      for (let i = 1; i < 16; i++) offs[i] = offs[i - 1] + count[i - 1];
      lengths.forEach((l, i) => { if (l) symbol[offs[l]++] = i; });
      return { count, symbol };
    };
    const decode = (h) => {
      let code = 0;
      let first = 0;
      let index = 0;
      for (let len = 1; len < 16; len++) {
        code |= bits(1);
        const c = h.count[len];
        if (code - c < first) return h.symbol[index + (code - first)];
        index += c;
        first = (first + c) << 1;
        code <<= 1;
      }
      throw new Error('bad code');
    };
    const LBASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LEXT = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DBASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DEXT = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    const ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
    try {
      let last = 0;
      while (!last && out.length < maxOut) {
        last = bits(1);
        const type = bits(2);
        if (type === 0) {
          bitbuf = 0;
          bitcnt = 0;
          if (pos + 4 > data.length) return null;
          const len = data[pos] | (data[pos + 1] << 8);
          const nlen = data[pos + 2] | (data[pos + 3] << 8);
          if (len !== (~nlen & 0xffff)) return null;
          pos += 4;
          if (pos + len > data.length) return null;
          for (let i = 0; i < len && out.length < maxOut; i++) out.push(data[pos + i]);
          pos += len;
          continue;
        }
        let lencode;
        let distcode;
        if (type === 1) {
          const l = new Array(288);
          for (let i = 0; i < 288; i++) l[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
          lencode = build(l);
          distcode = build(new Array(30).fill(5));
        } else if (type === 2) {
          const nlen = bits(5) + 257;
          const ndist = bits(5) + 1;
          const ncode = bits(4) + 4;
          const cl = new Array(19).fill(0);
          for (let i = 0; i < ncode; i++) cl[ORDER[i]] = bits(3);
          const clcode = build(cl);
          const lengths = [];
          while (lengths.length < nlen + ndist) {
            const sym = decode(clcode);
            if (sym < 16) { lengths.push(sym); continue; }
            let rep;
            let val = 0;
            if (sym === 16) {
              if (!lengths.length) return null;
              val = lengths[lengths.length - 1];
              rep = 3 + bits(2);
            } else if (sym === 17) rep = 3 + bits(3);
            else rep = 11 + bits(7);
            for (let i = 0; i < rep; i++) lengths.push(val);
          }
          if (lengths.length !== nlen + ndist) return null;
          lencode = build(lengths.slice(0, nlen));
          distcode = build(lengths.slice(nlen));
        } else {
          return null;
        }
        for (;;) {
          let sym = decode(lencode);
          if (sym < 256) { out.push(sym); if (out.length >= maxOut) break; continue; }
          if (sym === 256) break;
          sym -= 257;
          if (sym >= 29) return null;
          const len = LBASE[sym] + bits(LEXT[sym]);
          const dsym = decode(distcode);
          if (dsym >= 30) return null;
          const dist = DBASE[dsym] + bits(DEXT[dsym]);
          if (dist > out.length) return null;
          for (let i = 0; i < len && out.length < maxOut; i++) out.push(out[out.length - dist]);
          if (out.length >= maxOut) break;
        }
      }
    } catch (e) {
      if (!out.length) return null;
    }
    return out.length ? Uint8Array.from(out) : null;
  }

  // Non-Base64 encodings: PowerShell char-code arrays ([char]73+[char]69,
  // [char[]](73,69,88) -join '', (73,69 | % {[char]$_})) and \xHH runs.
  _cmdlineDecodeOther(text) {
    const out = [];
    const src = String(text);
    const num = '(?:0x[0-9a-f]{1,4}|\\d{1,5})';
    const toChars = (list) => {
      const codes = list.map((n) => parseInt(n, /^0x/i.test(n) ? 16 : 10));
      if (codes.some((c) => !(c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126)))) return null;
      return String.fromCharCode(...codes);
    };
    const chain = new RegExp(`(?:\\[char\\]\\s*\\(?\\s*${num}\\s*\\)?\\s*\\+?\\s*){4,}`, 'gi');
    for (const m of src.matchAll(chain)) {
      const decoded = toChars(m[0].match(new RegExp(num, 'gi')));
      if (decoded && decoded.trim().length >= 4) out.push({ blob: m[0], decoded, enc: '[char] codes', kind: 'charcode' });
      if (out.length >= 10) return out;
    }
    const list = new RegExp(`${num}(?:\\s*,\\s*${num}){3,}`, 'gi');
    for (const m of src.matchAll(list)) {
      const ctx = src.slice(Math.max(0, m.index - 60), m.index + m[0].length + 60);
      if (!/\[char/i.test(ctx)) continue;
      const decoded = toChars(m[0].split(/\s*,\s*/));
      if (decoded && decoded.trim().length >= 4) out.push({ blob: m[0], decoded, enc: 'char-code array', kind: 'charcode' });
      if (out.length >= 10) return out;
    }
    for (const m of src.matchAll(/(?:\\x[0-9a-f]{2}){8,}/gi)) {
      const bytes = Uint8Array.from(m[0].split(/\\x/i).filter(Boolean).map((h) => parseInt(h, 16)));
      const hit = this._cmdlinePrintableDecode(bytes, 'hex');
      if (hit) out.push({ blob: m[0], decoded: hit.decoded, enc: '\\x escapes', kind: 'hex' });
      if (out.length >= 10) return out;
    }
    return out;
  }

  // Every decodable layer under `text`, depth-first, up to maxDepth deep,
  // maxLayers layers and maxBytes of decoded text in total.
  _collectCommandLineLayers(text) {
    const limits = this.CMDLINE_DECODE_LIMITS || { maxLayers: 10, maxDepth: 3, maxBytes: 200 * 1024 };
    const layers = [];
    const seen = new Set();
    let budget = limits.maxBytes;
    const visit = (src, depth) => {
      if (depth > limits.maxDepth) return;
      const found = this._tryDecodeBase64Blobs(src, { maxBlobs: limits.maxLayers - layers.length, maxBytes: budget })
        .concat(this._cmdlineDecodeOther(src));
      for (const d of found) {
        if (layers.length >= limits.maxLayers || budget <= 0) return;
        if (seen.has(d.decoded)) continue;
        seen.add(d.decoded);
        const decoded = d.decoded.slice(0, budget);
        budget -= decoded.length;
        layers.push({ ...d, decoded, depth });
        visit(decoded, depth + 1);
      }
    };
    visit(String(text), 1);
    return layers;
  }

  // rule.re.exec, except rules flagged skipInertQuotes ignore hits that
  // sit inside a quoted argument of git/echo/Write-Host/grep (a commit
  // message mentioning Invoke-Expression is not execution).
  _cmdlineRuleExec(rule, src) {
    const m = rule.re.exec(src);
    if (!m || !rule.skipInertQuotes) return m;
    const spans = this._cmdlineInertSpans(src);
    if (!spans.length) return m;
    const inside = (i) => spans.some(([a, b]) => i >= a && i < b);
    const re = new RegExp(rule.re.source, rule.re.flags.replace('g', '') + 'g');
    for (const hit of src.matchAll(re)) {
      if (!inside(hit.index)) return hit;
    }
    return null;
  }

  // [start, end) spans of quoted strings that are only data: arguments of
  // git, echo, Write-Host/Write-Output, grep/findstr/Select-String in a
  // statement that is not piped or redirected anywhere.
  _cmdlineInertSpans(src) {
    const INERT = new Set(['git', 'echo', 'write-host', 'write-output', 'grep', 'egrep', 'fgrep', 'rg', 'findstr', 'select-string']);
    const spans = [];
    let stmtStart = 0;
    let quotes = [];
    let quote = null;
    let qStart = 0;
    let sink = false;
    const close = (end, piped) => {
      const first = src.slice(stmtStart, end).trim().split(/\s+/)[0] || '';
      const cmd = first.replace(/^["']|["']$/g, '').split(/[\\/]/).pop().toLowerCase().replace(/\.exe$/, '');
      if (INERT.has(cmd) && !piped && !sink) spans.push(...quotes);
      quotes = [];
      sink = false;
      stmtStart = end + 1;
    };
    for (let i = 0; i < src.length; i++) {
      const c = src[i];
      if (quote) {
        if (c === quote) { quotes.push([qStart, i + 1]); quote = null; }
        continue;
      }
      if (c === '"' || c === "'") { quote = c; qStart = i; continue; }
      if (c === '>') sink = true;
      if (c === '|') {
        if (src[i + 1] === '|') { close(i, false); i++; stmtStart = i + 1; } else close(i, true);
        continue;
      }
      if (c === ';' || c === '&' || c === '\n') close(i, false);
    }
    close(src.length, false);
    return spans;
  }
  // === end cmdline ===

  // === File Hash Analysis ===
  selectFile() {
    const fileInput = document.getElementById('fileHashInput');
    if (fileInput) {
      fileInput.click();
    }
  }

  handleFileSelection(event) {
    const file = event.target.files[0];
    const fileNameSpan = document.getElementById('selectedFileName');
    const hashBtn = document.getElementById('hashFileBtn');
    const resultsDiv = document.getElementById('fileHashResults');

    if (file) {
      fileNameSpan.textContent = `${file.name} (${this.formatBytes(file.size)})${this._fenrichSizeWarning(file.size)}`;
      hashBtn.style.display = 'inline-block';
      resultsDiv.style.display = 'none';
      this.selectedFile = file;
    } else {
      fileNameSpan.textContent = '';
      hashBtn.style.display = 'none';
      resultsDiv.style.display = 'none';
      this.selectedFile = null;
    }
  }

  async hashSelectedFile() {
    if (!this.selectedFile) return;

    const hashBtn = document.getElementById('hashFileBtn');
    const resultsDiv = document.getElementById('fileHashResults');
    const outputDiv = document.getElementById('fileHashOutput');

    // Show loading state
    hashBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Calculating...';
    hashBtn.disabled = true;

    try {
      const arrayBuffer = await this.selectedFile.arrayBuffer();

      // Web Crypto has no MD5; features/md5.js hashes the same buffer in
      // chunks (no second copy).
      const [md5Hash, sha1Hash, sha256Hash] = await Promise.all([
        this._fenrichFileMd5(arrayBuffer),
        this.calculateHash(arrayBuffer, 'SHA-1'),
        this.calculateHash(arrayBuffer, 'SHA-256')
      ]);

      const results = `File: ${this.selectedFile.name}
Size: ${this.formatBytes(this.selectedFile.size)}
MD5:    ${md5Hash}
SHA1:   ${sha1Hash}
SHA256: ${sha256Hash}
Type:   ${this.selectedFile.type || 'Unknown'}`;

      outputDiv.textContent = results;
      resultsDiv.style.display = 'block';
      this.fileHashResults = results;

      this.showNotification('File hashes calculated successfully', 'success');
    } catch (error) {
      console.error('Error calculating file hashes:', error);
      this.showNotification('Failed to calculate file hashes', 'error');
    } finally {
      // Restore button state
      hashBtn.innerHTML = '<i class="fa-solid fa-calculator"></i> Calculate Hashes';
      hashBtn.disabled = false;
    }
  }

  async calculateHash(arrayBuffer, algorithm) {
    try {
      const hashBuffer = await crypto.subtle.digest(algorithm, arrayBuffer);
      return this.bufferToHex(hashBuffer);
    } catch (error) {
      console.error(`Error calculating ${algorithm}:`, error);
      return 'Error calculating hash';
    }
  }

  // Helper function to convert buffer to hex string efficiently
  bufferToHex(buffer) {
    const bytes = new Uint8Array(buffer);
    const hexParts = [];
    for (let i = 0; i < bytes.length; i++) {
      hexParts.push(bytes[i].toString(16).padStart(2, '0'));
    }
    return hexParts.join('');
  }

  copyFileHashes() {
    if (this.fileHashResults) {
      navigator.clipboard.writeText(this.fileHashResults).then(() => {
        this.showNotification('File hashes copied to clipboard', 'success');
      }).catch(() => {
        this.showNotification('Failed to copy to clipboard', 'error');
      });
    }
  }
}

// Initialize the toolkit
// Initialize the toolkit
const toolkit = new SOCToolkit();

// Coerce a stored or imported snippet to string fields. Returns null for
// non-object entries. A numeric name or object content used to throw in
// escapeHtml / search and abort popup init on every open (UI-1).
function normalizeSnippet(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return null;
  const str = (v) => {
    if (typeof v === 'string') return v;
    if (v == null) return '';
    if (typeof v === 'number' || typeof v === 'boolean') return String(v);
    if (Array.isArray(v) && v.every((x) => typeof x === 'string')) return v.join('\n');
    try { return JSON.stringify(v); } catch (e) { return ''; }
  };
  const out = Object.assign({}, s, { name: str(s.name), content: str(s.content) });
  for (const k of ['id', 'trigger', 'description']) {
    if (k in s) out[k] = str(s[k]);
  }
  return out;
}

// --- Snippet preset helpers (module scope) ---
const SNIPPET_PRESETS = {
  internal: {
    ext: 'json',
    export: (snips) => JSON.stringify(snips, null, 2),
    import: (data) => Array.isArray(data) ? data : []
  },
  vscode: {
    ext: 'code-snippets.json',
    export: (snips) => {
      const out = {};
      snips.forEach(s => {
        out[s.name || `snippet_${s.id || Date.now()}`] = {
          prefix: s.trigger || '',
          body: (typeof s.content === 'string') ? s.content.split('\n') : s.content,
          description: s.description || ''
        };
      });
      return JSON.stringify(out, null, 2);
    },
    import: (data) => {
      if (!data || typeof data !== 'object' || Array.isArray(data)) return [];
      return Object.keys(data).map(key => {
        const v = data[key] || {};
        return {
          id: `import-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          name: key,
          trigger: v.prefix || '',
          content: Array.isArray(v.body) ? v.body.join('\n') : (v.body || ''),
          description: v.description || ''
        };
      });
    }
  }
};

function downloadFile(filename, text) {
  const blob = new Blob([text], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function exportSnippetsPreset(presetKey = 'internal') {
  const preset = SNIPPET_PRESETS[presetKey] || SNIPPET_PRESETS.internal;
  chrome.storage.local.get('snippets', (res) => {
    const snippets = Array.isArray(res.snippets) ? res.snippets : [];
    const payload = preset.export(snippets);
    const filename = `soc-snippets-${presetKey}.${preset.ext}`;
    downloadFile(filename, payload);
  });
}

function importSnippetsPreset(presetKey = 'internal', options = { merge: true }) {
  const input = document.createElement('input');
  input.type = 'file';
  input.accept = '.json,application/json';
  input.onchange = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (evt) => {
      try {
        const raw = evt.target.result;
        const parsed = JSON.parse(raw);
        const preset = SNIPPET_PRESETS[presetKey] || SNIPPET_PRESETS.internal;
        const imported = preset.import(parsed);
        // Imported JSON is untrusted: drop non-objects, coerce every field.
        const normalized = imported.map(normalizeSnippet).filter(Boolean).map(s => ({
          id: s.id || `imp-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          name: s.name || 'Unnamed',
          trigger: s.trigger || '',
          content: s.content || '',
          description: s.description || ''
        }));
        chrome.storage.local.get('snippets', (res) => {
          const existing = Array.isArray(res.snippets) ? res.snippets : [];
          const combined = options.merge ? existing.concat(normalized) : normalized;
          chrome.storage.local.set({ snippets: combined }, async () => {
            // refresh the UI if toolkit exists — reload first, or the list
            // renders from the stale in-memory array.
            try { await toolkit.loadSnippets(); toolkit.displaySnippets(); } catch (e) { }
            try { toolkit.showNotification('Snippets imported', 'success'); } catch (e) { }
          });
        });
      } catch (err) {
        console.error('Import failed', err);
        try { toolkit.showNotification('Failed to import snippets: invalid file', 'error'); } catch (e) { }
      }
    };
    reader.readAsText(file);
  };
  input.click();
}

// Wire up preset controls for the existing Import/Export buttons (will run in page scope)
document.addEventListener('DOMContentLoaded', () => {
  const presetSelect = document.getElementById('snippetPresetSelect');
  const importModeSelect = document.getElementById('importModeSelect');
  if (presetSelect) {
    document.getElementById('exportBtn')?.addEventListener('click', () => {
      const p = presetSelect.value || 'internal';
      exportSnippetsPreset(p);
    });
    document.getElementById('importBtn')?.addEventListener('click', () => {
      const p = presetSelect.value || 'internal';
      const mode = importModeSelect?.value === 'replace' ? { merge: false } : { merge: true };
      importSnippetsPreset(p, mode);
    });
  }
});
