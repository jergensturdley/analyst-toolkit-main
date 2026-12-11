// Ask AI redaction (features/redaction.js).
//
// Replaces usernames, internal IPs, internal hostnames, emails and secrets
// with stable placeholders (USER_1, HOST_2, IP_3, EMAIL_1, SECRET_1) before a
// triage prompt leaves the browser. One session maps each original value to
// one placeholder, so the IOC list and the pasted alert text stay consistent.
// The mapping is returned to the caller for local display only; it is never
// part of the prompt and never persisted.
//
// Plain script: attaches globalThis.SocRedact and module.exports (tests).
(function (root) {
  'use strict';

  const CLASSES = ['secrets', 'usernames', 'internalIps', 'internalHosts', 'emails'];
  const LABELS = {
    secrets: 'Secrets (keys, tokens, passwords)',
    usernames: 'Usernames',
    internalIps: 'Internal IPs',
    internalHosts: 'Internal hostnames',
    emails: 'Email addresses'
  };
  // Emails default off: in phishing triage the sender address is the IOC.
  const DEFAULTS = { secrets: true, usernames: true, internalIps: true, internalHosts: true, emails: false };
  const STORAGE_KEY = 'askAiRedaction';
  const PREFIX = { secrets: 'SECRET', usernames: 'USER', internalIps: 'IP', internalHosts: 'HOST', emails: 'EMAIL' };
  const PLACEHOLDER_RE = /^(?:SECRET|USER|IP|HOST|EMAIL)_\d+$/;

  function normalizeOptions(opts) {
    const out = Object.assign({}, DEFAULTS);
    if (opts && typeof opts === 'object') {
      for (const c of CLASSES) if (typeof opts[c] === 'boolean') out[c] = opts[c];
    }
    return out;
  }

  function isPlaceholder(v) { return PLACEHOLDER_RE.test(String(v)); }

  // ---------- classifiers ----------

  // Accepts fanged or defanged separators ([.], (.), [dot]).
  const SEP = '(?:\\.|\\[\\.\\]|\\(\\.\\)|\\[dot\\])';
  const fangDots = (s) => String(s).replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.');

  function isInternalIPv4(ip) {
    const p = fangDots(ip).split('.').map(Number);
    if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    return p[0] === 10 ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 100 && p[1] >= 64 && p[1] <= 127);
  }

  function isInternalIPv6(ip) {
    return /^(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):/i.test(String(ip));
  }

  const INTERNAL_SUFFIX = '(?:local|corp|lan|internal|intranet|localdomain|home' + SEP + 'arpa)';
  const INTERNAL_FQDN_RE = new RegExp('^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?' + SEP + ')+' + INTERNAL_SUFFIX + '$', 'i');
  const NETBIOS_RE = /^(?=.*[A-Za-z])[A-Za-z0-9][A-Za-z0-9-]{0,14}$/;

  // Accounts that identify nobody; leave them readable.
  const BUILTIN_USERS = new Set(['system', 'local service', 'network service', 'localservice', 'networkservice',
    'anonymous logon', 'root', 'nobody', 'public', 'default', 'default user', 'all users', 'shared', '-',
    'n/a', 'null', 'none', 'unknown', 'guest']);
  const NON_DOMAINS = new Set(['hklm', 'hkcu', 'hkcr', 'hku', 'hkcc', 'nt authority', 'builtin', 'window manager',
    'font driver host']);
  const FILE_EXT_RE = /\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|jse|hta|lnk|txt|log|zip|rar|7z|tmp|dat|ini|xml|json|msi|scr|docx?|xlsx?|pdf)$/i;

  // ---------- session ----------

  function createSession(options) {
    return {
      options: normalizeOptions(options),
      byKey: new Map(),     // `${cls}|${norm}` -> placeholder
      entries: [],          // { placeholder, original, cls }
      counters: { secrets: 0, usernames: 0, internalIps: 0, internalHosts: 0, emails: 0 },
      detected: { secrets: new Set(), usernames: new Set(), internalIps: new Set(), internalHosts: new Set(), emails: new Set() }
    };
  }

  function normKey(cls, value) {
    const v = cls === 'secrets' ? String(value) : fangDots(value).replace(/\[@\]|\(at\)/gi, '@').toLowerCase();
    return cls + '|' + v;
  }

  // Record a detection; return the replacement (placeholder when the class is
  // enabled, the original otherwise).
  function take(session, cls, value) {
    if (!value || isPlaceholder(value)) return value;
    const key = normKey(cls, value);
    session.detected[cls].add(key);
    if (!session.options[cls]) return value;
    let ph = session.byKey.get(key);
    if (!ph) {
      ph = PREFIX[cls] + '_' + (++session.counters[cls]);
      session.byKey.set(key, ph);
      session.entries.push({ placeholder: ph, original: String(value), cls });
    }
    return ph;
  }

  // ---------- text passes (order matters: secrets first) ----------

  const SECRET_KV_KEYS = '(?:password|passwd|pwd|pass|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|x-api-key|' +
    'access[_-]?key|secret[_-]?key|aws[_-]?secret[_-]?access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|' +
    'session[_-]?token|token|private[_-]?key|credential|creds?)';

  const PASSES = [
    // Private key blocks (also an unterminated paste).
    { cls: 'secrets', re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)/g },
    // JWT (header.payload.signature, base64url, JSON header starts eyJ).
    { cls: 'secrets', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
    // Authorization: Bearer / Basic <token>
    { cls: 'secrets', re: /\b(?:Bearer|Basic)[ \t]+([A-Za-z0-9._~+/=-]{12,})/g, group: 1 },
    // AWS access key ids.
    { cls: 'secrets', re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b/g },
    // Vendor-prefixed API keys / tokens.
    { cls: 'secrets', re: /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})/g },
    // key=value / key: value secrets (password=..., api_key: "...").
    { cls: 'secrets', re: new RegExp('\\b' + SECRET_KV_KEYS + '["\']?[ \\t]*[=:][ \\t]*(?:"([^"\\r\\n]{1,256})"|\'([^\'\\r\\n]{1,256})\'|([^\\s&;,"\'<>]{1,256}))', 'gi'), groups: [1, 2, 3] },

    // Emails before hosts/users (the domain part would otherwise be split).
    { cls: 'emails', re: /\b[A-Za-z0-9._%+-]{1,64}(?:@|\[@\]|\(at\))(?:[A-Za-z0-9-]{1,63}(?:\.|\[\.\]))+[A-Za-z]{2,24}\b/g },

    // Usernames: key=value (User=, TargetUserName:, AccountName=...).
    { cls: 'usernames', re: /\b(?:SubjectUserName|TargetUserName|UserName|User|AccountName|Account|LogonUser|src_?user|dst_?user|user_?name|login|uid)["']?[ \t]*[=:][ \t]*(?:"([^"\r\n]{1,104})"|'([^'\r\n]{1,104})'|([^\s,;&|"'<>=]{1,104}))/gi, groups: [1, 2, 3], user: true },
    // Profile paths: /home/<user>, /Users/<user>, C:\Users\<user>.
    { cls: 'usernames', re: /(?:\/home\/|\/Users\/|[A-Za-z]:\\{1,2}Users\\{1,2}|[A-Za-z]:\/Users\/)([^\\/\s"'<>|:*?]{1,64})/gi, group: 1, user: true },
    // DOMAIN\user (not a path segment, not a registry hive).
    { cls: 'usernames', re: /(?<![\\/:\w.%$-])([A-Za-z][A-Za-z0-9-]{0,14})\\{1,2}([A-Za-z0-9._$-]{1,64})(?![\\/\w])/g, domainUser: true },

    // Internal hostnames: Hostname=NETBIOS (FQDNs handled below).
    { cls: 'internalHosts', re: /\b(?:HostName|Hostname|ComputerName|Computer|DeviceName|WorkstationName|Workstation|src_?host|dst_?host|Host)["']?[ \t]*[=:][ \t]*(?:"([^"\r\n]{1,255})"|'([^'\r\n]{1,255})'|([^\s,;&|"'<>]{1,255}))/gi, groups: [1, 2, 3], hostValue: true },
    // Internal FQDNs (.local, .corp, .lan, .internal, ...).
    { cls: 'internalHosts', re: new RegExp('(?<![\\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?' + SEP + ')+' + INTERNAL_SUFFIX + '(?![\\w-]|' + SEP + '\\w)', 'gi') },

    // Internal IPv4 / IPv6.
    { cls: 'internalIps', re: new RegExp('(?<![\\w.\\]])(?:\\d{1,3}' + SEP + '){3}\\d{1,3}(?!\\d|' + SEP + '\\d)', 'g'), ipv4: true },
    { cls: 'internalIps', re: /(?<![\w:])(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]*[0-9a-f](?:%[\w.]+)?(?![\w:])/gi }
  ];

  function userOk(v) {
    const t = String(v).trim();
    if (!t || BUILTIN_USERS.has(t.toLowerCase())) return false;
    if (t.endsWith('$')) return false; // machine accounts are hosts, skip
    return true;
  }

  // Replace the user value; DOMAIN\user splits into host + user parts.
  function replaceUserValue(session, v) {
    const m = /^([^\\]{1,64})\\{1,2}([^\\]{1,64})$/.exec(v);
    if (m) {
      const dom = NON_DOMAINS.has(m[1].toLowerCase()) ? m[1] : take(session, 'internalHosts', m[1]);
      const sep = v.slice(m[1].length, v.length - m[2].length);
      return dom + sep + (userOk(m[2]) ? take(session, 'usernames', m[2]) : m[2]);
    }
    if (/@/.test(v)) return v; // UPN: email pass handles it
    return userOk(v) ? take(session, 'usernames', v) : v;
  }

  function replaceGroup(full, groupValue, replacement) {
    if (groupValue === replacement) return full;
    const i = full.lastIndexOf(groupValue);
    return i < 0 ? full : full.slice(0, i) + replacement + full.slice(i + groupValue.length);
  }

  function runPass(session, text, pass) {
    pass.re.lastIndex = 0;
    return text.replace(pass.re, function () {
      const args = Array.prototype.slice.call(arguments);
      const full = args[0];
      if (pass.domainUser) {
        const dom = args[1], user = args[2];
        if (NON_DOMAINS.has(dom.toLowerCase()) || /^[A-Za-z]$/.test(dom)) return full;
        if (FILE_EXT_RE.test(user) || !userOk(user) || isPlaceholder(user)) return full;
        return replaceUserValue(session, full);
      }
      if (pass.ipv4) return isInternalIPv4(full) ? take(session, pass.cls, full) : full;
      let gi = null;
      if (pass.groups) { for (const g of pass.groups) if (args[g] != null) { gi = g; break; } }
      else if (pass.group) gi = pass.group;
      const val = gi ? args[gi] : full;
      if (val == null || isPlaceholder(val)) return full;
      let rep;
      if (pass.user) rep = replaceUserValue(session, val);
      else if (pass.hostValue) {
        const fq = fangDots(val);
        if (NETBIOS_RE.test(val) || INTERNAL_FQDN_RE.test(fq)) rep = take(session, 'internalHosts', val);
        else return full; // public FQDNs / IPs are left to their own passes
      } else rep = take(session, pass.cls, val);
      return gi ? replaceGroup(full, val, rep) : rep;
    });
  }

  function escapeRegExp(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  // Rewrite remaining literal occurrences of already-mapped values, so a
  // username learnt from User=jdoe is also replaced in "jdoe logged on".
  function literalPass(session, text) {
    let out = text;
    const entries = session.entries.slice().sort((a, b) => b.original.length - a.original.length);
    for (const e of entries) {
      if (!session.options[e.cls]) continue;
      if (e.cls === 'usernames' && e.original.length < 3) continue;
      const flags = e.cls === 'secrets' ? 'g' : 'gi';
      // Never rewrite a value that is a label inside a longer (possibly
      // defanged) hostname: CONTOSO\user must not touch update.contoso[.]net.
      const DOT = '(?:\\.|\\[\\.\\]|\\(\\.\\)|\\[dot\\]|\\(dot\\))';
      const re = new RegExp('(?<![\\w.@-])(?<!\\[\\.\\]|\\(\\.\\)|\\[dot\\]|\\(dot\\))' + escapeRegExp(e.original) +
        '(?![\\w@-]|' + DOT + '\\w)', flags);
      out = out.replace(re, e.placeholder);
    }
    return out;
  }

  function redactText(session, text) {
    let out = String(text == null ? '' : text);
    for (const pass of PASSES) out = runPass(session, out, pass);
    return literalPass(session, out);
  }

  // Whole-value classification of one extracted IOC (category from popup.js
  // extractIOCs), then the text passes for anything embedded in it.
  function redactIocValue(session, ioc) {
    const v = String(ioc.value);
    const cat = ioc.category;
    if (cat === 'ip' && (isInternalIPv4(v) || isInternalIPv6(v))) return take(session, 'internalIps', v);
    if (cat === 'host') return take(session, 'internalHosts', v);
    if (cat === 'identity' && !/^S-\d-/i.test(v)) return replaceUserValue(session, v);
    if (cat === 'email') return take(session, 'emails', v);
    if (cat === 'domain' && INTERNAL_FQDN_RE.test(v)) return take(session, 'internalHosts', v);
    if (cat === 'token' || (cat === 'cloud' && /^(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}$/.test(v))) {
      return take(session, 'secrets', v);
    }
    return redactText(session, v);
  }

  // Redact the IOC list and the raw alert text with ONE session.
  // Returns { iocs, raw, mapping, counts, detected, options }.
  //  - counts[cls]: distinct values replaced (enabled classes)
  //  - detected[cls]: distinct values found (regardless of the toggle), so
  //    the UI can warn when secrets would be sent unredacted.
  function redactAll(iocs, raw, options) {
    const session = createSession(options);
    const list = Array.isArray(iocs) ? iocs : [];
    const text = raw == null ? '' : String(raw);
    // Seed pass over the raw text so numbering follows reading order.
    redactText(session, text);
    const outIocs = [];
    const seen = new Set();
    for (const i of list) {
      if (!i || i.value == null) continue;
      const value = redactIocValue(session, i);
      const k = (i.category || '') + '|' + value;
      if (seen.has(k)) continue; // two originals can collapse into one placeholder
      seen.add(k);
      outIocs.push(Object.assign({}, i, { value, redacted: value !== String(i.value) }));
    }
    const outRaw = redactText(session, text);
    const counts = {};
    const detected = {};
    for (const c of CLASSES) {
      counts[c] = session.entries.filter((e) => e.cls === c).length;
      detected[c] = session.detected[c].size;
    }
    return {
      iocs: outIocs,
      raw: outRaw,
      mapping: session.entries.map((e) => ({ placeholder: e.placeholder, original: e.original, cls: e.cls })),
      counts,
      detected,
      options: session.options
    };
  }

  const api = { CLASSES, LABELS, DEFAULTS, STORAGE_KEY, normalizeOptions, isPlaceholder, isInternalIPv4, isInternalIPv6, createSession, redactText, redactAll };
  if (root) root.SocRedact = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
