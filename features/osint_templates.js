// SOC Analyst Toolkit - custom OSINT source templates (f-osint).
// Placeholder expansion, per-source IOC type matching and the optional
// recommended source pack. Plain script: attaches globalThis.SocOsintTpl and
// module.exports (for node tests). No network access, no DOM.
(function (root) {
  'use strict';

  // Placeholders a custom source URL may use. Anything else in {{...}} is
  // rejected on save.
  const PLACEHOLDERS = {
    IOC: 'the IOC, URL-encoded',
    IOC_RAW: 'the IOC as-is (path/query only)',
    IOC_B64: 'base64url of the IOC (no padding)',
    IOC_DEFANGED: 'defanged IOC (hxxp, [.]), URL-encoded',
    IOC_LOWER: 'lowercased IOC, URL-encoded',
    TYPE: 'IOC category (ip, domain, hash...)',
    DOMAIN: 'host of a URL IOC, or the domain itself',
    IP: 'IP of an IP/URL/socket IOC',
    FILENAME: 'file name of a path or URL IOC',
  };

  // IOC categories produced by extraction (popup.js IOC_PATTERNS), in the
  // order shown by the type picker.
  const CATEGORIES = [
    { value: 'ip', label: 'IP' },
    { value: 'domain', label: 'Domain' },
    { value: 'url', label: 'URL' },
    { value: 'email', label: 'Email' },
    { value: 'hash', label: 'Hash' },
    { value: 'cve', label: 'CVE' },
    { value: 'cwe', label: 'CWE' },
    { value: 'mitre', label: 'ATT&CK' },
    { value: 'crypto', label: 'Crypto wallet' },
    { value: 'network', label: 'CIDR / socket' },
    { value: 'asn', label: 'ASN' },
    { value: 'fingerprint', label: 'Fingerprint (JA3, cert, TLSH)' },
    { value: 'onion', label: 'Onion' },
    { value: 'file', label: 'File path / pipe' },
    { value: 'registry', label: 'Registry key' },
    { value: 'host', label: 'Hostname' },
    { value: 'identity', label: 'Identity (SID)' },
    { value: 'cloud', label: 'Cloud (AWS)' },
    { value: 'guid', label: 'GUID' },
    { value: 'token', label: 'Token (JWT)' },
    { value: 'useragent', label: 'User-Agent' },
    { value: 'mac', label: 'MAC' },
    { value: 'extension', label: 'Browser extension' },
  ];
  const CATEGORY_SET = new Set(CATEGORIES.map((c) => c.value));

  // Curated, optional pack. Every URL was fetched once with a sample value
  // (HTTP 200) when added. None duplicates a built-in OSINT link.
  const RECOMMENDED = [
    { name: 'crt.sh (domain)', types: ['domain'], url: 'https://crt.sh/?q={{IOC}}' },
    { name: 'AlienVault OTX', types: ['ip', 'domain', 'cve'], url: 'https://otx.alienvault.com/indicator/{{TYPE}}/{{IOC}}' },
    { name: 'bgp.tools', types: ['asn'], url: 'https://bgp.tools/as/{{IOC}}' },
    { name: 'RIPEstat', types: ['asn'], url: 'https://stat.ripe.net/{{IOC}}' },
    { name: 'MalwareBazaar imphash', types: ['hash'], url: 'https://bazaar.abuse.ch/browse.php?search=imphash%3A{{IOC_LOWER}}' },
    { name: 'Triage', types: ['hash'], url: 'https://tria.ge/s?q={{IOC}}' },
    { name: 'CISA KEV', types: ['cve'], url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={{IOC}}' },
    { name: 'FIRST EPSS', types: ['cve'], url: 'https://api.first.org/data/v1/epss?cve={{IOC}}' },
    { name: 'Hybrid Analysis (file name)', types: ['file'], url: 'https://www.hybrid-analysis.com/search?query={{FILENAME}}' },
  ];

  const TOKEN_RE = /\{\{([^{}]*)\}\}/g;

  function utf8ToBase64(text) {
    if (typeof Buffer !== 'undefined') return Buffer.from(text, 'utf8').toString('base64');
    const bytes = new TextEncoder().encode(text);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function base64Url(text) {
    return utf8ToBase64(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function defang(value) {
    return String(value)
      .replace(/\bhttp(s?):\/\//gi, 'hxxp$1://')
      .replace(/\./g, '[.]')
      .replace(/@/g, '[@]');
  }

  // Index where the authority (scheme://host[:port]) of a template ends.
  function authorityEnd(template) {
    const m = /^https:\/\/[^/?#\\]*/i.exec(template);
    return m ? m[0].length : 0;
  }

  // Template host with placeholders neutralised; null when unparsable.
  function templateHost(template) {
    try {
      const u = new URL(String(template).trim().replace(TOKEN_RE, 'x'));
      return u.protocol === 'https:' && u.hostname ? u.hostname.toLowerCase() : null;
    } catch (e) {
      return null;
    }
  }

  // Validate a template before saving. { ok: true } or { ok: false, error }.
  function validateTemplate(template) {
    if (typeof template !== 'string' || !template.trim()) return { ok: false, error: 'URL is required' };
    const t = template.trim();
    if (!/^https:\/\//i.test(t)) return { ok: false, error: 'URL must start with https://' };
    const names = [];
    for (const m of t.matchAll(TOKEN_RE)) names.push(m[1]);
    const unknown = names.filter((n) => !Object.prototype.hasOwnProperty.call(PLACEHOLDERS, n));
    if (unknown.length) {
      const list = Array.from(new Set(unknown)).map((n) => `{{${n}}}`).join(', ');
      return { ok: false, error: `Unknown placeholder ${list}. Allowed: ${Object.keys(PLACEHOLDERS).map((n) => `{{${n}}}`).join(' ')}` };
    }
    if (!names.length) return { ok: false, error: 'URL must contain a placeholder such as {{IOC}}' };
    // The host is fixed by the template: no placeholder in scheme://host:port.
    const end = authorityEnd(t);
    if (t.slice(0, end).includes('{{')) return { ok: false, error: 'Placeholders are only allowed after the host (in the path or query)' };
    if (!templateHost(t)) return { ok: false, error: 'URL is not a valid https:// URL' };
    return { ok: true };
  }

  function hostOfUrl(value) {
    try {
      const v = /^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `http://${value}`;
      return new URL(v).hostname.replace(/^\[|\]$/g, '').toLowerCase();
    } catch (e) {
      return '';
    }
  }

  const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const isIp = (s) => IPV4_RE.test(s) || (s.includes(':') && /^[0-9a-f:.]+$/i.test(s));

  function domainOf(value, category) {
    if (category === 'domain' || category === 'host' || category === 'onion') return value;
    if (category === 'url') {
      const h = hostOfUrl(value);
      return h && !isIp(h) ? h : '';
    }
    if (category === 'email') return value.slice(value.lastIndexOf('@') + 1);
    return '';
  }

  function ipOf(value, category) {
    if (category === 'ip') return value;
    if (category === 'url') {
      const h = hostOfUrl(value);
      return isIp(h) ? h : '';
    }
    if (category === 'network' && !value.includes('/')) {
      const v = value.replace(/^\[([^\]]+)\](?::\d{1,5})?$/, '$1').replace(/^((?:\d{1,3}\.){3}\d{1,3}):\d{1,5}$/, '$1');
      return isIp(v) ? v : '';
    }
    return '';
  }

  function filenameOf(value, category) {
    let path = '';
    if (category === 'file') path = value;
    else if (category === 'url') {
      try { path = decodeURIComponent(new URL(value).pathname); } catch (e) { path = ''; }
    } else return '';
    const name = path.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || '';
    return name.replace(/^"+|"+$/g, '');
  }

  // Expand a template for one IOC. Returns { ok: true, url } or
  // { ok: false, error } (unknown placeholder, value missing for this IOC,
  // host changed by a raw value, not https). Single pass, so a value that
  // itself contains "{{...}}" is never re-expanded.
  function expand(template, value, category) {
    const v = String(value == null ? '' : value);
    const cat = String(category || '');
    const check = validateTemplate(template);
    if (!check.ok) return Object.assign({ invalidTemplate: true }, check);
    const t = template.trim();
    const lazy = {
      IOC: () => encodeURIComponent(v),
      IOC_RAW: () => v,
      IOC_B64: () => base64Url(v),
      IOC_DEFANGED: () => encodeURIComponent(defang(v)),
      IOC_LOWER: () => encodeURIComponent(v.toLowerCase()),
      TYPE: () => encodeURIComponent(cat),
      DOMAIN: () => encodeURIComponent(domainOf(v, cat)),
      IP: () => encodeURIComponent(ipOf(v, cat)),
      FILENAME: () => encodeURIComponent(filenameOf(v, cat)),
    };
    let missing = '';
    const url = t.replace(TOKEN_RE, (_, name) => {
      const out = lazy[name]();
      if (!out && !missing) missing = name;
      return out;
    });
    if (missing) return { ok: false, error: `No {{${missing}}} value for this IOC` };
    let parsed;
    try {
      parsed = new URL(url);
    } catch (e) {
      return { ok: false, error: 'Expanded URL is invalid' };
    }
    if (parsed.protocol !== 'https:') return { ok: false, error: 'Expanded URL is not https://' };
    if (parsed.hostname.toLowerCase() !== templateHost(t) || parsed.username || parsed.password) {
      return { ok: false, error: 'IOC value would change the URL host' };
    }
    return { ok: true, url };
  }

  // Link URL for a stored source, or '' to skip it. Templates saved before
  // placeholders existed (only {{IOC}}, possibly next to other literal
  // {{...}} text or inside the host) keep the old behaviour: {{IOC}} is
  // URL-encoded and nothing else is touched. The caller still runs its
  // https check on the result.
  function buildUrl(template, value, category) {
    const r = expand(template, value, category);
    if (r.ok) return r.url;
    if (r.invalidTemplate && typeof template === 'string' && template.includes('{{IOC}}')) {
      return template.trim().replace(/\{\{IOC\}\}/g, encodeURIComponent(String(value == null ? '' : value)));
    }
    return '';
  }

  // Stored `types`: 'all' (or missing), a single category string (legacy and
  // single-pick), or an array of categories.
  function matchesType(types, category) {
    if (types === undefined || types === null || types === '' || types === 'all') return true;
    if (Array.isArray(types)) return types.length === 0 || types.includes('all') || types.includes(category);
    return types === category;
  }

  // Normalise picker output for storage: [] / includes 'all' -> 'all';
  // one category -> that string (readable by older builds); else an array.
  function normalizeTypes(input) {
    const list = (Array.isArray(input) ? input : String(input || 'all').split(','))
      .map((s) => String(s).trim())
      .filter(Boolean);
    if (!list.length || list.includes('all')) return 'all';
    const uniq = Array.from(new Set(list));
    return uniq.length === 1 ? uniq[0] : uniq;
  }

  function typesList(types) {
    if (Array.isArray(types)) return types.length ? types.slice() : ['all'];
    return [types || 'all'];
  }

  function typesLabel(types) {
    return typesList(types).join(', ');
  }

  // Migration: stored sources keep their url/name; a missing or malformed
  // `types` becomes 'all' (old behaviour), anything else is kept as-is.
  function migrateSource(src) {
    const out = Object.assign({}, src);
    const t = out.types;
    if (!(typeof t === 'string' && t) && !Array.isArray(t)) out.types = 'all';
    else if (Array.isArray(t)) out.types = t.filter((x) => typeof x === 'string' && x);
    return out;
  }

  // Add recommended sources that are not already configured (same URL or
  // same name). Returns { list, added }.
  function mergeRecommended(existing) {
    const list = Array.isArray(existing) ? existing.slice() : [];
    const urls = new Set(list.map((s) => s && s.url));
    const names = new Set(list.map((s) => s && String(s.name || '').toLowerCase()));
    let added = 0;
    for (const r of RECOMMENDED) {
      if (urls.has(r.url) || names.has(r.name.toLowerCase())) continue;
      list.push({ name: r.name, types: normalizeTypes(r.types), url: r.url });
      added++;
    }
    return { list, added };
  }

  const api = {
    PLACEHOLDERS,
    CATEGORIES,
    CATEGORY_SET,
    RECOMMENDED,
    validateTemplate,
    expand,
    buildUrl,
    matchesType,
    normalizeTypes,
    typesList,
    typesLabel,
    migrateSource,
    mergeRecommended,
    base64Url,
    defang,
  };
  if (root) root.SocOsintTpl = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
