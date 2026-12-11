// Allowlist / known-good suppression (SocAllowlist).
//
// Plain script: popup.html loads it before popup.js and it attaches one
// namespace to globalThis; tests require() it. Pure logic only, no DOM.
//
// A match never deletes an IOC. The popup marks the row known-good and keeps
// it out of auto-enrichment, the graph and copy-all/exports (each toggleable).
//
// Built-in lists (each toggleable):
//   privateIps  - private/reserved IPv4 + IPv6 ranges (same table as
//                 background.js isPrivateIP; copied, not imported).
//   localNames  - localhost and .local/.internal/.corp/.lan/.localhost names.
//   majorInfra  - a short curated list of major vendor infrastructure. Applied
//                 to bare domain/hostname IOCs only, never to URLs or emails:
//                 a URL on google.com/github.com is a classic payload or
//                 phishing vector. Shared/free hosting suffixes (github.io,
//                 pages.dev, s3 buckets ...) are never in it.
(function (root) {
  'use strict';

  const DEFAULTS = Object.freeze({
    version: 1,
    enabled: true,
    builtins: Object.freeze({ privateIps: true, localNames: true, majorInfra: true }),
    entries: '',
    hideKnownGood: false,
    includeKnownGood: false,
    graphKnownGood: false,
  });

  // ---- IP parsing -------------------------------------------------------

  function parseIPv4(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s));
    if (!m) return null;
    const o = m.slice(1).map(Number);
    if (o.some((x) => x > 255)) return null;
    if (m.slice(1).some((x) => x.length > 1 && x[0] === '0')) return null;
    return o;
  }

  function v4ToInt(o) { return ((o[0] * 256 + o[1]) * 256 + o[2]) * 256 + o[3]; }

  // Returns { groups: [8 x 16-bit], zone } or null.
  function parseIPv6(s) {
    let str = String(s).trim();
    if (str.startsWith('[') && str.endsWith(']')) str = str.slice(1, -1);
    let zone = '';
    const pct = str.indexOf('%');
    if (pct !== -1) { zone = str.slice(pct + 1); str = str.slice(0, pct); }
    if (!str.includes(':') || !/^[0-9a-fA-F:.]+$/.test(str)) return null;
    const dbl = str.split('::');
    if (dbl.length > 2) return null;
    const side = (part) => (part === '' ? [] : part.split(':'));
    const head = side(dbl[0]);
    const tail = dbl.length === 2 ? side(dbl[1]) : [];
    const toGroups = (parts, allowV4) => {
      const out = [];
      for (let i = 0; i < parts.length; i++) {
        const p = parts[i];
        if (allowV4 && i === parts.length - 1 && p.includes('.')) {
          const v4 = parseIPv4(p);
          if (!v4) return null;
          out.push(v4[0] * 256 + v4[1], v4[2] * 256 + v4[3]);
        } else {
          if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return null;
          out.push(parseInt(p, 16));
        }
      }
      return out;
    };
    const h = toGroups(head, dbl.length === 1);
    const t = toGroups(tail, true);
    if (!h || !t) return null;
    let groups;
    if (dbl.length === 2) {
      const fill = 8 - h.length - t.length;
      if (fill < 1) return null;
      groups = h.concat(new Array(fill).fill(0), t);
    } else {
      groups = h;
    }
    if (groups.length !== 8) return null;
    return { groups, zone };
  }

  function parseIp(s) {
    const v4 = parseIPv4(s);
    if (v4) return { v: 4, n: v4ToInt(v4) };
    const v6 = parseIPv6(s);
    if (v6) return { v: 6, groups: v6.groups, zone: v6.zone };
    return null;
  }

  function ipKey(ip) {
    return ip.v === 4 ? '4:' + ip.n : '6:' + ip.groups.join(',');
  }

  function v6PrefixMatch(groups, net, len) {
    for (let i = 0; i < 8 && len > 0; i++) {
      const bits = Math.min(16, len);
      const mask = bits === 16 ? 0xffff : (0xffff << (16 - bits)) & 0xffff;
      if ((groups[i] & mask) !== (net[i] & mask)) return false;
      len -= bits;
    }
    return true;
  }

  function parseCidr(s) {
    const m = /^(.+)\/(\d{1,3})$/.exec(String(s).trim());
    if (!m) return null;
    const ip = parseIp(m[1]);
    const len = Number(m[2]);
    if (!ip || ip.zone) return null;
    if ((ip.v === 4 && len > 32) || (ip.v === 6 && len > 128)) return null;
    if (ip.v === 4) {
      const size = 2 ** (32 - len);
      return { v: 4, len, start: Math.floor(ip.n / size) * size, size };
    }
    return { v: 6, len, groups: ip.groups };
  }

  function ipInCidr(ipOrString, cidr) {
    const ip = typeof ipOrString === 'string' ? parseIp(ipOrString) : ipOrString;
    const c = typeof cidr === 'string' ? parseCidr(cidr) : cidr;
    if (!ip || !c || ip.v !== c.v) return false;
    if (ip.v === 4) return ip.n >= c.start && ip.n < c.start + c.size;
    return v6PrefixMatch(ip.groups, c.groups, c.len);
  }

  // ---- built-in: private / reserved IPs (copy of background.js table) ----

  const NON_PUBLIC_IPV4 = [
    ['0.0.0.0', 8, 'this-network'], ['10.0.0.0', 8, 'private'], ['100.64.0.0', 10, 'CGNAT'],
    ['127.0.0.0', 8, 'loopback'], ['169.254.0.0', 16, 'link-local'], ['172.16.0.0', 12, 'private'],
    ['192.0.0.0', 24, 'IETF protocol'], ['192.0.2.0', 24, 'documentation'], ['192.168.0.0', 16, 'private'],
    ['198.18.0.0', 15, 'benchmark'], ['198.51.100.0', 24, 'documentation'], ['203.0.113.0', 24, 'documentation'],
    ['224.0.0.0', 4, 'multicast'], ['240.0.0.0', 4, 'reserved/broadcast'],
  ].map(([net, len, label]) => ({ cidr: parseCidr(net + '/' + len), text: net + '/' + len, label }));

  // Returns a short reason string, or '' for public addresses.
  function privateIpReason(ipString) {
    const ip = parseIp(ipString);
    if (!ip) return '';
    if (ip.v === 4) {
      const hit = NON_PUBLIC_IPV4.find((r) => ipInCidr(ip, r.cidr));
      return hit ? `${hit.label} range ${hit.text}` : '';
    }
    const g = ip.groups;
    if (ip.zone) return 'scoped (link-local) IPv6';
    if (g.every((x) => x === 0)) return 'unspecified ::';
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return 'loopback ::1';
    if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return 'IPv4-mapped ::ffff:0:0/96';
    if ((g[0] & 0xfe00) === 0xfc00) return 'unique-local fc00::/7';
    if ((g[0] & 0xffc0) === 0xfe80) return 'link-local fe80::/10';
    if ((g[0] & 0xff00) === 0xff00) return 'multicast ff00::/8';
    if (g[0] === 0x2001 && g[1] === 0x0db8) return 'documentation 2001:db8::/32';
    return '';
  }

  // ---- built-in: local names and major infrastructure --------------------

  const LOCAL_SUFFIXES = ['localhost', 'local', 'internal', 'corp', 'lan'];

  // mode 'suffix' = the registrable domain and every subdomain; 'exact' = only
  // that name. Keep this list short and boring; every entry is a registrable
  // domain run by the vendor for its own infrastructure.
  const MAJOR_INFRA = [
    ['microsoft.com', 'suffix'], ['windowsupdate.com', 'suffix'], ['msftncsi.com', 'suffix'],
    ['msftconnecttest.com', 'suffix'], ['google.com', 'suffix'], ['gstatic.com', 'suffix'],
    ['apple.com', 'suffix'], ['akamai.net', 'suffix'], ['akamaiedge.net', 'suffix'],
    ['akamaitechnologies.com', 'suffix'], ['akamai.com', 'suffix'], ['cloudflare.com', 'suffix'],
    // Root only: *.amazonaws.com includes customer S3 buckets and endpoints.
    ['amazonaws.com', 'exact'], ['aws.amazon.com', 'exact'],
    ['github.com', 'suffix'], ['mozilla.org', 'suffix'], ['digicert.com', 'suffix'],
  ].map(([domain, mode]) => ({ domain, mode }));

  // Shared / free hosting and tunnelling suffixes anyone can publish under.
  // Built-ins never cover them, and a user `*.` wildcard on them is refused
  // (an exact `myteam.github.io` entry is still fine).
  const ABUSABLE_SUFFIXES = [
    'blogspot.com', 'github.io', 'githubusercontent.com', 'pages.dev', 'workers.dev',
    'ngrok.io', 'ngrok-free.app', 'ngrok.app', 'ngrok.dev', 'trycloudflare.com',
    's3.amazonaws.com', 'amazonaws.com', 'cloudfront.net', 'azurewebsites.net',
    'blob.core.windows.net', 'web.core.windows.net', 'firebaseapp.com', 'web.app',
    'duckdns.org', 'no-ip.com', 'ddns.net', 'herokuapp.com', 'netlify.app',
    'vercel.app', 'glitch.me', 'repl.co', 'replit.app', 'onrender.com',
    'storage.googleapis.com', 'appspot.com', 'googleusercontent.com',
    'sharepoint.com', '1drv.ms', 'dropboxusercontent.com', 'weebly.com',
    'wixsite.com', '000webhostapp.com', 'surge.sh', 'gitlab.io', 'bitbucket.io',
  ];

  function domainHasSuffix(domain, suffix) {
    return domain === suffix || domain.endsWith('.' + suffix);
  }

  function isAbusableHost(domain) {
    const d = normalizeDomain(domain);
    return ABUSABLE_SUFFIXES.some((s) => d !== s && domainHasSuffix(d, s));
  }

  function isAbusableSuffix(suffix) {
    const d = normalizeDomain(suffix);
    return ABUSABLE_SUFFIXES.some((s) => domainHasSuffix(d, s) || domainHasSuffix(s, d));
  }

  function majorInfraReason(domain) {
    const d = normalizeDomain(domain);
    if (!d || isAbusableHost(d)) return '';
    const hit = MAJOR_INFRA.find((e) => (e.mode === 'exact' ? d === e.domain : domainHasSuffix(d, e.domain)));
    return hit ? `major infrastructure (${hit.domain})` : '';
  }

  function localNameReason(domain) {
    const d = normalizeDomain(domain);
    if (!d) return '';
    const hit = LOCAL_SUFFIXES.find((s) => domainHasSuffix(d, s));
    return hit ? (d === 'localhost' ? 'localhost' : `local/internal name (.${hit})`) : '';
  }

  // ---- normalisation helpers --------------------------------------------

  function normalizeDomain(d) {
    return String(d || '').trim().toLowerCase().replace(/\.+$/, '');
  }

  const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const HASH_RE = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128})$/;
  const EMAIL_RE = /^[^\s@]+@[^\s@]+$/;

  function normalizeUrl(u) {
    const s = String(u || '').trim();
    const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/i.exec(s);
    if (!m) return s;
    // A trailing slash on the path is not significant for matching.
    const rest = m[3].replace(/\/(?=$|[?#])/, '');
    return `${m[1].toLowerCase()}://${m[2].toLowerCase()}${rest}`;
  }

  function urlHost(u) {
    const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(String(u || '').trim());
    if (!m) return '';
    let host = m[1].replace(/^.*@/, '');
    if (host.startsWith('[')) {
      const end = host.indexOf(']');
      return end === -1 ? '' : host.slice(1, end).toLowerCase();
    }
    host = host.replace(/:\d*$/, '');
    return normalizeDomain(host);
  }

  // Category names the popup emits plus the per-type labels, accepted as a
  // `type:value` prefix.
  const TYPE_PREFIXES = new Set([
    'ip', 'ipv4', 'ipv6', 'domain', 'url', 'email', 'hash', 'md5', 'sha1', 'sha256', 'sha384', 'sha512',
    'cve', 'cwe', 'mitre', 'crypto', 'mac', 'extension', 'network', 'file', 'registry', 'host',
    'hostname', 'identity', 'cloud', 'fingerprint', 'onion', 'asn', 'guid', 'token', 'useragent',
  ]);

  // Prefixes whose value is a host name (matched against domains, URL hosts
  // and email domains); any other prefix is an exact, case-insensitive value.
  const HOST_TYPES = new Set(['domain', 'host', 'hostname', 'url', 'email', 'onion']);

  // ---- user list --------------------------------------------------------

  // One entry per line. Blank lines and `#` comments are ignored.
  // Returns { rules, errors }; each rule keeps its source line for reasons.
  function parseEntries(text) {
    const rules = [];
    const errors = [];
    const lines = String(text || '').split(/\r?\n/);
    lines.forEach((rawLine, i) => {
      const line = rawLine.replace(/(^|\s)#.*$/, '').trim();
      if (!line) return;
      const r = parseEntry(line);
      if (r.error) errors.push({ line: i + 1, text: line, reason: r.error });
      else rules.push(Object.assign(r.rule, { line: i + 1, text: line }));
    });
    return { rules, errors };
  }

  function parseEntry(line) {
    let type = '';
    let value = line;
    const pm = /^([a-z][a-z0-9-]{0,20}):(?!\/\/)(.+)$/i.exec(line);
    if (pm && TYPE_PREFIXES.has(pm[1].toLowerCase())) {
      type = pm[1].toLowerCase();
      value = pm[2].trim();
    }
    if (!value) return { error: 'empty value' };
    const lower = value.toLowerCase();

    if (value.includes('/') && !value.includes('://')) {
      const c = parseCidr(value);
      if (c) return { rule: { kind: 'cidr', type, cidr: c } };
    }
    const ip = parseIp(value);
    if (ip) return { rule: { kind: 'ip', type, key: ipKey(ip) } };
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
      return { rule: { kind: 'url', type, value: normalizeUrl(value) } };
    }
    if (HASH_RE.test(lower)) return { rule: { kind: 'hash', type, value: lower } };
    if (lower.startsWith('*.')) {
      const suffix = normalizeDomain(lower.slice(2));
      if (!DOMAIN_RE.test(suffix) || !suffix.includes('.')) {
        return { error: 'wildcard needs a registrable domain (e.g. *.example.com)' };
      }
      if (isAbusableSuffix(suffix)) {
        return { error: `refusing wildcard on shared/free hosting (${suffix}); add exact hostnames instead` };
      }
      return { rule: { kind: 'suffix', type, value: suffix } };
    }
    if (EMAIL_RE.test(value) && !type) return { rule: { kind: 'exact', type: 'email', value: lower } };
    const hostType = !type || HOST_TYPES.has(type);
    if (hostType && DOMAIN_RE.test(normalizeDomain(lower)) && (normalizeDomain(lower).includes('.') || type)) {
      return { rule: { kind: 'domain', type, value: normalizeDomain(lower) } };
    }
    if (type) return { rule: { kind: 'exact', type, value: lower } };
    return { error: 'not a domain, *.domain, IP, CIDR, URL, hash or type:value' };
  }

  // ---- config -----------------------------------------------------------

  function normalizeConfig(cfg) {
    const c = cfg && typeof cfg === 'object' ? cfg : {};
    const b = c.builtins && typeof c.builtins === 'object' ? c.builtins : {};
    const bool = (v, d) => (typeof v === 'boolean' ? v : d);
    return {
      version: 1,
      enabled: bool(c.enabled, DEFAULTS.enabled),
      builtins: {
        privateIps: bool(b.privateIps, DEFAULTS.builtins.privateIps),
        localNames: bool(b.localNames, DEFAULTS.builtins.localNames),
        majorInfra: bool(b.majorInfra, DEFAULTS.builtins.majorInfra),
      },
      entries: typeof c.entries === 'string' ? c.entries : '',
      hideKnownGood: bool(c.hideKnownGood, DEFAULTS.hideKnownGood),
      includeKnownGood: bool(c.includeKnownGood, DEFAULTS.includeKnownGood),
      graphKnownGood: bool(c.graphKnownGood, DEFAULTS.graphKnownGood),
    };
  }

  // ---- matching ---------------------------------------------------------

  function iocFacts(ioc) {
    const category = String((ioc && ioc.category) || '').toLowerCase();
    const type = String((ioc && ioc.type) || '').toLowerCase();
    const value = String((ioc && ioc.value) || '').trim();
    let host = '';
    let hostSource = '';
    if (category === 'domain' || category === 'host' || category === 'onion') {
      host = normalizeDomain(value); hostSource = 'name';
    } else if (category === 'url') {
      host = urlHost(value); hostSource = 'url';
    } else if (category === 'email') {
      host = normalizeDomain(value.slice(value.lastIndexOf('@') + 1)); hostSource = 'email';
    }
    const ip = category === 'ip' ? parseIp(value) : (host ? parseIp(host) : null);
    return { category, type, value, lower: value.toLowerCase(), host, hostSource, ip };
  }

  function typeOk(rule, f) {
    return !rule.type || rule.type === f.category || rule.type === f.type;
  }

  function ruleMatches(rule, f) {
    if (!typeOk(rule, f)) return false;
    switch (rule.kind) {
      case 'ip': return !!f.ip && ipKey(f.ip) === rule.key;
      case 'cidr': return !!f.ip && ipInCidr(f.ip, rule.cidr);
      case 'url': return f.category === 'url' && normalizeUrl(f.value) === rule.value;
      case 'hash': return f.lower === rule.value;
      case 'domain': return !!f.host && !f.ip && f.host === rule.value;
      case 'suffix': return !!f.host && !f.ip && domainHasSuffix(f.host, rule.value);
      case 'exact': return f.lower === rule.value;
      default: return false;
    }
  }

  // compile(cfg) -> { config, rules, errors, match(ioc) -> null | {source, reason, rule?} }
  function compile(cfg) {
    const config = normalizeConfig(cfg);
    const { rules, errors } = parseEntries(config.entries);
    const match = (ioc) => {
      if (!config.enabled || !ioc) return null;
      const f = iocFacts(ioc);
      if (!f.value) return null;
      const user = rules.find((r) => ruleMatches(r, f));
      if (user) return { source: 'user', reason: `your allowlist: ${user.text} (line ${user.line})`, rule: user };
      if (config.builtins.privateIps && f.ip) {
        const why = privateIpReason(f.category === 'ip' ? f.value : f.host);
        if (why) return { source: 'privateIps', reason: `private/reserved IP: ${why}` };
      }
      if (config.builtins.localNames && f.host && !f.ip) {
        const why = localNameReason(f.host);
        if (why) return { source: 'localNames', reason: why };
      }
      if (config.builtins.majorInfra && f.host && !f.ip && f.hostSource === 'name') {
        const why = majorInfraReason(f.host);
        if (why) return { source: 'majorInfra', reason: why };
      }
      return null;
    };
    return { config, rules, errors, match };
  }

  // Map value -> match for a list of IOCs.
  function annotate(iocs, compiled) {
    const out = new Map();
    for (const ioc of iocs || []) {
      const m = compiled.match(ioc);
      if (m) out.set(ioc.value, m);
    }
    return out;
  }

  // The line "Add to allowlist" writes for one IOC.
  function entryForIoc(ioc) {
    const f = iocFacts(ioc);
    if (!f.value) return '';
    if (f.category === 'ip' && f.ip) return f.value;
    if (f.category === 'domain') return normalizeDomain(f.value);
    if (f.category === 'url' || f.category === 'email' || f.category === 'hash') return f.value;
    const prefix = f.category || f.type;
    return prefix && TYPE_PREFIXES.has(prefix) ? `${prefix}:${f.value}` : f.value;
  }

  // Append lines that are not already present (case-insensitive). Returns
  // { entries, added }.
  function mergeEntries(existing, incoming) {
    const base = String(existing || '');
    const seen = new Set(base.split(/\r?\n/).map((l) => l.trim().toLowerCase()).filter(Boolean));
    const add = [];
    for (const raw of String(incoming || '').split(/\r?\n/)) {
      const l = raw.trim();
      if (!l || seen.has(l.toLowerCase())) continue;
      seen.add(l.toLowerCase());
      add.push(l);
    }
    if (!add.length) return { entries: base, added: 0 };
    const sep = base && !base.endsWith('\n') ? '\n' : '';
    return { entries: base + sep + add.join('\n'), added: add.length };
  }

  function exportText(cfg) {
    const c = normalizeConfig(cfg);
    const header = '# SOC Analyst Toolkit allowlist: one entry per line (domain, *.domain, IP, CIDR, URL, hash, type:value)\n';
    return header + c.entries.replace(/\s+$/, '') + '\n';
  }

  const api = {
    STORAGE_KEY: 'allowlist',
    DEFAULTS,
    NON_PUBLIC_IPV4,
    LOCAL_SUFFIXES,
    MAJOR_INFRA,
    ABUSABLE_SUFFIXES,
    parseIp,
    parseCidr,
    ipInCidr,
    privateIpReason,
    localNameReason,
    majorInfraReason,
    isAbusableHost,
    isAbusableSuffix,
    parseEntries,
    normalizeConfig,
    compile,
    annotate,
    entryForIoc,
    mergeEntries,
    exportText,
  };

  if (root) root.SocAllowlist = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
