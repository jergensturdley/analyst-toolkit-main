/*
 * SOC Analyst Toolkit - export formats (STIX 2.1, MISP, enriched CSV/JSON/MD).
 *
 * Plain script: attaches globalThis.SocExport (popup.html loads it before
 * popup.js) and module.exports for the Node tests. No network, no deps.
 *
 * Input rows: { value, type, category, enrichment? } where `value` is the
 * fanged IOC, `type` the display type (IPv4, SHA256, Registry Key ...),
 * `category` the extractor category (ip, hash, registry ...) and
 * `enrichment` the aggregated agent result ({ summary, sources }) or null.
 */
(function (root) {
  'use strict';

  const FORMATS = {
    csv: { mime: 'text/csv', ext: 'csv', label: 'CSV' },
    json: { mime: 'application/json', ext: 'json', label: 'JSON' },
    md: { mime: 'text/markdown', ext: 'md', label: 'Markdown' },
    stix: { mime: 'application/stix+json', ext: 'stix.json', label: 'STIX 2.1' },
    misp: { mime: 'application/json', ext: 'misp.json', label: 'MISP' },
  };

  // Human formats defang by default; STIX/MISP are machine formats and JSON
  // feeds scripts, so they export live values unless the analyst opts in.
  const DEFAULT_DEFANG = { csv: true, md: true, json: false, stix: false, misp: false };

  // Live network indicators; hashes, paths and ids carry no click risk.
  const DEFANG_CATEGORIES = { ip: 1, domain: 1, url: 1, email: 1, host: 1, hostname: 1, network: 1, onion: 1 };

  const PRODUCER_NAME = 'SOC Analyst Toolkit';

  // Same rules as SOCToolkit.defangText so fangText round-trips the output.
  function defangValue(value) {
    return String(value == null ? '' : value)
      .replace(/\bhttps:\/\//gi, 'hxxps://')
      .replace(/\bhttp:\/\//gi, 'hxxp://')
      .replace(/\bftp(s?):\/\//gi, 'fxp$1://')
      .replace(/\./g, '[.]')
      .replace(/@/g, '[at]');
  }

  function shouldDefang(ioc) {
    return Boolean(DEFANG_CATEGORIES[String((ioc && ioc.category) || '').toLowerCase()]);
  }

  function displayValue(ioc, defang) {
    return defang && shouldDefang(ioc) ? defangValue(ioc.value) : String(ioc.value);
  }

  function resolveDefang(format, prefs) {
    if (prefs && typeof prefs[format] === 'boolean') return prefs[format];
    return Boolean(DEFAULT_DEFANG[format]);
  }

  function uuid4() {
    const c = root && root.crypto;
    if (c && typeof c.randomUUID === 'function') return c.randomUUID();
    const b = new Uint8Array(16);
    if (c && typeof c.getRandomValues === 'function') c.getRandomValues(b);
    else for (let i = 0; i < 16; i++) b[i] = Math.floor(Math.random() * 256);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }

  // ------------------------------------------------------------ enrichment

  const VERDICTS = { malicious: 1, suspicious: 1, clean: 1, unknown: 1 };

  function num(v) {
    const n = Number(v);
    return v !== null && v !== undefined && v !== '' && Number.isFinite(n) ? n : null;
  }

  // Per-source verdict: the provider's own verdict when it reports one,
  // otherwise derived from the common score/count fields, else unknown.
  function sourceVerdict(s) {
    if (!s || s.status !== 'success') return s && s.status === 'no_data' ? 'no_data' : 'error';
    const d = s.data || {};
    if (typeof d.verdict === 'string' && VERDICTS[d.verdict.toLowerCase()]) return d.verdict.toLowerCase();
    const mal = num(d.malicious);
    const sus = num(d.suspicious);
    if (mal !== null) {
      if (mal >= 5) return 'malicious';
      if (mal >= 1 || (sus !== null && sus >= 3)) return 'suspicious';
      return 'clean';
    }
    const score = num(d.abuseConfidenceScore) ?? num(d.fraudScore) ?? num(d.fraud_score) ?? num(d.score);
    if (score !== null) return score >= 75 ? 'malicious' : score >= 40 ? 'suspicious' : 'clean';
    return 'unknown';
  }

  function summarizeEnrichment(enrichment) {
    if (!enrichment || typeof enrichment !== 'object') return null;
    const summary = enrichment.summary || {};
    const verdict = VERDICTS[summary.verdict] ? summary.verdict : 'unknown';
    const sources = (Array.isArray(enrichment.sources) ? enrichment.sources : []).map((s) => ({
      provider: String((s && s.provider) || 'unknown'),
      name: String((s && (s.displayName || s.provider)) || 'Unknown'),
      status: String((s && s.status) || 'error'),
      verdict: sourceVerdict(s),
    }));
    return {
      verdict,
      score: num(summary.riskScore),
      confidence: num(summary.confidence),
      tags: Array.isArray(summary.tags) ? summary.tags.map(String) : [],
      sources,
    };
  }

  function sourcesText(e) {
    return e ? e.sources.map((s) => `${s.name}=${s.verdict}`).join('; ') : '';
  }

  function enrichmentText(e) {
    if (!e) return '';
    const parts = [`verdict=${e.verdict}`];
    if (e.score !== null) parts.push(`score=${e.score}`);
    if (e.tags.length) parts.push(`tags=${e.tags.join(',')}`);
    if (e.sources.length) parts.push(`sources: ${sourcesText(e)}`);
    return parts.join(' ');
  }

  function prepare(iocs) {
    return (iocs || []).map((i) => Object.assign({}, i, {
      value: String((i && i.value) || ''),
      type: String((i && i.type) || ''),
      category: String((i && i.category) || ''),
      enrich: summarizeEnrichment(i && i.enrichment),
    }));
  }

  // ------------------------------------------------------------ kinds

  // One normalized kind per row, from the display type first (it is the most
  // specific) then the category.
  function iocKind(ioc) {
    const t = String((ioc && ioc.type) || '').toLowerCase();
    const c = String((ioc && ioc.category) || '').toLowerCase();
    const v = String((ioc && ioc.value) || '');
    const byType = {
      ipv4: 'ipv4', ipv6: 'ipv6', 'ip:port': 'ipport', cidr: 'cidr', domain: 'domain', hostname: 'hostname',
      onion: 'domain', url: 'url', email: 'email', md5: 'md5', sha1: 'sha1', sha256: 'sha256', sha384: 'sha384',
      sha512: 'sha512', ssdeep: 'ssdeep', tlsh: 'tlsh', 'registry key': 'regkey', filename: 'filename',
      'windows path': 'path', 'unix path': 'path', filepath: 'path', 'named pipe': 'pipe',
      'cert thumbprint': 'x509', ja3: 'ja3', ja3s: 'ja3s', ja4: 'ja4', asn: 'asn', mac: 'mac',
      'user-agent': 'useragent', bitcoin: 'btc', monero: 'xmr', cve: 'cve',
    };
    if (byType[t]) return byType[t];
    if (c === 'ip') return v.includes(':') ? 'ipv6' : 'ipv4';
    if (c === 'domain' || c === 'onion') return 'domain';
    if (c === 'host') return 'hostname';
    if (c === 'url') return 'url';
    if (c === 'email') return 'email';
    if (c === 'hash') return ({ 32: 'md5', 40: 'sha1', 64: 'sha256', 128: 'sha512' })[v.length] || 'other';
    if (c === 'registry') return 'regkey';
    if (c === 'asn') return 'asn';
    if (c === 'cve') return 'cve';
    return 'other';
  }

  // ------------------------------------------------------------ STIX 2.1

  // STIX pattern string literal: backslash and single quote are the only
  // escapes the grammar defines.
  function stixString(s) {
    return "'" + String(s).replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "'";
  }

  const HIVES = {
    HKLM: 'HKEY_LOCAL_MACHINE', HKCU: 'HKEY_CURRENT_USER', HKCR: 'HKEY_CLASSES_ROOT',
    HKU: 'HKEY_USERS', HKCC: 'HKEY_CURRENT_CONFIG',
  };

  function normalizeRegKey(v) {
    return String(v).replace(/^(HKLM|HKCU|HKCR|HKU|HKCC)(?=\\|$)/i, (h) => HIVES[h.toUpperCase()]);
  }

  function splitPath(v) {
    const s = String(v).replace(/^["']|["']$/g, '');
    const i = Math.max(s.lastIndexOf('\\'), s.lastIndexOf('/'));
    if (i < 0) return { dir: '', name: s };
    return { dir: s.slice(0, i) || s.slice(0, 1), name: s.slice(i + 1) };
  }

  // Returns a STIX 2.1 pattern for the row, or null when there is no sane
  // cyber-observable mapping (crypto wallets, CVE, ATT&CK ids, JA3 ...).
  function stixPattern(ioc) {
    const v = String(ioc.value || '').trim();
    if (!v) return null;
    const cmp = (path, lit) => `[${path} = ${lit}]`;
    switch (iocKind(ioc)) {
      case 'ipv4': return cmp('ipv4-addr:value', stixString(v));
      case 'ipv6': return cmp('ipv6-addr:value', stixString(v.toLowerCase()));
      case 'cidr': return cmp(v.includes(':') ? 'ipv6-addr:value' : 'ipv4-addr:value', stixString(v.toLowerCase()));
      case 'ipport': {
        const m = /^\[?([^\]]+?)\]?:(\d{1,5})$/.exec(v);
        if (!m) return null;
        const addrType = m[1].includes(':') ? 'ipv6-addr' : 'ipv4-addr';
        return `[network-traffic:dst_ref.type = '${addrType}' AND network-traffic:dst_ref.value = ${stixString(m[1])} AND network-traffic:dst_port = ${Number(m[2])}]`;
      }
      case 'domain':
      case 'hostname': return cmp('domain-name:value', stixString(v.toLowerCase()));
      case 'url': return cmp('url:value', stixString(v));
      case 'email': return cmp('email-addr:value', stixString(v));
      case 'md5': return cmp("file:hashes.'MD5'", stixString(v.toLowerCase()));
      case 'sha1': return cmp("file:hashes.'SHA-1'", stixString(v.toLowerCase()));
      case 'sha256': return cmp("file:hashes.'SHA-256'", stixString(v.toLowerCase()));
      case 'sha512': return cmp("file:hashes.'SHA-512'", stixString(v.toLowerCase()));
      case 'ssdeep': return cmp("file:hashes.'SSDEEP'", stixString(v));
      case 'tlsh': return cmp("file:hashes.'TLSH'", stixString(v));
      case 'regkey': return cmp('windows-registry-key:key', stixString(normalizeRegKey(v)));
      case 'filename': return cmp('file:name', stixString(v));
      case 'path': {
        const p = splitPath(v);
        if (!p.name) return null;
        if (!p.dir) return cmp('file:name', stixString(p.name));
        return `[file:name = ${stixString(p.name)} AND file:parent_directory_ref.path = ${stixString(p.dir)}]`;
      }
      case 'x509': {
        const h = v.replace(/:/g, '').toLowerCase();
        const algo = ({ 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' })[h.length];
        return algo && /^[0-9a-f]+$/.test(h) ? cmp(`x509-certificate:hashes.'${algo}'`, stixString(h)) : null;
      }
      case 'asn': {
        const n = Number(String(v).replace(/^AS/i, ''));
        return Number.isInteger(n) && n > 0 ? `[autonomous-system:number = ${n}]` : null;
      }
      case 'mac': {
        const hex = v.replace(/[^0-9a-f]/gi, '').toLowerCase();
        return hex.length === 12 ? cmp('mac-addr:value', stixString(hex.match(/../g).join(':'))) : null;
      }
      case 'useragent':
        return cmp("network-traffic:extensions.'http-request-ext'.request_header.'User-Agent'", stixString(v));
      default: return null;
    }
  }

  const INDICATOR_TYPE = { malicious: 'malicious-activity', suspicious: 'anomalous-activity', clean: 'benign', unknown: 'unknown' };

  function buildStixBundle(iocs, opts = {}) {
    const rows = prepare(iocs);
    const now = (opts.now ? new Date(opts.now) : new Date()).toISOString();
    const id = opts.uuid || uuid4;
    const defang = Boolean(opts.defang);
    const identity = {
      type: 'identity', spec_version: '2.1', id: `identity--${id()}`,
      created: now, modified: now, name: opts.producer || PRODUCER_NAME, identity_class: 'system',
    };
    const indicators = [];
    const skipped = [];
    for (const ioc of rows) {
      const pattern = stixPattern(ioc);
      if (!pattern) { skipped.push(ioc); continue; }
      const e = ioc.enrich;
      const ind = {
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${id()}`,
        created_by_ref: identity.id,
        created: now,
        modified: now,
        name: `${ioc.type || iocKind(ioc)}: ${displayValue(ioc, defang)}`,
        indicator_types: [INDICATOR_TYPE[e ? e.verdict : 'unknown']],
        pattern,
        pattern_type: 'stix',
        pattern_version: '2.1',
        valid_from: now,
      };
      if (e) {
        ind.description = `Enrichment: ${enrichmentText(e)}`;
        if (e.tags.length) ind.labels = e.tags.slice();
        if (e.confidence !== null) ind.confidence = Math.max(0, Math.min(100, Math.round(e.confidence * 100)));
        ind.x_soc_enrichment = {
          verdict: e.verdict,
          risk_score: e.score,
          tags: e.tags.slice(),
          sources: e.sources.map((s) => ({ provider: s.provider, name: s.name, status: s.status, verdict: s.verdict })),
        };
      }
      indicators.push(ind);
    }
    const objects = [identity, ...indicators];
    if (skipped.length) {
      objects.push({
        type: 'note', spec_version: '2.1', id: `note--${id()}`, created_by_ref: identity.id,
        created: now, modified: now,
        abstract: `${skipped.length} IOC(s) without a STIX pattern mapping`,
        content: 'Not exported as indicators (no STIX 2.1 cyber-observable pattern):\n' +
          skipped.map((s) => `- ${s.type || s.category || 'unknown'}: ${displayValue(s, defang)}`).join('\n'),
        object_refs: [indicators.length ? indicators[0].id : identity.id],
      });
    }
    return { type: 'bundle', id: `bundle--${id()}`, objects };
  }

  // ------------------------------------------------------------ MISP

  // kind -> [MISP attribute type, category]
  const MISP_TYPES = {
    ipv4: ['ip-dst', 'Network activity'], ipv6: ['ip-dst', 'Network activity'], cidr: ['ip-dst', 'Network activity'],
    ipport: ['ip-dst|port', 'Network activity'], domain: ['domain', 'Network activity'],
    hostname: ['hostname', 'Network activity'], url: ['url', 'Network activity'],
    email: ['email-src', 'Payload delivery'], md5: ['md5', 'Payload delivery'], sha1: ['sha1', 'Payload delivery'],
    sha256: ['sha256', 'Payload delivery'], sha384: ['sha384', 'Payload delivery'], sha512: ['sha512', 'Payload delivery'],
    ssdeep: ['ssdeep', 'Payload delivery'], tlsh: ['tlsh', 'Payload delivery'],
    filename: ['filename', 'Payload delivery'], path: ['filename', 'Artifacts dropped'],
    pipe: ['named pipe', 'Artifacts dropped'], regkey: ['regkey', 'Persistence mechanism'],
    ja3: ['ja3-fingerprint-md5', 'Network activity'], asn: ['AS', 'Network activity'],
    mac: ['mac-address', 'Network activity'], useragent: ['user-agent', 'Network activity'],
    btc: ['btc', 'Financial fraud'], xmr: ['xmr', 'Financial fraud'], cve: ['vulnerability', 'External analysis'],
  };
  // Types MISP never flags for IDS export, whatever the verdict.
  const MISP_NON_IDS = { text: 1, vulnerability: 1, AS: 1, 'mac-address': 1 };

  function mispAttributeType(ioc) {
    const kind = iocKind(ioc);
    if (kind === 'x509') {
      const h = String(ioc.value).replace(/:/g, '');
      const t = ({ 32: 'x509-fingerprint-md5', 40: 'x509-fingerprint-sha1', 64: 'x509-fingerprint-sha256' })[h.length];
      if (t) return [t, 'Network activity'];
    }
    return MISP_TYPES[kind] || ['text', 'Other'];
  }

  function mispValue(ioc, type) {
    const v = String(ioc.value);
    if (type === 'ip-dst|port') {
      const m = /^\[?([^\]]+?)\]?:(\d{1,5})$/.exec(v);
      return m ? `${m[1]}|${m[2]}` : v;
    }
    if (type.startsWith('x509-fingerprint')) return v.replace(/:/g, '').toLowerCase();
    return v;
  }

  function buildMispEvent(iocs, opts = {}) {
    const rows = prepare(iocs);
    const nowDate = opts.now ? new Date(opts.now) : new Date();
    const id = opts.uuid || uuid4;
    const defang = Boolean(opts.defang);
    const ts = String(Math.floor(nowDate.getTime() / 1000));
    let worst = 0; // 0 none, 1 suspicious, 2 malicious
    const Attribute = rows.map((ioc) => {
      const [type, category] = mispAttributeType(ioc);
      const e = ioc.enrich;
      const hot = Boolean(e && (e.verdict === 'malicious' || e.verdict === 'suspicious'));
      if (e && e.verdict === 'malicious') worst = 2; else if (hot && worst < 1) worst = 1;
      const value = mispValue(ioc, type);
      const comment = [type === 'text' && ioc.type ? `[${ioc.type}]` : '', e ? enrichmentText(e) : ''].filter(Boolean).join(' ');
      return {
        uuid: id(),
        type,
        category,
        value: defang && shouldDefang(ioc) ? defangValue(value) : value,
        to_ids: hot && !MISP_NON_IDS[type],
        comment,
        timestamp: ts,
        distribution: '5',
      };
    });
    return {
      Event: {
        uuid: id(),
        info: opts.info || `${PRODUCER_NAME} export (${rows.length} IOCs)`,
        date: nowDate.toISOString().slice(0, 10),
        timestamp: ts,
        published: false,
        distribution: '0',
        analysis: '0',
        threat_level_id: worst === 2 ? '1' : worst === 1 ? '2' : '4',
        Orgc: { name: opts.producer || PRODUCER_NAME },
        Tag: [{ name: 'tlp:amber' }],
        Attribute,
      },
    };
  }

  // ------------------------------------------------------------ CSV/JSON/MD

  function defaultCsvCell(value) {
    let v = String(value == null ? '' : value);
    if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
    return '"' + v.replace(/"/g, '""') + '"';
  }

  function hasEnrichment(rows) { return rows.some((r) => r.enrich); }

  function buildCsv(iocs, opts = {}) {
    const rows = prepare(iocs);
    const cell = opts.csvCell || defaultCsvCell;
    const enriched = hasEnrichment(rows);
    const head = enriched ? 'Value,Type,Verdict,Score,Sources' : 'Value,Type';
    return head + '\n' + rows.map((r) => {
      const base = `${cell(displayValue(r, opts.defang))},${cell(r.type)}`;
      if (!enriched) return base;
      const e = r.enrich;
      return `${base},${cell(e ? e.verdict : '')},${cell(e && e.score !== null ? e.score : '')},${cell(sourcesText(e))}`;
    }).join('\n');
  }

  function buildJson(iocs, opts = {}) {
    const rows = prepare(iocs);
    return JSON.stringify(rows.map((r) => {
      const out = { value: displayValue(r, opts.defang), type: r.type, category: r.category };
      if (r.enrich) {
        out.verdict = r.enrich.verdict;
        out.score = r.enrich.score;
        out.sources = r.enrich.sources.map((s) => ({ provider: s.provider, name: s.name, status: s.status, verdict: s.verdict }));
      }
      return out;
    }), null, 2);
  }

  function buildMarkdown(iocs, opts = {}) {
    const rows = prepare(iocs);
    return rows.map((r) => {
      const line = `- **${r.type}**: ${displayValue(r, opts.defang)}`;
      const e = r.enrich;
      if (!e) return line;
      const score = e.score !== null ? `, score ${e.score}` : '';
      const src = e.sources.length ? ` (${sourcesText(e)})` : '';
      return `${line} | verdict **${e.verdict}**${score}${src}`;
    }).join('\n');
  }

  function build(format, iocs, opts = {}) {
    const meta = FORMATS[format];
    if (!meta) return null;
    const o = Object.assign({}, opts, { defang: opts.defang === undefined ? DEFAULT_DEFANG[format] : Boolean(opts.defang) });
    let content;
    if (format === 'csv') content = buildCsv(iocs, o);
    else if (format === 'json') content = buildJson(iocs, o);
    else if (format === 'md') content = buildMarkdown(iocs, o);
    else if (format === 'stix') content = JSON.stringify(buildStixBundle(iocs, o), null, 2);
    else content = JSON.stringify(buildMispEvent(iocs, o), null, 2);
    return { content, mime: meta.mime, ext: meta.ext };
  }

  const api = {
    FORMATS, DEFAULT_DEFANG, defangValue, shouldDefang, resolveDefang, iocKind, sourceVerdict,
    summarizeEnrichment, stixString, stixPattern, buildStixBundle, mispAttributeType, buildMispEvent,
    buildCsv, buildJson, buildMarkdown, build,
  };
  if (root) root.SocExport = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
