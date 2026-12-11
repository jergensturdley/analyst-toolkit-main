// Attributed enrichment evidence (SocEvidence).
//
// Plain script: popup.html loads it before export_formats.js and
// investigations.js; tests and the other feature modules require() it.
// Pure logic only, no DOM.
//
// The toolkit does not rate an indicator. Input comes from alerts a security
// tool already raised, so the analyst gets what each provider reported, in
// that provider's own terms ("VT 12/70", "AbuseIPDB 85%", "URLhaus: listed"),
// and decides. A source with nothing to say reads "no data".
(function (root) {
  'use strict';

  // Short names used in the compact one-line summary.
  const SHORT = {
    virustotal: 'VT', abuseipdb: 'AbuseIPDB', urlhaus: 'URLhaus', urlscan: 'urlscan',
    phishtank: 'PhishTank', malwarebazaar: 'MalwareBazaar', ipaddressto: 'IPAddress.to',
    scamalytics: 'Scamalytics', ipinfo: 'ipinfo', crtsh: 'crt.sh', rdap: 'RDAP', dns: 'DNS',
  };

  function num(v) {
    const n = Number(v);
    return v !== null && v !== undefined && v !== '' && typeof v !== 'boolean' && Number.isFinite(n) ? n : null;
  }

  function isTrue(v) { return v === true || v === 'true'; }

  function shortName(s) {
    const p = String((s && s.provider) || '').toLowerCase();
    return SHORT[p] || String((s && (s.displayName || s.provider)) || 'Source');
  }

  // VirusTotal: engine counts from last_analysis_stats (IP/hash/domain) or the
  // flat URL shape. Returns "12/70" or null.
  function vtRatio(d) {
    const st = d && d.last_analysis_stats && typeof d.last_analysis_stats === 'object' ? d.last_analysis_stats : null;
    if (st) {
      const total = Object.values(st).reduce((a, v) => a + (num(v) || 0), 0);
      return total > 0 ? `${num(st.malicious) || 0}/${total}` : null;
    }
    if (d && num(d.malicious) !== null) {
      const total = ['malicious', 'suspicious', 'harmless', 'undetected'].reduce((a, k) => a + (num(d[k]) || 0), 0);
      return total > 0 ? `${num(d.malicious)}/${total}` : null;
    }
    if (d && typeof d.detectionRatio === 'string' && /^\d+\/\d+$/.test(d.detectionRatio)) return d.detectionRatio;
    return null;
  }

  // The provider's own facts, without the provider name. '' when the
  // payload carries nothing this function knows how to state.
  function providerFact(provider, d) {
    switch (provider) {
      case 'virustotal': {
        const r = vtRatio(d);
        return r ? `${r} engines flagged` : '';
      }
      case 'abuseipdb': {
        const score = num(d.abuseConfidenceScore);
        if (score === null) return '';
        const reports = num(d.totalReports);
        return `${score}% abuse confidence${reports !== null ? `, ${reports} report${reports === 1 ? '' : 's'}` : ''}`;
      }
      case 'urlhaus':
        if (d.threat || d.queryStatus === 'ok') {
          const extra = [d.threat, d.urlStatus].filter(Boolean).join(', ');
          return `listed${extra ? ` (${extra})` : ''}`;
        }
        return d.queryStatus === 'not_found' ? 'not listed' : '';
      case 'urlscan': {
        // urlscan's own overall verdict: a malicious flag plus a score.
        if (d.verdict === 'malicious') return 'malicious verdict';
        const score = num(d.score);
        if (d.verdict && d.verdict !== 'unknown' && score !== null) return `score ${score}`;
        return d.verdict || d.scanLink || d.domain ? 'scan found' : '';
      }
      case 'phishtank':
        if (isTrue(d.verified)) return 'verified phish';
        if (isTrue(d.inDatabase)) return 'listed, unverified';
        return 'not listed';
      case 'malwarebazaar':
        if (d.signature) return `sample known (${d.signature})`;
        return d.file_type || d.first_seen ? 'sample known' : '';
      case 'scamalytics': {
        const score = num(d.score);
        const parts = [];
        if (score !== null) parts.push(`${score}/100${d.risk ? ` (${d.risk})` : ''}`);
        if (isTrue(d.blacklisted)) parts.push('blacklisted');
        if (isTrue(d.is_vpn)) parts.push('vpn');
        if (isTrue(d.is_datacenter)) parts.push('datacenter');
        return parts.join(', ');
      }
      case 'ipaddressto': {
        const parts = [];
        const fs = num(d.fraud_score);
        if (fs !== null) parts.push(`fraud score ${fs}`);
        ['vpn', 'proxy', 'tor', 'hosting'].forEach((k) => { if (isTrue(d[`is_${k}`])) parts.push(k); });
        if (!parts.length && (d.as_org || d.isp)) parts.push(d.as_org || d.isp);
        return parts.join(', ');
      }
      case 'ipinfo':
        return [d.org, d.country].filter(Boolean).join(', ');
      case 'crtsh': {
        const n = Array.isArray(d.subdomains) ? d.subdomains.length : null;
        return n === null ? '' : `${n} name${n === 1 ? '' : 's'} in certificates`;
      }
      case 'rdap':
        if (num(d.ageDays) !== null) return `registered ${num(d.ageDays)} days ago`;
        return d.registered ? `registered ${String(d.registered).slice(0, 10)}` : '';
      case 'dns': {
        const n = (Array.isArray(d.a) ? d.a.length : 0) + (Array.isArray(d.aaaa) ? d.aaaa.length : 0);
        if (d.nxdomain) return 'NXDOMAIN';
        return `${n} address${n === 1 ? '' : 'es'}`;
      }
      default:
        return '';
    }
  }

  // One source -> { provider, name, short, status, fact, text }.
  // `fact` is the provider's statement ("12/70 engines flagged", "no data");
  // `text` is the compact attributed form for one-line summaries ("VT 12/70").
  function sourceFact(s) {
    const provider = String((s && s.provider) || 'unknown').toLowerCase();
    const name = String((s && (s.displayName || s.provider)) || 'Unknown');
    const short = shortName(s);
    const status = String((s && s.status) || 'error');
    let fact = '';
    if (s && typeof s.fact === 'string' && s.fact && !s.data) {
      fact = s.fact; // restored from a saved case: the fact is all that was kept
    } else if (status === 'success' || status === 'no_data') {
      fact = s && s.data && typeof s.data === 'object' ? providerFact(provider, s.data) : '';
      if (!fact && status === 'no_data' && provider === 'urlhaus') fact = 'not listed';
      if (!fact && status === 'no_data' && provider === 'malwarebazaar') fact = 'not found';
      if (!fact) fact = 'no data';
    } else {
      const code = String((s && s.errorCode) || '');
      fact = code === 'API_KEY_MISSING' ? 'no API key' : code === 'RATE_LIMITED' ? 'rate limited' : 'lookup failed';
    }
    return { provider, name, short, status, fact, text: compact(provider, short, fact) };
  }

  // "VT 12/70", "AbuseIPDB 85%", "URLhaus: listed", "urlscan: no data".
  function compact(provider, short, fact) {
    if (provider === 'virustotal') {
      const m = /^(\d+\/\d+) engines flagged$/.exec(fact);
      if (m) return `${short} ${m[1]}`;
    }
    if (provider === 'abuseipdb') {
      const m = /^(\d+(?:\.\d+)?)% abuse confidence/.exec(fact);
      if (m) return `${short} ${m[1]}%`;
    }
    if (provider === 'scamalytics') {
      const m = /^(\d+\/100(?: \([^)]*\))?)/.exec(fact);
      if (m) return `${short} ${m[1]}`;
    }
    // Short forms for the one-line summary; the full fact keeps the detail.
    if (provider === 'urlhaus' && fact.startsWith('listed')) return `${short}: listed`;
    if (provider === 'malwarebazaar') {
      const m = /^sample known \((.+)\)$/.exec(fact);
      if (m) return `${short}: ${m[1]}`;
    }
    if (provider === 'rdap') {
      const m = /^registered (\d+) days ago$/.exec(fact);
      if (m) return `${short}: ${m[1]} days old`;
    }
    if (provider === 'crtsh') {
      const m = /^(\d+ names?) in certificates$/.exec(fact);
      if (m) return `${short}: ${m[1]}`;
    }
    return `${short}: ${fact}`;
  }

  function factsFor(result) {
    const sources = result && Array.isArray(result.sources) ? result.sources : [];
    return sources.filter((s) => s && typeof s === 'object').map(sourceFact);
  }

  // Sources that answered come first, then "no data", then failures, so a
  // short line leads with what providers actually said.
  const STATUS_RANK = { success: 0, no_data: 1 };
  function ordered(facts) {
    return facts
      .map((f, i) => ({ f, i, r: f.fact === 'no data' ? 1 : (STATUS_RANK[f.status] ?? 2) }))
      .sort((a, b) => a.r - b.r || a.i - b.i)
      .map((x) => x.f);
  }

  // Compact one-line summary: "VT 12/70 · AbuseIPDB 85% · URLhaus: listed".
  function factsLine(result, opts) {
    const o = opts || {};
    const facts = ordered(factsFor(result)).filter((f) => o.includeFailures || f.status === 'success' || f.status === 'no_data');
    if (!facts.length) return o.empty === undefined ? 'no data' : o.empty;
    const max = o.max || facts.length;
    const shown = facts.slice(0, max).map((f) => f.text);
    if (facts.length > max) shown.push(`+${facts.length - max}`);
    return shown.join(o.sep || ' · ');
  }

  const api = { SHORT, sourceFact, factsFor, factsLine, vtRatio };

  if (root) root.SocEvidence = api;
  if (typeof module === 'object' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
