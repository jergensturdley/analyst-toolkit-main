// Named investigations ("cases"): pure helpers for saving, validating,
// comparing and capping cases. No DOM, no chrome.* calls; popup.js owns the
// storage I/O (key `investigations`) and the UI glue.
//
// Stored shape: { version: 1, cases: [Case, ...] }
// Case: {
//   id, name, createdAt, updatedAt,           // ms timestamps
//   input,                                    // raw pasted text or '' (privacy)
//   inputSaved,                               // true when input was kept
//   iocs: [{ value, type, category }],
//   enrichment: { <value>: { type, verdict, riskScore, sources: [{ provider, displayName, status, fact? }] } },
//     (verdict/riskScore are legacy fields kept for old files; nothing shows them)
//   notes, tags: [string],
//   events: [{ type, at, detail }]            // append-only timeline
// }
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.SocCases = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const STORAGE_KEY = 'investigations';
  const SCHEMA_VERSION = 1;
  const EXPORT_FORMAT = 'soc-toolkit-case';
  const LIMITS = Object.freeze({
    maxCases: 50,
    maxTotalBytes: 2 * 1024 * 1024,
    maxImportBytes: 1024 * 1024,
    maxNameLength: 100,
    maxNotesLength: 4000,
    maxTags: 20,
    maxTagLength: 40,
    maxIocs: 5000,
    maxValueLength: 2048,
    maxInputLength: 200000,
    maxEvents: 200,
    maxSources: 20,
  });
  const EVENT_TYPES = ['created', 'analyzed', 'enriched', 'exported', 'imported', 'renamed', 'updated', 'duplicated'];

  function str(v, max) {
    if (v === null || v === undefined) return '';
    let s = typeof v === 'string' ? v : (typeof v === 'number' || typeof v === 'boolean') ? String(v) : '';
    if (max && s.length > max) s = s.slice(0, max);
    return s;
  }

  function num(v, fallback) {
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? n : fallback;
  }

  function newId(now, rand) {
    const r = typeof rand === 'function' ? rand() : Math.random();
    return 'case-' + Number(now || Date.now()).toString(36) + '-' + Math.floor(r * 1e9).toString(36);
  }

  function byteSize(value) {
    const json = JSON.stringify(value === undefined ? null : value);
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(json).length;
    return unescape(encodeURIComponent(json)).length;
  }

  function normalizeName(name) {
    return str(name, LIMITS.maxNameLength).replace(/\s+/g, ' ').trim();
  }

  function normalizeTags(tags) {
    const list = Array.isArray(tags) ? tags : str(tags, 2000).split(',');
    const out = [];
    for (const t of list) {
      const tag = str(t, LIMITS.maxTagLength).replace(/\s+/g, ' ').trim();
      if (tag && !out.includes(tag)) out.push(tag);
      if (out.length >= LIMITS.maxTags) break;
    }
    return out;
  }

  function normalizeIocs(iocs) {
    const out = [];
    const seen = new Set();
    for (const raw of Array.isArray(iocs) ? iocs : []) {
      if (!raw || typeof raw !== 'object') continue;
      const value = str(raw.value, LIMITS.maxValueLength).trim();
      if (!value) continue;
      const category = str(raw.category, 40).toLowerCase() || 'unknown';
      const key = category + '\u0000' + value;
      if (seen.has(key)) continue;
      seen.add(key);
      const ioc = { type: str(raw.type, 40) || category, value, category };
      // Extraction tags (e.g. cloud-storage) survive a round trip.
      if (Array.isArray(raw.tags)) {
        const tags = raw.tags.map((t) => str(t, 40)).filter(Boolean).slice(0, 10);
        if (tags.length) ioc.tags = tags;
      }
      out.push(ioc);
      if (out.length >= LIMITS.maxIocs) break;
    }
    return out;
  }

  // Attributed per-source facts (features/evidence.js); optional so a case
  // still saves when the module is not loaded.
  const Evidence = (typeof globalThis !== 'undefined' && globalThis.SocEvidence)
    || (typeof require === 'function' ? (() => { try { return require('./evidence.js'); } catch (e) { return null; } })() : null);

  // Compact an enrichment result ({ summary, sources }) to what a case keeps.
  // verdict/riskScore are kept for older case files; the UI shows `fact`.
  // `live` = a fresh agent result (facts are derived from its data); imported
  // or already-summarized entries only keep a `fact` string they carry.
  function summarizeResult(type, result, live) {
    const r = result && typeof result === 'object' ? result : {};
    const summary = r.summary && typeof r.summary === 'object' ? r.summary : r;
    const risk = summary.riskScore;
    const sources = (Array.isArray(r.sources) ? r.sources : [])
      .filter((s) => s && typeof s === 'object')
      .slice(0, LIMITS.maxSources)
      .map((s) => {
        const out = {
          provider: str(s.provider, 60),
          displayName: str(s.displayName, 80),
          status: str(s.status, 30),
        };
        const fact = live && Evidence ? Evidence.sourceFact(s).fact : (typeof s.fact === 'string' ? s.fact : '');
        if (fact) out.fact = str(fact, 120);
        return out;
      });
    return {
      type: str(type, 20),
      verdict: str(summary.verdict, 30) || 'unknown',
      riskScore: risk === null || risk === undefined || risk === '' || !Number.isFinite(Number(risk)) ? null : Number(risk),
      sources,
    };
  }

  // Accepts a Map (value -> { type, result }) like SOCToolkit.enrichmentByIoc
  // or a plain object of already-summarized entries. Keeps only IOCs in the case.
  function summarizeEnrichment(source, iocs) {
    const keep = iocs ? new Set(iocs.map((i) => i.value)) : null;
    const out = {};
    const entries = source instanceof Map ? Array.from(source.entries())
      : (source && typeof source === 'object') ? Object.entries(source) : [];
    for (const [value, stored] of entries) {
      const v = str(value, LIMITS.maxValueLength);
      if (!v || (keep && !keep.has(v)) || !stored || typeof stored !== 'object') continue;
      out[v] = 'result' in stored ? summarizeResult(stored.type, stored.result, true) : summarizeResult(stored.type, stored, false);
    }
    return out;
  }

  // Inverse of summarizeEnrichment, shaped like the popup's enrichmentByIoc
  // values so restored rows render their evidence line.
  function enrichmentToResults(enrichment) {
    const out = new Map();
    for (const [value, e] of Object.entries(enrichment || {})) {
      if (!e || typeof e !== 'object') continue;
      out.set(value, {
        type: e.type,
        result: {
          ioc: value,
          type: e.type,
          summary: { verdict: e.verdict || 'unknown', riskScore: e.riskScore },
          sources: (e.sources || []).map((s) => Object.assign({}, s)),
          fromCase: true,
        },
      });
    }
    return out;
  }

  function normalizeEvents(events, now) {
    const out = [];
    for (const e of Array.isArray(events) ? events : []) {
      if (!e || typeof e !== 'object') continue;
      const type = str(e.type, 20);
      if (!EVENT_TYPES.includes(type)) continue;
      out.push({ type, at: num(e.at, now), detail: str(e.detail, 200) });
    }
    return out.slice(-LIMITS.maxEvents);
  }

  function appendEvent(c, type, now, detail) {
    const events = Array.isArray(c.events) ? c.events.slice() : [];
    events.push({ type: EVENT_TYPES.includes(type) ? type : 'updated', at: num(now, Date.now()), detail: str(detail, 200) });
    return Object.assign({}, c, { events: events.slice(-LIMITS.maxEvents) });
  }

  function iocSummary(iocs) {
    return iocs.length + ' IOC' + (iocs.length === 1 ? '' : 's');
  }

  // Build a case from the current analysis.
  // opts: { name, input, includeInput, iocs, enrichment, notes, tags, now, id }
  function createCase(opts) {
    const o = opts || {};
    const now = num(o.now, Date.now());
    const iocs = normalizeIocs(o.iocs);
    const includeInput = o.includeInput === true;
    const c = {
      id: str(o.id, 80) || newId(now),
      name: normalizeName(o.name) || 'Case ' + new Date(now).toISOString().slice(0, 16).replace('T', ' '),
      createdAt: now,
      updatedAt: now,
      input: includeInput ? str(o.input, LIMITS.maxInputLength) : '',
      inputSaved: includeInput && !!str(o.input),
      iocs,
      enrichment: summarizeEnrichment(o.enrichment, iocs),
      notes: str(o.notes, LIMITS.maxNotesLength),
      tags: normalizeTags(o.tags),
      events: [],
    };
    return appendEvent(c, 'created', now, iocSummary(iocs));
  }

  // Overwrite a case's analysis with a fresh snapshot, keeping id/createdAt/events.
  function updateCase(existing, opts) {
    const o = opts || {};
    const now = num(o.now, Date.now());
    const fresh = createCase(Object.assign({}, o, { id: existing.id, now }));
    const updated = Object.assign({}, fresh, {
      createdAt: existing.createdAt,
      events: Array.isArray(existing.events) ? existing.events.slice() : [],
    });
    const beforeEnriched = Object.keys(existing.enrichment || {}).length;
    const afterEnriched = Object.keys(updated.enrichment).length;
    let out = appendEvent(updated, 'updated', now, iocSummary(updated.iocs));
    if (afterEnriched > beforeEnriched) out = appendEvent(out, 'enriched', now, (afterEnriched - beforeEnriched) + ' new enrichment result(s)');
    return out;
  }

  // Coerce untrusted data into a valid case. Returns null if unusable.
  function normalizeCase(raw, opts) {
    const o = opts || {};
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const now = num(o.now, Date.now());
    const iocs = normalizeIocs(raw.iocs);
    const input = str(raw.input, LIMITS.maxInputLength);
    const name = normalizeName(raw.name);
    if (!name && !iocs.length && !input) return null;
    const createdAt = num(raw.createdAt, now);
    return {
      id: (o.newId ? '' : str(raw.id, 80)) || newId(now),
      name: name || 'Imported case',
      createdAt,
      updatedAt: Math.max(num(raw.updatedAt, createdAt), createdAt),
      input,
      inputSaved: !!input,
      iocs,
      enrichment: summarizeEnrichment(raw.enrichment && typeof raw.enrichment === 'object' && !Array.isArray(raw.enrichment) ? raw.enrichment : {}, iocs),
      notes: str(raw.notes, LIMITS.maxNotesLength),
      tags: normalizeTags(raw.tags),
      events: normalizeEvents(raw.events, now),
    };
  }

  function normalizeStore(raw) {
    const list = raw && typeof raw === 'object' && Array.isArray(raw.cases) ? raw.cases : Array.isArray(raw) ? raw : [];
    const out = [];
    const ids = new Set();
    for (const c of list) {
      const n = normalizeCase(c);
      if (!n || ids.has(n.id)) continue;
      ids.add(n.id);
      out.push(n);
    }
    return out;
  }

  function toStore(cases) {
    return { version: SCHEMA_VERSION, cases };
  }

  // Returns null when the list fits, or a user-facing message.
  function checkCaps(cases) {
    if (cases.length > LIMITS.maxCases) {
      return `Case limit reached (${LIMITS.maxCases}). Delete or export old cases first.`;
    }
    const bytes = byteSize(toStore(cases));
    if (bytes > LIMITS.maxTotalBytes) {
      const mb = (LIMITS.maxTotalBytes / 1048576).toFixed(0);
      return `Case storage is full (${(bytes / 1048576).toFixed(2)} MB of ${mb} MB). Delete cases or save without pasted input.`;
    }
    return null;
  }

  function sortCases(cases) {
    return cases.slice().sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  }

  // Insert or replace by id. { ok, cases, error }
  function upsert(cases, c) {
    const list = (cases || []).filter((x) => x.id !== c.id);
    list.push(c);
    const error = checkCaps(list);
    if (error) return { ok: false, cases, error };
    return { ok: true, cases: sortCases(list), error: null };
  }

  function findCase(cases, id) {
    return (cases || []).find((c) => c.id === id) || null;
  }

  function remove(cases, id) {
    const removed = findCase(cases, id);
    const index = (cases || []).findIndex((c) => c.id === id);
    return { cases: (cases || []).filter((c) => c.id !== id), removed, index };
  }

  // Put a removed case back (undo); fails only if caps were hit meanwhile.
  function restore(cases, c) {
    if (findCase(cases, c.id)) return { ok: true, cases, error: null };
    return upsert(cases, c);
  }

  function rename(cases, id, name, now) {
    const c = findCase(cases, id);
    const clean = normalizeName(name);
    if (!c) return { ok: false, cases, error: 'Case not found' };
    if (!clean) return { ok: false, cases, error: 'Case name cannot be empty' };
    const t = num(now, Date.now());
    const next = appendEvent(Object.assign({}, c, { name: clean, updatedAt: t }), 'renamed', t, clean);
    return upsert(cases, next);
  }

  function uniqueName(cases, base) {
    const names = new Set((cases || []).map((c) => c.name));
    let name = normalizeName(base);
    if (!names.has(name)) return name;
    for (let i = 2; i < 1000; i++) {
      const candidate = normalizeName(`${base} (${i})`);
      if (!names.has(candidate)) return candidate;
    }
    return name;
  }

  function duplicate(cases, id, now) {
    const c = findCase(cases, id);
    if (!c) return { ok: false, cases, error: 'Case not found', copy: null };
    const t = num(now, Date.now());
    const copy = JSON.parse(JSON.stringify(c));
    copy.id = newId(t);
    copy.name = uniqueName(cases, c.name + ' copy');
    copy.createdAt = t;
    copy.updatedAt = t;
    copy.events = [];
    const withEvent = appendEvent(copy, 'duplicated', t, 'from ' + c.name);
    const res = upsert(cases, withEvent);
    return Object.assign(res, { copy: res.ok ? withEvent : null });
  }

  function touch(cases, id, type, now, detail) {
    const c = findCase(cases, id);
    if (!c) return { ok: false, cases, error: 'Case not found' };
    const t = num(now, Date.now());
    return upsert(cases, appendEvent(Object.assign({}, c, { updatedAt: t }), type, t, detail));
  }

  // --- Export / import ---

  function exportCase(c, now) {
    return JSON.stringify({ format: EXPORT_FORMAT, version: SCHEMA_VERSION, exportedAt: num(now, Date.now()), case: c }, null, 2);
  }

  function exportFilename(c) {
    const slug = str(c && c.name).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'case';
    return `case-${slug}-${new Date().toISOString().slice(0, 10)}.json`;
  }

  // Parse untrusted import text. Accepts the export envelope or a bare case.
  // Returns { ok, case, error }. The imported case gets a fresh id so it
  // never overwrites an existing one.
  function parseImport(text, opts) {
    const o = opts || {};
    if (typeof text !== 'string' || !text.trim()) return { ok: false, case: null, error: 'File is empty' };
    if (byteSize(text) > LIMITS.maxImportBytes) {
      return { ok: false, case: null, error: `File is too large (max ${Math.round(LIMITS.maxImportBytes / 1024)} KB)` };
    }
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (e) {
      return { ok: false, case: null, error: 'File is not valid JSON' };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, case: null, error: 'File is not a case export' };
    }
    if (parsed.format !== undefined && parsed.format !== EXPORT_FORMAT) {
      return { ok: false, case: null, error: 'Unknown file format' };
    }
    const raw = parsed.format === EXPORT_FORMAT ? parsed.case : parsed;
    const c = normalizeCase(raw, { now: o.now, newId: true });
    if (!c) return { ok: false, case: null, error: 'File has no case name, IOCs or input' };
    const now = num(o.now, Date.now());
    const named = Object.assign({}, c, { name: uniqueName(o.existing || [], c.name) });
    return { ok: true, case: appendEvent(named, 'imported', now, iocSummary(c.iocs)), error: null };
  }

  // --- Compare ---

  const CASE_INSENSITIVE = new Set(['domain', 'email', 'hash', 'ip', 'mac', 'cve', 'mitre', 'host', 'onion', 'fingerprint']);

  function compareKey(ioc) {
    const v = String(ioc.value || '').trim();
    return CASE_INSENSITIVE.has(ioc.category) ? v.toLowerCase() : v;
  }

  function compare(a, b) {
    const mapA = new Map();
    const mapB = new Map();
    for (const i of (a && a.iocs) || []) if (!mapA.has(compareKey(i))) mapA.set(compareKey(i), i);
    for (const i of (b && b.iocs) || []) if (!mapB.has(compareKey(i))) mapB.set(compareKey(i), i);
    const shared = [];
    const onlyA = [];
    const onlyB = [];
    for (const [k, i] of mapA) (mapB.has(k) ? shared : onlyA).push(i);
    for (const [k, i] of mapB) if (!mapA.has(k)) onlyB.push(i);
    return { shared, onlyA, onlyB };
  }

  function formatComparison(result, nameA, nameB) {
    const section = (title, list) => `## ${title} (${list.length})\n` + (list.length ? list.map((i) => i.value).join('\n') : '(none)');
    return [
      `# Case comparison: ${nameA} vs ${nameB}`,
      section('Shared', result.shared),
      section(`Only in ${nameA}`, result.onlyA),
      section(`Only in ${nameB}`, result.onlyB),
    ].join('\n\n') + '\n';
  }

  return {
    STORAGE_KEY,
    SCHEMA_VERSION,
    EXPORT_FORMAT,
    LIMITS,
    EVENT_TYPES,
    byteSize,
    newId,
    normalizeName,
    normalizeTags,
    normalizeIocs,
    summarizeEnrichment,
    enrichmentToResults,
    createCase,
    updateCase,
    normalizeCase,
    normalizeStore,
    toStore,
    checkCaps,
    sortCases,
    upsert,
    findCase,
    remove,
    restore,
    rename,
    duplicate,
    touch,
    appendEvent,
    exportCase,
    exportFilename,
    parseImport,
    compare,
    formatComparison,
  };
});
