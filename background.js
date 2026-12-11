"use strict";

// Helper function for UTF-8 to Base64 encoding
function utf8ToBase64(text) {
  const utf8Bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < utf8Bytes.length; i++) {
    binary += String.fromCharCode(utf8Bytes[i]);
  }
  return btoa(binary);
}

// VirusTotal URL-report identifier: unpadded base64url of the URL. VT
// canonicalizes server-side, so this resolves for any URL. Mirrors popup.js
// vtUrlId. The generic /gui/search/<url> route 404s on encoded slashes.
function vtUrlId(url) {
  return utf8ToBase64(url).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// Global variables
let socSettings = {
  autoAnalyze: true,
  contextMenu: true,
  installedDate: new Date().toISOString()
};
let pendingAnalysis = null;
// Only geometry is persisted — an "isOpen" flag used to live here and drove an
// auto-restore on browser launch; see the note at the onInstalled handler.
let floatingWindowState = {
  width: 850,
  height: 700,
  left: 100,
  top: 100
};

// --- Enrichment infrastructure (docs/ENRICHMENT.md alignment) ---
const CACHE_TTL = {
  ip: 24 * 60 * 60 * 1000,
  domain: 7 * 24 * 60 * 60 * 1000,
  hash: 7 * 24 * 60 * 60 * 1000,
  url: 6 * 60 * 60 * 1000,
  email: 7 * 24 * 60 * 60 * 1000,
  certificate: 30 * 24 * 60 * 60 * 1000
};

const RATE_LIMITS = {
  abuseipdb: { requests: 1000, window: 24 * 60 * 60 * 1000, backoff: 5 * 60 * 1000 },
  ipinfo: { requests: 50000, window: 24 * 60 * 60 * 1000, backoff: 60 * 1000 },
  virustotal: { requests: 4, window: 60 * 1000, backoff: 15 * 60 * 1000 },
  urlscan: { requests: 100, window: 24 * 60 * 60 * 1000, backoff: 60 * 1000 },
  urlhaus: { requests: 500, window: 24 * 60 * 60 * 1000, backoff: 60 * 1000 },
  phishtank: { requests: 500, window: 24 * 60 * 60 * 1000, backoff: 60 * 1000 },
  ipaddressto: { requests: 500, window: 24 * 60 * 60 * 1000, backoff: 60 * 1000 },
  // Free tier is 5,000 credits per calendar month; approximated as a 30-day window
  scamalytics: { requests: 5000, window: 30 * 24 * 60 * 60 * 1000, backoff: 60 * 1000 },
  // abuse.ch publishes no hard number; stay well under its fair-use guidance.
  malwarebazaar: { requests: 1000, window: 24 * 60 * 60 * 1000, backoff: 60 * 1000 },
  // crt.sh is a shared community service that throttles aggressively.
  crtsh: { requests: 60, window: 60 * 60 * 1000, backoff: 5 * 60 * 1000 },
  // rdap.org (Cloudflare) allows 10 requests per 10 s per client.
  rdap: { requests: 10, window: 10 * 1000, backoff: 60 * 1000 },
  // DoH (Cloudflare, Google fallback): 5 queries per domain.
  dns: { requests: 1000, window: 60 * 60 * 1000, backoff: 60 * 1000 }
};

const MAX_RATE_LIMIT_PROVIDERS = 1000;
const RATE_LIMIT_STORAGE_KEY = 'rateLimitLog';

// chrome.storage.session survives worker restarts but not browser restarts and
// is never written to disk. Firefox builds without it fall back to local.
function sessionStorageArea() {
  return (chrome.storage && chrome.storage.session) || chrome.storage.local;
}

// Callback-style set that surfaces chrome.runtime.lastError (quota, etc.)
// instead of silently dropping the write. Resolves true on success.
function storageSet(area, items) {
  return new Promise((resolve) => {
    try {
      area.set(items, () => {
        const err = chrome.runtime && chrome.runtime.lastError;
        if (err) {
          console.warn('SOC Toolkit: storage write failed:', err.message || err);
          resolve(false);
          return;
        }
        resolve(true);
      });
    } catch (err) {
      console.warn('SOC Toolkit: storage write threw:', err && err.message ? err.message : err);
      resolve(false);
    }
  });
}

class RateLimiter {
  constructor() {
    this.requestLog = new Map();
    this._loadPromise = null;
    this._persistScheduled = false;
  }

  _cleanupRequestLog() {
    const maxProviders = MAX_RATE_LIMIT_PROVIDERS;
    if (this.requestLog.size <= maxProviders) {
      return;
    }
    // Convert keys to array to avoid iterator exhaustion issues
    const keysArray = Array.from(this.requestLog.keys());
    let index = 0;
    while (this.requestLog.size > maxProviders && index < keysArray.length) {
      this.requestLog.delete(keysArray[index]);
      index++;
    }
  }

  // Lazily merge the persisted log into memory once per worker lifetime, so a
  // service-worker restart does not hand out a fresh budget.
  ensureLoaded() {
    if (!this._loadPromise) {
      this._loadPromise = new Promise((resolve) => {
        try {
          sessionStorageArea().get([RATE_LIMIT_STORAGE_KEY], (res) => {
            const stored = (res && res[RATE_LIMIT_STORAGE_KEY]) || {};
            for (const [provider, list] of Object.entries(stored)) {
              if (!Array.isArray(list)) continue;
              const merged = (this.requestLog.get(provider) || []).concat(list.filter((n) => typeof n === 'number'));
              merged.sort((a, b) => a - b);
              this.requestLog.set(provider, merged);
            }
            resolve();
          });
        } catch (err) {
          resolve();
        }
      });
    }
    return this._loadPromise;
  }

  _schedulePersist() {
    if (this._persistScheduled) return;
    this._persistScheduled = true;
    Promise.resolve().then(() => {
      this._persistScheduled = false;
      const now = Date.now();
      const out = {};
      for (const [provider, list] of this.requestLog.entries()) {
        const limit = RATE_LIMITS[provider];
        const recent = limit ? list.filter((ts) => now - ts < limit.window) : list;
        if (recent.length) out[provider] = recent;
      }
      return storageSet(sessionStorageArea(), { [RATE_LIMIT_STORAGE_KEY]: out });
    });
  }

  canMakeRequest(provider, count = 1) {
    const limit = RATE_LIMITS[provider];
    if (!limit) return true;
    const now = Date.now();
    const existing = this.requestLog.get(provider) || [];
    const recent = existing.filter((ts) => now - ts < limit.window);
    if (recent.length > 0) {
      this.requestLog.set(provider, recent);
    } else {
      this.requestLog.delete(provider);
    }
    this._cleanupRequestLog();
    return recent.length + count <= limit.requests;
  }

  recordRequest(provider, count = 1) {
    const existing = this.requestLog.get(provider) || [];
    const now = Date.now();
    for (let i = 0; i < count; i++) existing.push(now);
    this.requestLog.set(provider, existing);
    this._cleanupRequestLog();
    this._schedulePersist();
  }

  // Check and reserve `count` slots with no await between the check and the
  // record, so concurrent callers always see each other's reservations.
  // count = number of real HTTP calls the caller is about to make.
  async acquire(provider, count = 1) {
    await this.ensureLoaded();
    if (!this.canMakeRequest(provider, count)) return false;
    this.recordRequest(provider, count);
    return true;
  }

  timeUntilAvailable(provider) {
    const limit = RATE_LIMITS[provider];
    if (!limit) return 0;
    const existing = this.requestLog.get(provider) || [];
    if (!existing.length) return 0;
    const oldest = Math.min(...existing);
    return Math.max(0, oldest + limit.window - Date.now());
  }
}
const rateLimiter = new RateLimiter();

// Concrete HTTP status → standardized errorCode. Thrown (network) fetch errors
// go through errorCodeFor below.
function httpErrorCode(status) {
  if (status === 401 || status === 403) return 'API_KEY_INVALID';
  if (status === 429) return 'RATE_LIMIT_EXCEEDED';
  if (status === 404) return 'NO_DATA';
  return 'UNKNOWN_ERROR';
}

// Classify anything a provider fetch can throw: fetchWithBackoff HTTP errors
// (carry .status), our timeout (code TIMEOUT), resp.json() failures
// (SyntaxError) and plain network failures.
function errorCodeFor(err) {
  if (!err) return 'UNKNOWN_ERROR';
  if (err.code === 'TIMEOUT') return 'TIMEOUT';
  if (err.status) return httpErrorCode(err.status);
  if (err.code === 'PARSE_ERROR' || err.name === 'SyntaxError') return 'PARSE_ERROR';
  return 'NETWORK_ERROR';
}

// Error-shaped source result. A 404 (NO_DATA) means "provider has nothing",
// which is not an error state.
function sourceError(provider, displayName, err, extra = {}) {
  const errorCode = typeof err === 'string' ? err : errorCodeFor(err);
  const errorMessage = typeof err === 'string' ? (extra.errorMessage || err) : (err && err.message) || String(err);
  return {
    provider,
    displayName,
    status: errorCode === 'NO_DATA' ? 'no_data' : 'error',
    data: null,
    nodes: [],
    edges: [],
    ...extra,
    errorCode,
    errorMessage
  };
}

function rateLimitedSource(provider, displayName, extra = {}) {
  return {
    provider,
    displayName,
    status: 'error',
    data: null,
    nodes: [],
    edges: [],
    ...extra,
    errorCode: 'RATE_LIMIT_EXCEEDED',
    errorMessage: `Try again in ${Math.ceil(rateLimiter.timeUntilAvailable(provider) / 1000)}s`
  };
}

const FETCH_TIMEOUT_MS = 15000;
const MAX_RETRY_AFTER_MS = 60000;
const MAX_BACKOFF_MS = 30000;

// Retry-After is either delta-seconds or an HTTP-date. Returns ms, capped,
// or NaN when absent/unparseable.
function parseRetryAfter(value, now = Date.now()) {
  if (value === null || value === undefined || value === '') return NaN;
  const str = String(value).trim();
  let ms;
  if (/^\d+(\.\d+)?$/.test(str)) {
    ms = Number(str) * 1000;
  } else {
    const date = Date.parse(str);
    if (!Number.isFinite(date)) return NaN;
    ms = date - now;
  }
  return Math.min(Math.max(0, ms), MAX_RETRY_AFTER_MS);
}

// One fetch with a hard deadline. A timeout rejects with code TIMEOUT and
// aborts the underlying request when AbortController is available.
function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  const opts = controller && !options.signal ? { ...options, signal: controller.signal } : options;
  let timer = null;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      if (controller) {
        try { controller.abort(); } catch (e) { /* ignore */ }
      }
      const err = new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s`);
      err.code = 'TIMEOUT';
      reject(err);
    }, timeoutMs);
  });
  return Promise.race([fetch(url, opts), timeout]).finally(() => clearTimeout(timer));
}

// Retries only what can succeed on retry: network errors, 429 and 5xx. Other
// HTTP statuses (400/401/403/404...) are rethrown at once with `.status`.
// Timeouts are not retried (a dead provider would otherwise stall 45s+).
async function fetchWithBackoff(url, options = {}, maxRetries = 3, timeoutMs = FETCH_TIMEOUT_MS) {
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  for (let attempt = 0; attempt < maxRetries; attempt++) {
    const lastAttempt = attempt === maxRetries - 1;
    const backoff = Math.min(1000 * 2 ** attempt, MAX_BACKOFF_MS);
    let resp;
    try {
      resp = await fetchWithTimeout(url, options, timeoutMs);
    } catch (err) {
      if (err && err.code === 'TIMEOUT') throw err;
      if (lastAttempt) throw err;
      await sleep(backoff);
      continue;
    }
    if (resp.ok) return resp;
    const retryable = resp.status === 429 || resp.status >= 500;
    if (!retryable || lastAttempt) {
      const httpErr = new Error(`HTTP ${resp.status}${resp.statusText ? `: ${resp.statusText}` : ''}`);
      httpErr.status = resp.status;
      throw httpErr;
    }
    const retryAfter = parseRetryAfter(resp.headers && resp.headers.get ? resp.headers.get('Retry-After') : null);
    await sleep(Number.isFinite(retryAfter) ? retryAfter : backoff);
  }
  // Only reachable with maxRetries < 1.
  const exhausted = new Error('fetchWithBackoff: no attempts made');
  exhausted.status = 0;
  throw exhausted;
}

// Aggregates whose sources include an error are cached only briefly (BG-1): a
// rate-limit, timeout, network blip or missing key must not pin a degraded
// result for the full TTL. Aggregates with no successful source are never
// cached at all.
const PARTIAL_CACHE_TTL_MS = 10 * 60 * 1000;

function agentCacheTtlFor(result, iocType) {
  if (!result || result.status !== 'success') return 0;
  const sources = Array.isArray(result.sources) ? result.sources : [];
  const degraded = sources.some((s) => s && s.status === 'error');
  return degraded ? PARTIAL_CACHE_TTL_MS : (CACHE_TTL[iocType] || 0);
}

async function getCachedAgentResult(agentId, iocType, ioc) {
  // v2 prefix: invalidates caches written before provider changes (e.g. the
  // GreyNoise removal) so stale sources/cards are never re-served.
  const cacheKey = `agent2_${agentId}_${iocType}_${ioc}`;
  const stored = await new Promise((resolve) => chrome.storage.local.get([cacheKey], resolve));
  const cached = stored[cacheKey];
  if (!cached) return null;
  const ttl = cachedEntryTtl(cached, iocType);
  if (ttl && Date.now() - (cached.timestamp || 0) > ttl) {
    await new Promise((resolve) => chrome.storage.local.remove([cacheKey], resolve));
    return null;
  }
  const clone = typeof structuredClone === 'function'
    ? structuredClone(cached)
    : JSON.parse(JSON.stringify(cached));
  clone.cached = true;
  return clone;
}

function cachedEntryTtl(entry, iocType) {
  if (entry && entry.cacheTtlMs) return entry.cacheTtlMs;
  if (entry && entry.metadata && entry.metadata.ttlSeconds) return entry.metadata.ttlSeconds * 1000;
  return CACHE_TTL[iocType] || 0;
}

// ENRICHMENT.md cap: keep only the newest maxEntries agent2_ cache entries.
function agentCacheKeysToPrune(allStorageData, maxEntries = 1000) {
  const entries = Object.entries(allStorageData || {})
    .filter(([key]) => key.startsWith('agent2_'))
    .map(([key, val]) => ({ key, timestamp: (val && val.timestamp) || 0 }));
  if (entries.length <= maxEntries) return [];
  entries.sort((a, b) => b.timestamp - a.timestamp);
  return entries.slice(maxEntries).map((e) => e.key);
}

// Storage budget for every enrichment cache (agent2_, pdns_cache_,
// asn_cache_). chrome.storage.local is capped at 10 MB, shared with snippets
// and settings, so caches get under half of it.
const CACHE_LIMITS = {
  maxAgentEntries: 1000,
  maxLookupEntries: 500,           // per prefix: pdns_cache_ and asn_cache_
  maxBytes: 4 * 1024 * 1024,       // approx: JSON length of key + value
  lookupTtlMs: 24 * 60 * 60 * 1000 // pdns_cache_ / asn_cache_ freshness
};
// Prune at most this often (or every N writes) instead of get(null) per write.
const CACHE_PRUNE_INTERVAL_MS = 5 * 60 * 1000;
const CACHE_PRUNE_EVERY_WRITES = 25;
const cachePruneState = { lastRun: 0, writes: 0, running: null };

function agentEntryIocType(key) {
  // agent2_<agentId>_<iocType>_<ioc>
  const parts = key.split('_');
  return parts.length >= 4 ? parts[2] : null;
}

// Pure planner: which cache keys to drop. Expired entries first, then count
// caps, then the oldest entries until the byte budget fits.
function cacheKeysToPrune(allStorageData, now = Date.now(), limits = CACHE_LIMITS) {
  const remove = new Set();
  const live = [];
  for (const [key, val] of Object.entries(allStorageData || {})) {
    let kind = null;
    if (key.startsWith('agent2_')) kind = 'agent';
    else if (key.startsWith('pdns_cache_')) kind = 'pdns';
    else if (key.startsWith('asn_cache_')) kind = 'asn';
    if (!kind) continue;
    const timestamp = (val && val.timestamp) || 0;
    let ttl;
    if (kind === 'agent') {
      const type = agentEntryIocType(key);
      ttl = (val && val.cacheTtlMs) || (type && CACHE_TTL[type]) || 0;
    } else {
      ttl = limits.lookupTtlMs;
    }
    if (ttl && now - timestamp > ttl) { remove.add(key); continue; }
    let bytes = key.length;
    try { bytes += JSON.stringify(val).length; } catch (e) { bytes += 0; }
    live.push({ key, kind, timestamp, bytes });
  }
  live.sort((a, b) => b.timestamp - a.timestamp); // newest first
  const counts = { agent: 0, pdns: 0, asn: 0 };
  let total = 0;
  for (const e of live) {
    const cap = e.kind === 'agent' ? limits.maxAgentEntries : limits.maxLookupEntries;
    counts[e.kind]++;
    if (counts[e.kind] > cap || total + e.bytes > limits.maxBytes) {
      remove.add(e.key);
      continue;
    }
    total += e.bytes;
  }
  return Array.from(remove);
}

async function pruneEnrichmentCaches(force = false) {
  const now = Date.now();
  const due = force
    || now - cachePruneState.lastRun >= CACHE_PRUNE_INTERVAL_MS
    || cachePruneState.writes >= CACHE_PRUNE_EVERY_WRITES;
  if (!due) return [];
  if (cachePruneState.running) return cachePruneState.running;
  cachePruneState.lastRun = now;
  cachePruneState.writes = 0;
  cachePruneState.running = (async () => {
    try {
      const all = await new Promise((resolve) => chrome.storage.local.get(null, resolve));
      const toPrune = cacheKeysToPrune(all, now);
      if (toPrune.length) {
        await new Promise((resolve) => chrome.storage.local.remove(toPrune, resolve));
      }
      return toPrune;
    } catch (err) {
      console.warn('SOC Toolkit: cache prune failed:', err && err.message ? err.message : err);
      return [];
    } finally {
      cachePruneState.running = null;
    }
  })();
  return cachePruneState.running;
}

// Write one cache entry; on a failed write (quota) prune hard and retry once.
async function setCacheEntry(key, payload) {
  cachePruneState.writes++;
  let ok = await storageSet(chrome.storage.local, { [key]: payload });
  if (!ok) {
    await pruneEnrichmentCaches(true);
    ok = await storageSet(chrome.storage.local, { [key]: payload });
  }
  await pruneEnrichmentCaches(false);
  return ok;
}

async function setCachedAgentResult(agentId, iocType, ioc, result, ttlMs) {
  const cacheKey = `agent2_${agentId}_${iocType}_${ioc}`;
  const payload = { ...result, timestamp: result.timestamp || Date.now() };
  if (ttlMs) payload.cacheTtlMs = ttlMs;
  return setCacheEntry(cacheKey, payload);
}

// Cache an aggregate per the BG-1 rule (see agentCacheTtlFor).
async function cacheAgentResult(agentId, iocType, ioc, result) {
  const ttl = agentCacheTtlFor(result, iocType);
  if (!ttl) return false;
  const full = CACHE_TTL[iocType] || 0;
  return setCachedAgentResult(agentId, iocType, ioc, result, ttl === full ? undefined : ttl);
}

// Adding or changing an API key must not wait out short-TTL partial results
// that were cached while the key was missing.
const API_KEY_STORAGE_KEYS = ['virustotalApiKey', 'ipinfoApiKey', 'abuseipdbApiKey', 'urlscanApiKey', 'scamalyticsApiKey', 'scamalyticsUsername', 'abusechApiKey'];
if (chrome.storage && chrome.storage.onChanged && chrome.storage.onChanged.addListener) {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'local' || !changes) return;
    if (!API_KEY_STORAGE_KEYS.some((k) => k in changes)) return;
    chrome.storage.local.get(null, (all) => {
      const stale = Object.entries(all || {})
        .filter(([key, val]) => key.startsWith('agent2_') && val && val.cacheTtlMs)
        .map(([key]) => key);
      if (stale.length) chrome.storage.local.remove(stale);
    });
  });
}

// --- IP parsing (BG-10) ---
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;

function parseIPv4(ip) {
  if (typeof ip !== 'string' || !IPV4_RE.test(ip)) return null;
  return ip.split('.').map(Number);
}

// Strict RFC 4291 text parser. Returns { groups: [8 x uint16], zone, v4tail }
// or null. Accepts an optional %zone id; rejects brackets, ports, paths and
// anything else URL parsing would have tolerated.
function parseIPv6(input) {
  if (typeof input !== 'string' || input.length > 100) return null;
  let addr = input;
  let zone = null;
  const pct = addr.indexOf('%');
  if (pct !== -1) {
    zone = addr.slice(pct + 1);
    addr = addr.slice(0, pct);
    if (!/^[A-Za-z0-9._~-]+$/.test(zone)) return null;
  }
  if (!/^[0-9A-Fa-f:.]+$/.test(addr) || !addr.includes(':')) return null;
  const dbl = addr.split('::');
  if (dbl.length > 2) return null;
  const parseSide = (side) => {
    if (side === '') return [];
    const parts = side.split(':');
    const out = [];
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (i === parts.length - 1 && part.includes('.')) {
        const v4 = parseIPv4(part);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
        out.v4tail = true;
        continue;
      }
      if (!/^[0-9A-Fa-f]{1,4}$/.test(part)) return null;
      out.push(parseInt(part, 16));
    }
    return out;
  };
  const head = parseSide(dbl[0]);
  const tail = dbl.length === 2 ? parseSide(dbl[1]) : [];
  if (!head || !tail) return null;
  // A dotted quad is only allowed as the final element.
  if (head.v4tail && dbl.length === 2) return null;
  let groups;
  if (dbl.length === 2) {
    const fill = 8 - head.length - tail.length;
    if (fill < 1) return null;
    groups = head.concat(new Array(fill).fill(0), tail);
  } else {
    if (head.length !== 8) return null;
    groups = head;
  }
  return { groups, zone, v4tail: !!(head.v4tail || tail.v4tail) };
}

// RFC 5952 canonical text: lowercase, no leading zeros, longest zero run
// (>= 2 groups, first on tie) compressed. IPv4-mapped keeps the dotted tail.
function normalizeIPv6(ip) {
  const parsed = parseIPv6(ip);
  if (!parsed) return null;
  const g = parsed.groups;
  const zoneSuffix = parsed.zone ? `%${parsed.zone}` : '';
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return `::ffff:${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}${zoneSuffix}`;
  }
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestLen < 2) return hex.join(':') + zoneSuffix;
  const left = hex.slice(0, bestStart).join(':');
  const right = hex.slice(bestStart + bestLen).join(':');
  return `${left}::${right}${zoneSuffix}`;
}

function normalizeIP(ip) {
  if (typeof ip !== 'string') return null;
  const trimmed = ip.trim();
  if (parseIPv4(trimmed)) return trimmed;
  return normalizeIPv6(trimmed);
}

function isValidIP(ip) {
  if (typeof ip !== 'string') return false;
  return !!(parseIPv4(ip) || parseIPv6(ip));
}

function dedupeById(items = []) {
  const seen = new Set();
  const out = [];
  for (const item of items) {
    if (!item || !item.id) continue;
    if (seen.has(item.id)) continue;
    seen.add(item.id);
    out.push(item);
  }
  return out;
}

// [network, prefixLength] for every IPv4 block that is never sent to a
// provider: private, loopback, link-local, CGNAT, documentation, benchmark,
// IETF protocol assignments, multicast, reserved and broadcast.
const NON_PUBLIC_IPV4 = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24],
  ['224.0.0.0', 4], ['240.0.0.0', 4]
].map(([net, len]) => {
  const n = parseIPv4(net).reduce((acc, o) => acc * 256 + o, 0);
  const size = 2 ** (32 - len);
  return [n, size];
});

function isNonPublicIPv4(octets) {
  const n = octets.reduce((acc, o) => acc * 256 + o, 0);
  // 240.0.0.0/4 already covers 255.255.255.255 (broadcast).
  return NON_PUBLIC_IPV4.some(([net, size]) => n >= net && n < net + size);
}

function isPrivateIP(ip) {
  const v4 = parseIPv4(ip);
  if (v4) return isNonPublicIPv4(v4);
  const v6 = parseIPv6(ip);
  if (!v6) return false;
  const g = v6.groups;
  if (v6.zone) return true;                                       // scoped = link-local
  if (g.every((x) => x === 0)) return true;                        // :: unspecified
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1 loopback
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return true; // ::ffff:0:0/96 IPv4-mapped
  if ((g[0] & 0xfe00) === 0xfc00) return true;                     // fc00::/7 ULA
  if ((g[0] & 0xffc0) === 0xfe80) return true;                     // fe80::/10 link-local
  if ((g[0] & 0xff00) === 0xff00) return true;                     // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;             // 2001:db8::/32 documentation
  return false;
}

function isValidHash(hash) {
  return /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$|^[a-fA-F0-9]{128}$/.test(hash);
}

function isValidDomain(domain) {
  return /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(domain);
}

function isValidUrl(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

async function runAgent(iocType, ioc, options = {}) {
  const normalizedType = iocType === 'ipv4' || iocType === 'ipv6'
    ? 'ip'
    : ['md5', 'sha1', 'sha256', 'sha512'].includes(iocType)
      ? 'hash'
      : iocType;
  // Cache keys use one canonical spelling per IOC: lowercase domains and
  // hashes, RFC 5952 IPv6.
  const trimmedIoc = String(ioc || '').trim();
  const normalizedIoc = normalizedType === 'domain' || normalizedType === 'hash'
    ? trimmedIoc.toLowerCase()
    : trimmedIoc;

  if (normalizedType === 'ip') {
    if (!isValidIP(normalizedIoc)) {
      return { status: 'error', errorCode: 'INVALID_IOC', errorMessage: 'Invalid IP address' };
    }
    if (isPrivateIP(normalizedIoc)) {
      return {
        status: 'error',
        errorCode: 'PRIVATE_IP',
        errorMessage: 'Private/internal IP addresses are not enriched to protect privacy and conserve API quota.'
      };
    }
    const ip = normalizeIP(normalizedIoc);

    const cached = await getCachedAgentResult('ip', normalizedType, ip);
    if (cached) return cached;

    const result = await runIpAgent(ip, options);
    await cacheAgentResult('ip', normalizedType, ip, result);
    return result;
  }

  if (normalizedType === 'hash') {
    if (!isValidHash(normalizedIoc)) {
      return { status: 'error', errorCode: 'INVALID_IOC', errorMessage: 'Invalid hash value' };
    }

    const cached = await getCachedAgentResult('hash', 'hash', normalizedIoc);
    if (cached) return cached;

    const result = await runHashAgent(normalizedIoc, options);
    await cacheAgentResult('hash', 'hash', normalizedIoc, result);
    return result;
  }

  if (normalizedType === 'domain') {
    if (!isValidDomain(normalizedIoc)) {
      return { status: 'error', errorCode: 'INVALID_IOC', errorMessage: 'Invalid domain name' };
    }

    const cached = await getCachedAgentResult('domain', 'domain', normalizedIoc);
    if (cached) return cached;

    const result = await runDomainAgent(normalizedIoc, options);
    await cacheAgentResult('domain', 'domain', normalizedIoc, result);
    return result;
  }

  if (normalizedType === 'url') {
    if (!isValidUrl(normalizedIoc)) {
      return { status: 'error', errorCode: 'INVALID_IOC', errorMessage: 'Invalid URL (must start with http:// or https://)' };
    }

    const cached = await getCachedAgentResult('url', 'url', normalizedIoc);
    if (cached) return cached;

    const result = await runUrlAgent(normalizedIoc, options);
    await cacheAgentResult('url', 'url', normalizedIoc, result);
    return result;
  }

  return { status: 'error', errorCode: 'UNSUPPORTED_TYPE', errorMessage: `Unsupported agent type: ${iocType}` };
}

async function getEnabledProviders() {
  const stored = await new Promise((resolve) =>
    chrome.storage.local.get(['enrichmentProviders'], resolve)
  );
  return stored.enrichmentProviders || {};
}

async function runIpAgent(ip, options = {}) {
  const [keys, providerPrefs] = await Promise.all([
    new Promise((resolve) =>
      chrome.storage.local.get(['ipinfoApiKey', 'abuseipdbApiKey', 'virustotalApiKey', 'scamalyticsApiKey', 'scamalyticsUsername', 'scamalyticsNode'], resolve)
    ),
    getEnabledProviders()
  ]);

  const isEnabled = (pid) => providerPrefs[pid] !== false;

  const tasks = [
    isEnabled('ipinfo')    ? fetchIpInfo(ip, keys.ipinfoApiKey)              : Promise.resolve(null),
    isEnabled('abuseipdb') ? fetchAbuseIPDB(ip, keys.abuseipdbApiKey)        : Promise.resolve(null),
    isEnabled('virustotal')? fetchVirusTotalIp(ip, keys.virustotalApiKey)    : Promise.resolve(null),
    isEnabled('ipaddressto') ? fetchIpAddressTo(ip)                            : Promise.resolve(null),
    isEnabled('scamalytics') ? fetchScamalytics(ip, keys.scamalyticsUsername, keys.scamalyticsApiKey, keys.scamalyticsNode) : Promise.resolve(null)
  ];

  const settledResults = await Promise.allSettled(tasks);
  const sources = settledResults
    .filter((r) => r.status === 'fulfilled' && r.value)
    .map((r) => r.value);
  const successful = sources.filter((s) => s.status === 'success');
  const nodes = dedupeById(
    sources.flatMap((s) => (Array.isArray(s.nodes) ? s.nodes : []))
  );
  const edges = dedupeById(
    sources.flatMap((s) => (Array.isArray(s.edges) ? s.edges : []))
  );

  const summary = buildIpSummary(sources);

  return {
    ioc: ip,
    iocType: 'ip',
    status: successful.length ? 'success' : 'error',
    sources,
    nodes,
    edges,
    summary,
    timestamp: Date.now(),
    metadata: {
      sourcesQueried: sources.length,
      sourcesSucceeded: successful.length
    }
  };
}

function buildIpSummary(sources) {
  const summary = { verdict: 'unknown', confidence: 0, tags: [], riskScore: 0 };
  const abuse = sources.find((s) => s.provider === 'abuseipdb' && s.status === 'success');
  if (abuse?.data?.abuseConfidenceScore !== undefined) {
    summary.riskScore = abuse.data.abuseConfidenceScore;
    summary.confidence = Math.min(1, abuse.data.abuseConfidenceScore / 100);
    summary.verdict = abuse.data.abuseConfidenceScore >= 75 ? 'malicious' : abuse.data.abuseConfidenceScore >= 40 ? 'suspicious' : 'clean';
  }

  const vt = sources.find((s) => s.provider === 'virustotal' && s.status === 'success');
  if (vt?.data?.last_analysis_stats) {
    const stats = vt.data.last_analysis_stats;
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const total = malicious + suspicious + (stats.undetected || 0) + (stats.harmless || 0);
    if (malicious > 0 || suspicious > 0) {
      const vtScore = Math.round(((malicious + suspicious * 0.5) / Math.max(total, 1)) * 100);
      if (vtScore > summary.riskScore) {
        summary.riskScore = vtScore;
        summary.confidence = Math.max(summary.confidence, Math.min(1, vtScore / 100));
      }
      if (summary.verdict === 'unknown' || summary.verdict === 'clean') {
        summary.verdict = malicious >= 5 ? 'malicious' : 'suspicious';
      }
    }
    if (total > 0) {
      summary.tags.push(`VT:${malicious}/${total}`);
    }
  }

  const ipto = sources.find((s) => s.provider === 'ipaddressto' && s.status === 'success');
  if (ipto?.data) {
    if (ipto.data.is_vpn === 'true') summary.tags.push('vpn');
    if (ipto.data.is_proxy === 'true') summary.tags.push('proxy');
    if (ipto.data.is_tor === 'true') summary.tags.push('tor');
    // Fallback risk ONLY when AbuseIPDB contributed nothing
    if (!abuse && ipto.data.fraud_score !== undefined) {
      const fs = Number(ipto.data.fraud_score);
      summary.riskScore = fs;
      summary.confidence = Math.min(1, fs / 100);
      summary.verdict = fs >= 75 ? 'malicious' : fs >= 40 ? 'suspicious' : 'clean';
    }
  }

  const scam = sources.find((s) => s.provider === 'scamalytics' && s.status === 'success');
  if (scam?.data) {
    if (scam.data.is_vpn === 'true') summary.tags.push('vpn');
    if (scam.data.is_datacenter === 'true') summary.tags.push('datacenter');
    if (scam.data.blacklisted === 'true') summary.tags.push('blacklisted');
    // Fallback risk when neither AbuseIPDB nor IPAddress.to contributed a score
    if (!abuse && !(ipto?.data?.fraud_score !== undefined) && scam.data.score !== undefined) {
      const sc = Number(scam.data.score);
      summary.riskScore = sc;
      summary.confidence = Math.min(1, sc / 100);
      summary.verdict = sc >= 75 ? 'malicious' : sc >= 40 ? 'suspicious' : 'clean';
    }
  }

  return summary;
}

function buildHashSummary(sources) {
  const summary = {
    verdict: 'unknown',
    confidence: 0,
    tags: [],
    riskScore: 0,
    detections: { malicious: 0, suspicious: 0, total: 0 }
  };
  const vt = sources.find((s) => s.provider === 'virustotal' && s.status === 'success');
  const malwareBazaar = sources.find((s) => s.provider === 'malwarebazaar' && s.status === 'success');

  if (vt?.data?.last_analysis_stats) {
    const stats = vt.data.last_analysis_stats;
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const total = Object.values(stats).reduce((acc, value) => acc + (Number(value) || 0), 0);
    const score = Math.round(((malicious + suspicious * 0.5) / Math.max(total, 1)) * 100);
    summary.detections = { malicious, suspicious, total };
    summary.riskScore = score;
    summary.confidence = Math.min(1, score / 100);
    summary.verdict = malicious >= 5 ? 'malicious' : malicious >= 1 || suspicious >= 3 ? 'suspicious' : malicious === 0 && suspicious === 0 ? 'clean' : 'unknown';
    if (total > 0) {
      summary.tags.push(`VT:${malicious}/${total}`);
    }
  }

  if (malwareBazaar?.data?.signature) {
    summary.tags.push(malwareBazaar.data.signature);
  }

  return summary;
}

function buildDomainSummary(sources) {
  const summary = { verdict: 'unknown', confidence: 0, tags: [], riskScore: 0, resolvedIPs: 0, subdomains: 0 };
  const vt = sources.find((s) => s.provider === 'virustotal' && s.status === 'success');
  const crtsh = sources.find((s) => s.provider === 'crtsh' && s.status === 'success');

  summary.resolvedIPs = Array.isArray(vt?.data?.resolutions) ? vt.data.resolutions.length : 0;
  summary.subdomains = Array.isArray(crtsh?.data?.subdomains) ? crtsh.data.subdomains.length : 0;

  if (summary.resolvedIPs > 0) {
    summary.tags.push(`PDNS:${summary.resolvedIPs}`);
  }
  if (summary.subdomains > 0) {
    summary.tags.push(`SANs:${summary.subdomains}`);
  }

  if (vt?.data?.last_analysis_stats) {
    const stats = vt.data.last_analysis_stats;
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const total = Object.values(stats).reduce((acc, value) => acc + (Number(value) || 0), 0);
    const score = Math.round(((malicious + suspicious * 0.5) / Math.max(total, 1)) * 100);
    summary.riskScore = score;
    summary.confidence = Math.min(1, score / 100);
    summary.verdict = malicious >= 5 ? 'malicious' : malicious >= 1 || suspicious >= 3 ? 'suspicious' : malicious === 0 && suspicious === 0 ? 'clean' : 'unknown';
    if (total > 0) {
      summary.tags.push(`VT:${malicious}/${total}`);
    }
  }

  return summary;
}

// Normalize IPAddress.to /api/lookup + /api/score payloads into the flat,
// copy-friendly data shape used by enrichment source cards, plus graph
// nodes/edges. Node/edge ids intentionally match fetchIpInfo's scheme
// (geo_<ip>, asn_<num>, edge_<ip>_geo, edge_<ip>_asn) so dedupeById merges
// across sources instead of duplicating geo/ASN nodes in the graph.
function normalizeIpAddressTo(ip, lookup, score) {
  const data = {};
  const loc = (lookup && lookup.location) || {};
  const asn = (lookup && lookup.asn) || {};
  const company = (lookup && lookup.company) || {};
  if (lookup && lookup.rdns) data.rdns = lookup.rdns;
  if (loc.country) data.country = loc.country;
  if (loc.country_code) data.country_code = loc.country_code;
  if (loc.state) data.state = loc.state;
  if (loc.city) data.city = loc.city;
  if (typeof loc.latitude === 'number') data.latitude = String(loc.latitude);
  if (typeof loc.longitude === 'number') data.longitude = String(loc.longitude);
  if (loc.timezone) data.timezone = loc.timezone;
  if (asn.asn) data.asn = `AS${asn.asn}`;
  if (asn.org || asn.descr) data.as_org = asn.org || asn.descr;
  if (company.name) data.isp = company.name;
  if (company.type) data.company_type = company.type;
  ['is_vpn', 'is_proxy', 'is_tor', 'is_hosting'].forEach((f) => {
    if (lookup && typeof lookup[f] === 'boolean') data[f] = String(lookup[f]);
  });
  if (score && typeof score.score === 'number') data.fraud_score = String(score.score);
  if (score && score.risk) data.fraud_risk = score.risk;

  const nodes = [];
  const edges = [];
  const geoLabel = [loc.city, loc.state, loc.country].filter(Boolean).join(', ');
  // Country alone is too coarse for a geo node — require city or state.
  if ((loc.city || loc.state) && geoLabel) {
    const geoId = `geo_${ip.replace(/[.:]/g, '_')}`;
    nodes.push({ id: geoId, label: geoLabel, type: 'geo', properties: { city: loc.city, region: loc.state, country: loc.country, ...(typeof loc.latitude === 'number' && typeof loc.longitude === 'number' ? { loc: `${loc.latitude},${loc.longitude}` } : {}), timezone: loc.timezone } });
    edges.push({ id: `edge_${ip}_geo`, from: ip, to: geoId, label: 'observed-at', properties: { source: 'ipaddressto' } });
  }
  if (asn.asn) {
    const asnId = `asn_${asn.asn}`;
    nodes.push({ id: asnId, label: `AS${asn.asn}`, type: 'asn', properties: { name: asn.descr, org: asn.org } });
    edges.push({ id: `edge_${ip}_asn`, from: ip, to: asnId, label: 'belongs-to', properties: { source: 'ipaddressto' } });
  }
  return { data, nodes, edges };
}

async function fetchIpInfo(ip, apiKey) {
  try {
    if (!(await rateLimiter.acquire('ipinfo'))) {
      return rateLimitedSource('ipinfo', 'ipinfo.io');
    }
    // Prefer header-based auth to avoid exposing tokens in URLs
    const url = `https://ipinfo.io/${encodeURIComponent(ip)}/json`;
    const headers = { Accept: 'application/json' };
    if (apiKey) {
      headers.Authorization = `Bearer ${apiKey}`;
    }
    const resp = await fetchWithBackoff(url, { headers });
    const data = await resp.json();
    const nodes = [];
    const edges = [];
    const geoLabel = [data.city, data.region, data.country].filter(Boolean).join(', ');
    if (geoLabel || data.loc) {
      const geoId = `geo_${ip.replace(/[.:]/g, '_')}`;
      nodes.push({
        id: geoId,
        label: geoLabel || 'Geo',
        type: 'geo',
        properties: { city: data.city, region: data.region, country: data.country, loc: data.loc, timezone: data.timezone }
      });
      edges.push({ id: `edge_${ip}_geo`, from: ip, to: geoId, label: 'observed-at', properties: { source: 'ipinfo' } });
    }
    if (data.org) {
      const asMatch = data.org.match(/AS(\d+)\s*(.*)/);
      const asnNumber = asMatch ? `AS${asMatch[1]}` : null;
      const asnName = asMatch ? asMatch[2] : data.org;
      const asnId = `asn_${asnNumber ? asnNumber.replace(/^AS/, '') : `unknown_${ip.replace(/[.:]/g, '_')}`}`;
      nodes.push({
        id: asnId,
        label: asnNumber || asnName || 'ASN',
        type: 'asn',
        properties: { name: asnName, org: data.org }
      });
      edges.push({ id: `edge_${ip}_asn`, from: ip, to: asnId, label: 'belongs-to', properties: { source: 'ipinfo' } });
    }

    return {
      provider: 'ipinfo',
      displayName: 'ipinfo.io',
      status: 'success',
      cached: false,
      data: {
        city: data.city,
        region: data.region,
        country: data.country,
        loc: data.loc,
        org: data.org,
        postal: data.postal,
        timezone: data.timezone
      },
      nodes,
      edges,
      apiUrl: url,
      metadata: { ttlSeconds: 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('ipinfo', 'ipinfo.io', err);
  }
}

async function fetchAbuseIPDB(ip, apiKey) {
  if (!apiKey) {
    return { provider: 'abuseipdb', displayName: 'AbuseIPDB', status: 'error', errorCode: 'API_KEY_MISSING', errorMessage: 'AbuseIPDB API key not set' };
  }
  try {
    if (!(await rateLimiter.acquire('abuseipdb'))) {
      return rateLimitedSource('abuseipdb', 'AbuseIPDB');
    }
    const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
    const resp = await fetchWithBackoff(url, { headers: { Key: apiKey, Accept: 'application/json' } });
    const json = await resp.json();
    const data = json?.data || {};
    const nodes = [];
    const edges = [];
    const repId = `abuse_${ip.replace(/[.:]/g, '_')}`;
    nodes.push({
      id: repId,
      label: `AbuseIPDB ${data.abuseConfidenceScore ?? 'N/A'}/100`,
      type: 'reputation',
      properties: { score: data.abuseConfidenceScore, totalReports: data.totalReports, lastReported: data.lastReportedAt, isp: data.isp }
    });
    edges.push({ id: `edge_${ip}_abuse`, from: ip, to: repId, label: 'reported-by', properties: { source: 'abuseipdb' } });

    return {
      provider: 'abuseipdb',
      displayName: 'AbuseIPDB',
      status: 'success',
      cached: false,
      data: {
        abuseConfidenceScore: data.abuseConfidenceScore,
        totalReports: data.totalReports,
        lastReported: data.lastReportedAt,
        country: data.countryCode,
        usageType: data.usageType,
        isp: data.isp
      },
      nodes,
      edges,
      apiUrl: url,
      metadata: { ttlSeconds: 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('abuseipdb', 'AbuseIPDB', err);
  }
}


async function fetchIpAddressTo(ip) {
  try {
    // Two real HTTP calls (lookup + score), so reserve two slots.
    if (!(await rateLimiter.acquire('ipaddressto', 2))) {
      return rateLimitedSource('ipaddressto', 'IPAddress.to');
    }
    const opts = { headers: { Accept: 'application/json', 'User-Agent': 'SOC-Analyst-Toolkit-Extension' } };
    const [lookupRes, scoreRes] = await Promise.allSettled([
      fetchWithBackoff(`https://ipaddress.to/api/lookup/${encodeURIComponent(ip)}`, opts),
      fetchWithBackoff(`https://ipaddress.to/api/score/${encodeURIComponent(ip)}`, opts)
    ]);
    if (lookupRes.status !== 'fulfilled') {
      return sourceError('ipaddressto', 'IPAddress.to', lookupRes.reason);
    }
    const lookup = await lookupRes.value.json();
    if (!lookup || lookup.success !== true) {
      return { provider: 'ipaddressto', displayName: 'IPAddress.to', status: 'error', errorCode: 'NO_DATA', errorMessage: (lookup && lookup.error) || 'Lookup returned no data' };
    }
    // Score endpoint failing alone degrades gracefully: card renders without fraud fields.
    let score = null;
    if (scoreRes.status === 'fulfilled') {
      try {
        const j = await scoreRes.value.json();
        if (j && j.success === true) score = j;
      } catch (e) { /* non-fatal */ }
    }
    const { data, nodes, edges } = normalizeIpAddressTo(ip, lookup, score);
    return {
      provider: 'ipaddressto',
      displayName: 'IPAddress.to',
      status: 'success',
      cached: false,
      data,
      nodes,
      edges,
      // Website analysis page, not the raw API endpoint — the "Source" button
      // in the enrichment panel renders this URL (https-only guarded).
      apiUrl: `https://ipaddress.to/lookup/${encodeURIComponent(ip)}`,
      metadata: { ttlSeconds: 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('ipaddressto', 'IPAddress.to', err);
  }
}

// Flatten the Scamalytics v3 response into the flat, copy-friendly data shape
// used by enrichment source cards. Proxy booleans are stringified to match the
// ipaddressto card/summary convention ('true'/'false').
function normalizeScamalytics(ip, json) {
  const s = (json && json.scamalytics) || {};
  const proxy = s.scamalytics_proxy || {};
  const mm = ((json && json.external_datasources) || {}).maxmind_geolite2 || {};
  const data = {};
  if (s.scamalytics_score !== undefined) data.score = s.scamalytics_score;
  if (s.scamalytics_risk) data.risk = s.scamalytics_risk;
  if (s.scamalytics_isp_score !== undefined) data.isp_score = s.scamalytics_isp_score;
  if (s.scamalytics_isp_risk) data.isp_risk = s.scamalytics_isp_risk;
  if (typeof proxy.is_datacenter === 'boolean') data.is_datacenter = String(proxy.is_datacenter);
  if (typeof proxy.is_vpn === 'boolean') data.is_vpn = String(proxy.is_vpn);
  if (typeof proxy.is_apple_icloud_private_relay === 'boolean') data.is_apple_relay = String(proxy.is_apple_icloud_private_relay);
  if (typeof proxy.is_amazon_aws === 'boolean') data.is_aws = String(proxy.is_amazon_aws);
  if (typeof proxy.is_google === 'boolean') data.is_google = String(proxy.is_google);
  if (typeof s.is_blacklisted_external === 'boolean') data.blacklisted = String(s.is_blacklisted_external);
  // Free tier bundles MaxMind GeoLite2 — surface the geo/ASN fields on the card
  if (mm.ip_country_name) data.country = mm.ip_country_name;
  if (mm.ip_state_name) data.state = mm.ip_state_name;
  if (mm.ip_city) data.city = mm.ip_city;
  if (mm.asn) data.asn = `AS${mm.asn}`;
  if (mm.as_name) data.as_org = mm.as_name;
  if (s.credits && s.credits.remaining !== undefined) data.credits_remaining = s.credits.remaining;

  const nodes = [];
  const edges = [];
  const repId = `scam_${ip.replace(/[.:]/g, '_')}`;
  nodes.push({
    id: repId,
    label: `Scamalytics ${s.scamalytics_score ?? 'N/A'}/100${s.scamalytics_risk ? ` (${s.scamalytics_risk})` : ''}`,
    type: 'reputation',
    properties: {
      score: s.scamalytics_score,
      risk: s.scamalytics_risk,
      is_vpn: !!proxy.is_vpn,
      is_datacenter: !!proxy.is_datacenter,
      blacklisted: !!s.is_blacklisted_external
    }
  });
  edges.push({ id: `edge_${ip}_scamalytics`, from: ip, to: repId, label: 'reported-by', properties: { source: 'scamalytics' } });
  return { data, nodes, edges };
}

async function fetchScamalytics(ip, username, apiKey, node) {
  if (!apiKey || !username) {
    return { provider: 'scamalytics', displayName: 'Scamalytics', status: 'error', errorCode: 'API_KEY_MISSING', errorMessage: 'Scamalytics username and API key not set' };
  }
  // Accounts are tied to the node chosen at signup; default to the US node
  const host = node === 'api12' ? 'api12' : 'api11';
  try {
    if (!(await rateLimiter.acquire('scamalytics'))) {
      return rateLimitedSource('scamalytics', 'Scamalytics');
    }
    // The v3 API only accepts auth via URL path (username) + query param (key),
    // so unlike other providers the key cannot move into a header.
    const url = `https://${host}.scamalytics.com/v3/${encodeURIComponent(username)}?key=${encodeURIComponent(apiKey)}&ip=${encodeURIComponent(ip)}`;
    const resp = await fetchWithBackoff(url, { headers: { Accept: 'application/json' } });
    const json = await resp.json();
    // App-level errors can ride on HTTP 200 (e.g. "Excess limit: credits exhausted")
    if (!json || !json.scamalytics || json.scamalytics.status === 'error') {
      const msg = (json && json.scamalytics && json.scamalytics.error) || 'Response missing scamalytics object';
      const code = /excess|credit/i.test(msg) ? 'RATE_LIMIT_EXCEEDED' : /unauthorized|invalid api key/i.test(msg) ? 'API_KEY_INVALID' : 'UNKNOWN_ERROR';
      return { provider: 'scamalytics', displayName: 'Scamalytics', status: 'error', errorCode: code, errorMessage: msg };
    }
    const { data, nodes, edges } = normalizeScamalytics(ip, json);
    return {
      provider: 'scamalytics',
      displayName: 'Scamalytics',
      status: 'success',
      cached: false,
      data,
      nodes,
      edges,
      // Web report URL echoed by the API; the enrichment panel's "Source" button
      // renders this (https-only guarded).
      apiUrl: json.scamalytics.scamalytics_url || `https://scamalytics.com/ip/${encodeURIComponent(ip)}`,
      metadata: { ttlSeconds: 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('scamalytics', 'Scamalytics', err);
  }
}

async function fetchVirusTotalIp(ip, apiKey) {
  if (!apiKey) {
    return { provider: 'virustotal', displayName: 'VirusTotal', status: 'error', errorCode: 'API_KEY_MISSING', errorMessage: 'VirusTotal API key not set' };
  }
  try {
    if (!(await rateLimiter.acquire('virustotal'))) {
      return rateLimitedSource('virustotal', 'VirusTotal');
    }
    const url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;
    const resp = await fetchWithBackoff(url, { headers: { 'x-apikey': apiKey, Accept: 'application/json' } });
    const json = await resp.json();
    const attrs = json?.data?.attributes || {};
  const nodes = [];
  const edges = [];
  if (attrs.asn || attrs.as_owner) {
    const asnNumber = attrs.asn;
    const asnId = asnNumber ? `asn_${asnNumber}` : `asn_unknown_${ip.replace(/[.:]/g, '_')}`;
    nodes.push({
      id: asnId,
      label: attrs.asn ? `AS${attrs.asn}` : (attrs.as_owner || 'ASN'),
      type: 'asn',
      // network is a CIDR string and the RIR is a sibling attribute, not nested.
      properties: { owner: attrs.as_owner, network: attrs.network, rir: attrs.regional_internet_registry }
    });
    edges.push({ id: `edge_${ip}_vtasn`, from: ip, to: asnId, label: 'belongs-to', properties: { source: 'virustotal' } });
  }
    return {
      provider: 'virustotal',
      displayName: 'VirusTotal',
      status: 'success',
      cached: false,
      data: {
        asn: attrs.asn,
        as_owner: attrs.as_owner,
        country: attrs.country,
        network: attrs.network,
        last_analysis_stats: attrs.last_analysis_stats || null
      },
      nodes,
      edges,
      apiUrl: url,
      metadata: { ttlSeconds: 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('virustotal', 'VirusTotal', err);
  }
}

async function fetchVirusTotalFile(hash, apiKey) {
  if (!apiKey) {
    return { provider: 'virustotal', displayName: 'VirusTotal', status: 'error', errorCode: 'API_KEY_MISSING', errorMessage: 'VirusTotal API key not set' };
  }
  try {
    if (!(await rateLimiter.acquire('virustotal'))) {
      return rateLimitedSource('virustotal', 'VirusTotal');
    }
    const url = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(hash)}`;
    const resp = await fetchWithBackoff(url, { headers: { 'x-apikey': apiKey, Accept: 'application/json' } });
    const json = await resp.json();
    const attrs = json?.data?.attributes || {};
    const stats = attrs.last_analysis_stats || {};
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const total = Object.values(stats).reduce((acc, value) => acc + (Number(value) || 0), 0);
    const nodeId = `hash_vt_${hash}`;
    const nodes = [{
      id: nodeId,
      label: attrs.meaningful_name || attrs.type_description || hash.slice(0, 12),
      type: 'malware',
      properties: {
        detections: malicious + suspicious,
        total,
        malware_name: attrs.meaningful_name || null,
        type_description: attrs.type_description,
        size: attrs.size
      }
    }];
    const edges = [{ id: `edge_${hash}_hashvt`, from: hash, to: nodeId, label: 'analyzed-by', properties: { source: 'virustotal' } }];
    return {
      provider: 'virustotal',
      displayName: 'VirusTotal',
      status: 'success',
      cached: false,
      data: {
        last_analysis_stats: attrs.last_analysis_stats || null,
        meaningful_name: attrs.meaningful_name,
        type_description: attrs.type_description,
        tags: attrs.tags || [],
        size: attrs.size,
        first_submission_date: attrs.first_submission_date,
        last_submission_date: attrs.last_submission_date,
        times_submitted: attrs.times_submitted
      },
      nodes,
      edges,
      apiUrl: url,
      metadata: { ttlSeconds: 7 * 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('virustotal', 'VirusTotal', err);
  }
}

// abuse.ch (MalwareBazaar, URLhaus) requires a free per-user Auth-Key header.
async function fetchMalwareBazaar(hash, apiKey) {
  const url = 'https://mb-api.abuse.ch/api/v1/';
  if (!apiKey) {
    return sourceError('malwarebazaar', 'MalwareBazaar', 'API_KEY_MISSING', { errorMessage: 'abuse.ch Auth-Key not set', apiUrl: url });
  }
  try {
    if (!(await rateLimiter.acquire('malwarebazaar'))) {
      return rateLimitedSource('malwarebazaar', 'MalwareBazaar', { apiUrl: url });
    }
    const resp = await fetchWithBackoff(url, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded', 'Auth-Key': apiKey },
      body: `query=get_info&hash=${encodeURIComponent(hash)}`
    });
    const json = await resp.json();
    if (json?.query_status === 'file_is_unknown') {
      return {
        provider: 'malwarebazaar',
        displayName: 'MalwareBazaar',
        status: 'no_data',
        data: null,
        nodes: [],
        edges: [],
        apiUrl: url,
        metadata: { ttlSeconds: 7 * 24 * 60 * 60, fetchedAt: Date.now() }
      };
    }
    const data = Array.isArray(json?.data) ? json.data[0] : null;
    if (!data) {
      return {
        provider: 'malwarebazaar',
        displayName: 'MalwareBazaar',
        status: 'no_data',
        data: null,
        nodes: [],
        edges: [],
        apiUrl: url,
        metadata: { ttlSeconds: 7 * 24 * 60 * 60, fetchedAt: Date.now() }
      };
    }
    const nodeId = `mb_${hash}`;
    const nodes = [{
      id: nodeId,
      label: data.signature || data.file_name || hash.slice(0, 12),
      type: 'malware',
      properties: {
        signature: data.signature,
        file_type: data.file_type,
        file_name: data.file_name,
        delivery_method: data.delivery_method,
        tags: data.tags || []
      }
    }];
    const edges = [{ id: `edge_${hash}_mb`, from: hash, to: nodeId, label: 'classified-by', properties: { source: 'malwarebazaar' } }];
    return {
      provider: 'malwarebazaar',
      displayName: 'MalwareBazaar',
      status: 'success',
      cached: false,
      data: {
        signature: data.signature,
        file_type: data.file_type,
        file_name: data.file_name,
        delivery_method: data.delivery_method,
        tags: data.tags || [],
        first_seen: data.first_seen,
        last_seen: data.last_seen
      },
      nodes,
      edges,
      apiUrl: url,
      metadata: { ttlSeconds: 7 * 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('malwarebazaar', 'MalwareBazaar', err, { apiUrl: url });
  }
}

async function fetchVirusTotalDomain(domain, apiKey) {
  if (!apiKey) {
    return { provider: 'virustotal', displayName: 'VirusTotal', status: 'error', errorCode: 'API_KEY_MISSING', errorMessage: 'VirusTotal API key not set' };
  }
  try {
    // resolutions + domain details: two real HTTP calls.
    if (!(await rateLimiter.acquire('virustotal', 2))) {
      return rateLimitedSource('virustotal', 'VirusTotal');
    }
    const resolutionsUrl = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}/resolutions?limit=40`;
    const resolutionsResp = await fetchWithBackoff(resolutionsUrl, { headers: { 'x-apikey': apiKey, Accept: 'application/json' } });
    const resolutionsJson = await resolutionsResp.json();
    const detailsUrl = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`;
    const detailsResp = await fetchWithBackoff(detailsUrl, { headers: { 'x-apikey': apiKey, Accept: 'application/json' } });
    const detailsJson = await detailsResp.json();
    const attrs = detailsJson?.data?.attributes || {};
    const resolutions = [];
    const nodes = [];
    const edges = [];
    if (Array.isArray(resolutionsJson?.data)) {
      for (const item of resolutionsJson.data) {
        const resolutionAttrs = item?.attributes || {};
        const resolvedIp = resolutionAttrs.ip_address;
        if (!resolvedIp) continue;
        resolutions.push({ ip_address: resolvedIp, last_seen: resolutionAttrs.last_seen || null });
        nodes.push({
          id: resolvedIp,
          label: resolvedIp,
          type: 'ip',
          properties: { last_seen: resolutionAttrs.last_seen || null }
        });
        edges.push({
          id: `edge_${domain}_${resolvedIp.replace(/[.:]/g, '_')}`,
          from: domain,
          to: resolvedIp,
          label: 'passive-dns',
          properties: { source: 'virustotal', last_seen: resolutionAttrs.last_seen || null }
        });
      }
    }
    return {
      provider: 'virustotal',
      displayName: 'VirusTotal',
      status: 'success',
      cached: false,
      data: {
        resolutions,
        last_analysis_stats: attrs.last_analysis_stats || null
      },
      nodes,
      edges,
      apiUrl: detailsUrl,
      metadata: { ttlSeconds: 7 * 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('virustotal', 'VirusTotal', err);
  }
}

async function fetchCRTsh(domain) {
  const url = `https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`;
  try {
    if (!(await rateLimiter.acquire('crtsh'))) {
      return rateLimitedSource('crtsh', 'crt.sh', { apiUrl: url });
    }
    // crt.sh is slow for big domains; give it more than the default deadline.
    const resp = await fetchWithBackoff(url, { headers: { Accept: 'application/json' } }, 3, 30000);
    const json = await resp.json();
    if (!Array.isArray(json) || !json.length) {
      return { provider: 'crtsh', displayName: 'crt.sh', status: 'no_data', data: null, nodes: [], edges: [], apiUrl: url, metadata: { ttlSeconds: 7 * 24 * 60 * 60, fetchedAt: Date.now() } };
    }
    const subdomainSet = new Set();
    for (const entry of json) {
      const names = String(entry?.name_value || '').split('\n');
      for (const name of names) {
        const cleaned = name.replace(/^\*\./, '').trim().toLowerCase();
        if (!cleaned || cleaned === domain) continue;
        subdomainSet.add(cleaned);
        if (subdomainSet.size >= 50) break;
      }
      if (subdomainSet.size >= 50) break;
    }
    const subdomains = Array.from(subdomainSet);
    if (!subdomains.length) {
      return { provider: 'crtsh', displayName: 'crt.sh', status: 'no_data', data: null, nodes: [], edges: [], apiUrl: url, metadata: { ttlSeconds: 7 * 24 * 60 * 60, fetchedAt: Date.now() } };
    }
    const nodes = subdomains.map((subdomain) => ({
      id: subdomain,
      label: subdomain,
      type: 'domain',
      properties: { source: 'crtsh' }
    }));
    const edges = subdomains.map((subdomain) => ({
      id: `edge_${domain}_${subdomain.replace(/[^a-z0-9]/gi, '_')}`,
      from: domain,
      to: subdomain,
      label: 'certificate-san',
      properties: { source: 'crtsh' }
    }));
    return {
      provider: 'crtsh',
      displayName: 'crt.sh',
      status: 'success',
      cached: false,
      data: { subdomains },
      nodes,
      edges,
      apiUrl: url,
      metadata: { ttlSeconds: 7 * 24 * 60 * 60, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError('crtsh', 'crt.sh', err, { apiUrl: url });
  }
}

// === f-enrich ===
// RDAP registration data and DNS-over-HTTPS resolution for domains. Both are
// keyless and wired into runDomainAgent. Each also keeps its own per-source
// cache entry (agent2_<rdap|dns>_domain_<d>, same prune/caps as the agent
// cache) so a domain whose aggregate is short-TTL (e.g. VirusTotal key
// missing) does not re-query RDAP every 10 minutes.
//
// RDAP: one host permission (rdap.org). rdap.org answers 302 to the
// authoritative registry RDAP server (rdap.verisign.com, rdap.nominet.uk,
// pubapi.registry.google, ...). Those servers send
// `Access-Control-Allow-Origin: *` (RFC 7480 section 5.6), so the redirected
// request succeeds as a plain CORS fetch without a host permission per
// registry. A registry that omits CORS surfaces as NETWORK_ERROR.
const RDAP_BASE = 'https://rdap.org/domain/';
const RDAP_MAX_LOOKUPS = 4;              // own name + up to 3 parent names
const NEWLY_REGISTERED_DAYS = 30;
const DNS_CACHE_TTL_MS = 60 * 60 * 1000; // DNS answers change; 1 hour
const DOH_RESOLVERS = [
  { host: 'cloudflare-dns.com', url: (name, type) => `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}` },
  { host: 'dns.google', url: (name, type) => `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}` }
];
const DOH_TYPES = { A: 1, AAAA: 28, MX: 15, NS: 2, TXT: 16 };

function rdapVcardName(entity) {
  const card = entity && Array.isArray(entity.vcardArray) ? entity.vcardArray[1] : null;
  if (!Array.isArray(card)) return null;
  for (const prop of card) {
    if (Array.isArray(prop) && prop[0] === 'fn' && typeof prop[3] === 'string' && prop[3].trim()) return prop[3].trim();
  }
  return null;
}

// Pure: RDAP domain object -> normalized data. `now` injectable for tests.
function parseRdapDomain(json, now = Date.now()) {
  const events = Array.isArray(json && json.events) ? json.events : [];
  const eventDate = (action) => {
    const ev = events.find((e) => e && String(e.eventAction || '').toLowerCase() === action);
    const t = ev ? Date.parse(ev.eventDate) : NaN;
    return Number.isFinite(t) ? new Date(t).toISOString() : null;
  };
  const registered = eventDate('registration');
  const entities = Array.isArray(json && json.entities) ? json.entities : [];
  const registrarEntity = entities.find((e) => e && Array.isArray(e.roles) && e.roles.includes('registrar'));
  const registrar = registrarEntity ? (rdapVcardName(registrarEntity) || registrarEntity.handle || null) : null;
  const nameservers = (Array.isArray(json && json.nameservers) ? json.nameservers : [])
    .map((ns) => String((ns && ns.ldhName) || '').toLowerCase().replace(/\.$/, ''))
    .filter(Boolean);
  const status = (Array.isArray(json && json.status) ? json.status : []).map(String);
  let ageDays = null;
  if (registered) ageDays = Math.max(0, Math.floor((now - Date.parse(registered)) / 86400000));
  // Key order = display order (the source card shows the first six).
  return {
    registered,
    ageDays,
    newlyRegistered: ageDays !== null && ageDays < NEWLY_REGISTERED_DAYS,
    registrar,
    status,
    nameservers,
    expires: eventDate('expiration'),
    lastChanged: eventDate('last changed')
  };
}

// Parent names to try when a subdomain 404s: a.b.example.com -> b.example.com
// -> example.com. Never goes below two labels.
function rdapCandidates(domain) {
  const labels = String(domain).split('.');
  const out = [];
  for (let i = 0; i <= labels.length - 2 && out.length < RDAP_MAX_LOOKUPS; i++) {
    out.push(labels.slice(i).join('.'));
  }
  return out;
}

async function fetchRdap(domain) {
  const apiUrl = `${RDAP_BASE}${encodeURIComponent(domain)}`;
  const cached = await getCachedAgentResult('rdap', 'domain', domain);
  if (cached) return cached;
  const meta = () => ({ ttlSeconds: CACHE_TTL.domain / 1000, fetchedAt: Date.now() });
  try {
    for (const name of rdapCandidates(domain)) {
      if (!(await rateLimiter.acquire('rdap'))) {
        return rateLimitedSource('rdap', 'RDAP', { apiUrl });
      }
      const url = `${RDAP_BASE}${encodeURIComponent(name)}`;
      let resp;
      try {
        resp = await fetchWithBackoff(url, {
          headers: { Accept: 'application/rdap+json, application/json' },
          credentials: 'omit',
          redirect: 'follow'
        });
      } catch (err) {
        if (err && err.status === 404) continue; // not registered under this name; try parent
        throw err;
      }
      const json = await resp.json();
      if (!json || typeof json !== 'object' || Array.isArray(json)) {
        const e = new Error('RDAP response is not a domain object');
        e.code = 'PARSE_ERROR';
        throw e;
      }
      const data = parseRdapDomain(json);
      if (name !== domain) data.queriedDomain = name;
      const source = {
        provider: 'rdap',
        displayName: 'RDAP',
        status: 'success',
        cached: false,
        data,
        nodes: [],
        edges: [],
        apiUrl: url,
        errorMessage: null,
        errorCode: null,
        metadata: meta()
      };
      await setCachedAgentResult('rdap', 'domain', domain, source);
      return source;
    }
    const none = sourceError('rdap', 'RDAP', 'NO_DATA', { apiUrl, metadata: meta(), errorMessage: 'No RDAP record (TLD without RDAP or name not registered)' });
    await setCachedAgentResult('rdap', 'domain', domain, none);
    return none;
  } catch (err) {
    // Keyless: a 401/403 is the service refusing the client (bot filter,
    // abuse block), not a bad API key.
    if (err && (err.status === 401 || err.status === 403)) {
      return sourceError('rdap', 'RDAP', 'UNKNOWN_ERROR', { apiUrl, errorMessage: `RDAP server refused the request (HTTP ${err.status})` });
    }
    return sourceError('rdap', 'RDAP', err, { apiUrl });
  }
}

// DoH JSON TXT data comes quoted ("v=spf1 -all"), possibly as several
// character-strings; dns.google sends it unquoted.
function dohRecordValue(type, data) {
  let v = String(data == null ? '' : data);
  if (type === 'TXT' && v.startsWith('"')) {
    const parts = [];
    v.replace(/"((?:[^"\\]|\\.)*)"/g, (_, s) => { parts.push(s.replace(/\\(.)/g, '$1')); return ''; });
    v = parts.join('');
  } else if (type !== 'TXT') {
    // Drop the FQDN root dot, but keep a null MX ("0 .", RFC 7505) intact.
    v = v.replace(/([^\s.])\.$/, '$1');
  }
  return v;
}

// One DoH query, Cloudflare first then Google. Resolves
// { records, resolver } or throws the last error. Status 3 (NXDOMAIN) is an
// answer (no records); other non-zero rcodes count as a resolver failure.
async function dohQuery(name, type, chargedFirst) {
  let lastErr = null;
  for (let i = 0; i < DOH_RESOLVERS.length; i++) {
    const resolver = DOH_RESOLVERS[i];
    if (!(i === 0 && chargedFirst) && !(await rateLimiter.acquire('dns'))) {
      const e = new Error('DNS rate limit reached');
      e.status = 429;
      throw lastErr || e;
    }
    try {
      const resp = await fetchWithBackoff(resolver.url(name, type), {
        headers: { accept: 'application/dns-json' },
        credentials: 'omit'
      }, 2);
      const json = await resp.json();
      const rcode = Number(json && json.Status);
      if (rcode !== 0 && rcode !== 3) {
        const e = new Error(`DNS rcode ${rcode} from ${resolver.host}`);
        e.status = 503;
        throw e;
      }
      const answers = Array.isArray(json.Answer) ? json.Answer : [];
      const records = answers
        .filter((a) => a && Number(a.type) === DOH_TYPES[type])
        .map((a) => dohRecordValue(type, a.data))
        .filter(Boolean);
      return { records: Array.from(new Set(records)), resolver: resolver.host, nxdomain: rcode === 3 };
    } catch (err) {
      if (err && err.name === 'SyntaxError') err.code = 'PARSE_ERROR';
      lastErr = err;
    }
  }
  throw lastErr;
}

async function fetchDnsResolution(domain) {
  const apiUrl = DOH_RESOLVERS[0].url(domain, 'A');
  const cached = await getCachedAgentResult('dns', 'domain', domain);
  if (cached) return cached;
  const types = Object.keys(DOH_TYPES);
  try {
    // One slot per query to the primary resolver; fallbacks charge their own.
    if (!(await rateLimiter.acquire('dns', types.length))) {
      return rateLimitedSource('dns', 'DNS', { apiUrl });
    }
    const settled = await Promise.allSettled(types.map((t) => dohQuery(domain, t, true)));
    const data = { a: [], aaaa: [], mx: [], ns: [], txt: [], resolver: null, nxdomain: false };
    const failures = [];
    settled.forEach((r, i) => {
      const key = types[i].toLowerCase();
      if (r.status === 'fulfilled') {
        data[key] = r.value.records;
        data.resolver = data.resolver && data.resolver !== r.value.resolver ? 'mixed' : r.value.resolver;
        if (r.value.nxdomain) data.nxdomain = true;
      } else {
        failures.push({ type: types[i], err: r.reason });
      }
    });
    if (failures.length === types.length) throw failures[0].err;
    if (failures.length) data.failedTypes = failures.map((f) => f.type);
    const nodes = [];
    const edges = [];
    for (const ip of data.a.concat(data.aaaa)) {
      if (!isValidIP(ip)) continue;
      // Private answers (split-horizon, rebinding, sinkholes) are shown but
      // flagged; runAgent refuses to enrich them (PRIVATE_IP).
      const priv = isPrivateIP(ip);
      nodes.push({ id: ip, label: ip, type: 'ip', properties: { source: 'dns', private: priv } });
      edges.push({
        id: `edge_${domain}_dns_${ip.replace(/[.:]/g, '_')}`,
        from: domain,
        to: ip,
        label: 'resolves-to',
        properties: { source: priv ? 'dns (private IP, not enriched)' : 'dns' }
      });
    }
    const hasRecords = types.some((t) => data[t.toLowerCase()].length);
    const source = {
      provider: 'dns',
      displayName: 'DNS',
      status: hasRecords ? 'success' : 'no_data',
      cached: false,
      data,
      nodes,
      edges,
      apiUrl,
      errorMessage: failures.length ? `Lookup failed for ${data.failedTypes.join(', ')}` : null,
      errorCode: null,
      metadata: { ttlSeconds: DNS_CACHE_TTL_MS / 1000, fetchedAt: Date.now() }
    };
    if (!failures.length) await setCachedAgentResult('dns', 'domain', domain, source, DNS_CACHE_TTL_MS);
    return source;
  } catch (err) {
    return sourceError('dns', 'DNS', err, { apiUrl });
  }
}

// Adds RDAP age and current DNS facts to a domain summary (mutates + returns).
function fenrichAugmentDomainSummary(summary, sources) {
  const rdap = sources.find((s) => s && s.provider === 'rdap' && s.status === 'success');
  const dns = sources.find((s) => s && s.provider === 'dns' && s.status === 'success');
  if (rdap && rdap.data) {
    summary.domainAgeDays = rdap.data.ageDays;
    summary.registered = rdap.data.registered;
    summary.newlyRegistered = rdap.data.newlyRegistered === true;
    if (summary.newlyRegistered) summary.tags.push('newly-registered');
  }
  if (dns && dns.data) {
    summary.currentIPs = (dns.data.a || []).length + (dns.data.aaaa || []).length;
    if (summary.currentIPs > 0) summary.tags.push(`DNS:${summary.currentIPs}`);
  }
  return summary;
}
// === end f-enrich ===

async function runHashAgent(hash, options = {}) {
  const [keys, providerPrefs] = await Promise.all([
    new Promise((resolve) => chrome.storage.local.get(['virustotalApiKey', 'abusechApiKey'], resolve)),
    getEnabledProviders()
  ]);

  const isEnabled = (pid) => providerPrefs[pid] !== false;

  const tasks = [
    isEnabled('virustotal')   ? fetchVirusTotalFile(hash, keys.virustotalApiKey) : Promise.resolve(null),
    isEnabled('malwarebazaar') ? fetchMalwareBazaar(hash, keys.abusechApiKey)     : Promise.resolve(null)
  ];

  const settledResults = await Promise.allSettled(tasks);
  const sources = settledResults
    .filter((r) => r.status === 'fulfilled' && r.value)
    .map((r) => r.value);
  const successful = sources.filter((s) => s.status === 'success');
  const nodes = dedupeById(
    sources.flatMap((s) => (Array.isArray(s.nodes) ? s.nodes : []))
  );
  const edges = dedupeById(
    sources.flatMap((s) => (Array.isArray(s.edges) ? s.edges : []))
  );

  const summary = buildHashSummary(sources);

  return {
    ioc: hash,
    iocType: 'hash',
    status: successful.length ? 'success' : 'error',
    sources,
    nodes,
    edges,
    summary,
    timestamp: Date.now(),
    metadata: {
      sourcesQueried: sources.length,
      sourcesSucceeded: successful.length
    }
  };
}

async function runDomainAgent(domain, options = {}) {
  const [keys, providerPrefs] = await Promise.all([
    new Promise((resolve) => chrome.storage.local.get(['virustotalApiKey'], resolve)),
    getEnabledProviders()
  ]);

  const isEnabled = (pid) => providerPrefs[pid] !== false;

  const tasks = [
    isEnabled('virustotal') ? fetchVirusTotalDomain(domain, keys.virustotalApiKey) : Promise.resolve(null),
    isEnabled('crtsh')      ? fetchCRTsh(domain)                                   : Promise.resolve(null),
    isEnabled('rdap')       ? fetchRdap(domain)                                    : Promise.resolve(null),
    isEnabled('dns')        ? fetchDnsResolution(domain)                           : Promise.resolve(null)
  ];

  const settledResults = await Promise.allSettled(tasks);
  const sources = settledResults
    .filter((r) => r.status === 'fulfilled' && r.value)
    .map((r) => r.value);
  const successful = sources.filter((s) => s.status === 'success');
  const nodes = dedupeById(
    sources.flatMap((s) => (Array.isArray(s.nodes) ? s.nodes : []))
  );
  const edges = dedupeById(
    sources.flatMap((s) => (Array.isArray(s.edges) ? s.edges : []))
  );

  const summary = fenrichAugmentDomainSummary(buildDomainSummary(sources), sources);

  return {
    ioc: domain,
    iocType: 'domain',
    status: successful.length ? 'success' : 'error',
    sources,
    nodes,
    edges,
    summary,
    timestamp: Date.now(),
    metadata: {
      sourcesQueried: sources.length,
      sourcesSucceeded: successful.length
    }
  };
}

// urlscan.io: enrichment only SEARCHES existing scans. Submitting makes
// urlscan fetch the (possibly attacker-controlled) URL, which can tip off the
// operator or burn one-time links, so a live scan happens only through the
// explicit `urlscanSubmit` action (user click). When the search finds nothing
// the source carries `canSubmit: true` so the popup can offer that button.
const URLSCAN_BASE = 'https://urlscan.io/api/v1';

function urlscanMeta() {
  return { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() };
}

// Quoted-phrase Lucene query: only backslash and double quote need escaping.
function urlscanSearchQuery(url) {
  const phrase = String(url).replace(/[\\"]/g, (c) => `\\${c}`);
  return `task.url:"${phrase}" OR page.url:"${phrase}"`;
}

// Shape a urlscan result (full /result/ JSON, or a search hit when the result
// is unavailable) into the source format.
function normalizeUrlscanResult(url, uuid, result, extra = {}) {
  const verdicts = (result && result.verdicts && result.verdicts.overall) || null;
  const score = verdicts ? (verdicts.score ?? 0) : 0;
  const malicious = verdicts ? (verdicts.malicious ?? false) : false;
  const categories = ((verdicts && verdicts.categories) || []).join(', ');
  const page = (result && result.page) || {};
  const pageIp = page.ip || null;
  const pageDomain = page.domain || null;
  const redirectCount = ((result && result.data && result.data.requests) || []).filter((r) => r.response?.redirectURL).length;

  const nodes = [];
  const edges = [];
  if (pageDomain) {
    const domainId = `domain_${pageDomain.replace(/[^a-z0-9._-]/gi, '_')}`;
    nodes.push({ id: domainId, label: pageDomain, type: 'domain' });
    // Edges need ids or runUrlAgent's dedupeById silently drops them.
    edges.push({ id: `edge_${vtUrlId(url)}_domain`, from: url, to: domainId, label: 'resolves-to' });
  }
  if (pageIp) {
    const ipId = `ip_${pageIp.replace(/[^0-9a-fA-F.:]/g, '_')}`;
    nodes.push({ id: ipId, label: pageIp, type: 'ip' });
    edges.push({ id: `edge_${vtUrlId(url)}_ip`, from: url, to: ipId, label: 'hosted-on' });
  }
  const encodedUuid = encodeURIComponent(uuid);
  return {
    provider: 'urlscan',
    displayName: 'urlscan.io',
    status: 'success',
    data: {
      verdict: verdicts ? (malicious ? 'malicious' : score > 50 ? 'suspicious' : 'clean') : 'unknown',
      score,
      categories,
      screenshot: (result && result.screenshot) || `https://urlscan.io/screenshots/${encodedUuid}.png`,
      domain: pageDomain,
      ip: pageIp,
      server: page.server || null,
      redirects: redirectCount,
      scanTime: (result && result.task && result.task.time) || null,
      scanLink: `https://urlscan.io/result/${encodedUuid}/`
    },
    nodes,
    edges,
    cached: false,
    apiUrl: `${URLSCAN_BASE}/result/${encodedUuid}/`,
    metadata: urlscanMeta(),
    ...extra
  };
}

// Search-only lookup used by enrichment (never submits). Up to two requests:
// the search, then the newest matching scan's result for verdicts.
async function fetchURLscan(url, apiKey) {
  const provider = 'urlscan';
  const displayName = 'urlscan.io';
  const searchUrl = `${URLSCAN_BASE}/search/?q=${encodeURIComponent(urlscanSearchQuery(url))}&size=1`;

  if (!apiKey) {
    return sourceError(provider, displayName, 'API_KEY_MISSING', {
      errorMessage: 'No urlscan.io API key configured.', apiUrl: `${URLSCAN_BASE}/search/`, metadata: urlscanMeta()
    });
  }
  if (!(await rateLimiter.acquire(provider))) {
    return rateLimitedSource(provider, displayName, { apiUrl: `${URLSCAN_BASE}/search/`, metadata: urlscanMeta() });
  }

  try {
    const headers = { 'API-Key': apiKey, Accept: 'application/json' };
    const searchRes = await fetchWithBackoff(searchUrl, { headers });
    const search = await searchRes.json();
    const hit = Array.isArray(search && search.results) ? search.results[0] : null;
    const uuid = hit && (hit._id || (hit.task && hit.task.uuid));
    if (!hit || !uuid) {
      return {
        provider, displayName, status: 'no_data', data: null, nodes: [], edges: [],
        errorCode: 'NO_DATA',
        errorMessage: 'No existing urlscan.io scan for this URL. A live scan can be submitted manually.',
        canSubmit: true,
        cached: false,
        apiUrl: `${URLSCAN_BASE}/search/`,
        metadata: urlscanMeta()
      };
    }

    // Verdicts live only in the full result; fall back to the search hit if
    // the budget is spent or the result is gone.
    let result = null;
    if (await rateLimiter.acquire(provider)) {
      try {
        const resultRes = await fetchWithBackoff(`${URLSCAN_BASE}/result/${encodeURIComponent(uuid)}/`, { headers });
        result = await resultRes.json();
      } catch (err) {
        result = null;
      }
    }
    return normalizeUrlscanResult(url, uuid, result || hit, { searchHit: true });
  } catch (err) {
    return sourceError(provider, displayName, err, { apiUrl: `${URLSCAN_BASE}/search/`, metadata: urlscanMeta() });
  }
}

// Explicit user action only: submit a live (unlisted) scan and poll for the
// result. Never called from enrichment.
async function submitURLscan(url, apiKey) {
  const provider = 'urlscan';
  const displayName = 'urlscan.io';
  if (!isValidUrl(url)) {
    return sourceError(provider, displayName, 'INVALID_IOC', { errorMessage: 'Invalid URL (must start with http:// or https://)' });
  }
  if (!apiKey) {
    return sourceError(provider, displayName, 'API_KEY_MISSING', { errorMessage: 'No urlscan.io API key configured.', apiUrl: `${URLSCAN_BASE}/scan/` });
  }
  if (!(await rateLimiter.acquire(provider))) {
    return rateLimitedSource(provider, displayName, { apiUrl: `${URLSCAN_BASE}/scan/` });
  }
  try {
    // Not retried: a retried POST would queue a second scan.
    const submitRes = await fetchWithTimeout(`${URLSCAN_BASE}/scan/`, {
      method: 'POST',
      headers: { 'API-Key': apiKey, 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, visibility: 'unlisted' })
    });
    if (!submitRes.ok) {
      const errBody = await submitRes.text().catch(() => '');
      return sourceError(provider, displayName, httpErrorCode(submitRes.status) === 'NO_DATA' ? 'UNKNOWN_ERROR' : httpErrorCode(submitRes.status), {
        errorMessage: `urlscan.io submission failed: HTTP ${submitRes.status}. ${errBody.slice(0, 120)}`,
        apiUrl: `${URLSCAN_BASE}/scan/`
      });
    }
    const submitData = await submitRes.json();
    const uuid = submitData && submitData.uuid;
    if (!uuid) {
      return sourceError(provider, displayName, 'UNKNOWN_ERROR', { errorMessage: 'urlscan.io did not return a scan UUID.', apiUrl: `${URLSCAN_BASE}/scan/` });
    }

    // Poll for the result (404 until the scan finishes). Polls are reads of
    // our own scan, not new scans, so they are not charged to the budget.
    const resultUrl = `${URLSCAN_BASE}/result/${encodeURIComponent(uuid)}/`;
    let result = null;
    for (let attempt = 0; attempt < 10; attempt++) {
      await new Promise((r) => setTimeout(r, 3000));
      const pollRes = await fetchWithTimeout(resultUrl, { headers: { 'API-Key': apiKey } });
      if (pollRes.status === 404) continue;
      if (!pollRes.ok) break;
      result = await pollRes.json();
      break;
    }
    if (!result) {
      return sourceError(provider, displayName, 'TIMEOUT', {
        errorMessage: 'urlscan.io scan result not available yet. Open the scan link later.',
        apiUrl: resultUrl,
        data: { scanLink: `https://urlscan.io/result/${encodeURIComponent(uuid)}/` }
      });
    }
    return normalizeUrlscanResult(url, uuid, result, { submitted: true });
  } catch (err) {
    return sourceError(provider, displayName, err, { apiUrl: `${URLSCAN_BASE}/scan/` });
  }
}

async function fetchURLhaus(url, apiKey) {
  const provider = 'urlhaus';
  const displayName = 'URLhaus';
  const apiUrl = 'https://urlhaus-api.abuse.ch/v1/url/';

  if (!apiKey) {
    return sourceError(provider, displayName, 'API_KEY_MISSING', {
      errorMessage: 'abuse.ch Auth-Key not set', apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    });
  }
  if (!(await rateLimiter.acquire(provider))) {
    return rateLimitedSource(provider, displayName, { apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() } });
  }

  try {
    const body = new URLSearchParams({ url });
    const res = await fetchWithBackoff(apiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Auth-Key': apiKey },
      body: body.toString()
    });

    const data = await res.json();

    if (data.query_status === 'no_results') {
      return {
        provider, displayName, status: 'no_data',
        data: { queryStatus: 'not_found', threat: null, tags: [] },
        nodes: [], edges: [], cached: false,
        apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
      };
    }

    // 'offline'/'invalid_url'/etc. must not render as a clean (threat:null) card.
    if (data.query_status !== 'ok') {
      return {
        provider, displayName, status: 'error', data: null, nodes: [], edges: [],
        errorMessage: `URLhaus query_status: ${data.query_status}`, errorCode: 'UNKNOWN_ERROR',
        apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
      };
    }

    const threat = data.threat || null;
    const tags = Array.isArray(data.tags) ? data.tags : [];
    const urlStatus = data.url_status || null;
    const dateAdded = data.date_added || null;

    return {
      provider, displayName, status: 'success',
      data: { queryStatus: data.query_status, threat, tags: tags.join(', '), urlStatus, dateAdded },
      nodes: [], edges: [], cached: false,
      apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError(provider, displayName, err, {
      apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    });
  }
}

async function fetchPhishTank(url) {
  const provider = 'phishtank';
  const displayName = 'PhishTank';
  const apiUrl = 'https://checkurl.phishtank.com/checkurl/';

  if (!(await rateLimiter.acquire(provider))) {
    return rateLimitedSource(provider, displayName, { apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() } });
  }

  try {
    const body = new URLSearchParams({ url, format: 'json' });
    const res = await fetchWithBackoff(apiUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString()
    });

    const data = await res.json();
    const results = data.results || {};
    const inDatabase = results.in_database === true;
    const verified = results.verified === true;
    const phishId = results.phish_id || null;
    const verificationTime = results.verification_time || null;

    return {
      provider, displayName, status: 'success',
      data: { inDatabase, verified, phishId, verificationTime },
      nodes: [], edges: [], cached: false,
      apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError(provider, displayName, err, {
      apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    });
  }
}

async function fetchVirusTotalUrl(url, apiKey) {
  const provider = 'virustotal';
  const displayName = 'VirusTotal';

  if (!apiKey) {
    return sourceError(provider, displayName, 'API_KEY_MISSING', {
      errorMessage: 'No VirusTotal API key configured.',
      apiUrl: 'https://www.virustotal.com/api/v3/urls',
      metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    });
  }

  if (!(await rateLimiter.acquire(provider))) {
    return rateLimitedSource(provider, displayName, {
      apiUrl: 'https://www.virustotal.com/api/v3/urls',
      metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    });
  }

  const apiUrl = `https://www.virustotal.com/api/v3/urls/${vtUrlId(url)}`;
  try {
    const res = await fetchWithBackoff(apiUrl, { headers: { 'x-apikey': apiKey } });

    const json = await res.json();
    const attrs = json.data?.attributes || {};
    const stats = attrs.last_analysis_stats || {};
    const malicious = stats.malicious || 0;
    const suspicious = stats.suspicious || 0;
    const harmless = stats.harmless || 0;
    const undetected = stats.undetected || 0;
    const total = malicious + suspicious + harmless + undetected;
    const categories = attrs.categories ? Object.values(attrs.categories).join(', ') : '';
    const finalUrl = attrs.last_final_url || url;
    const title = attrs.title || '';

    return {
      provider, displayName, status: 'success',
      data: {
        detectionRatio: `${malicious}/${total}`,
        malicious, suspicious, harmless, undetected,
        categories, finalUrl: finalUrl !== url ? finalUrl : undefined, title
      },
      nodes: [], edges: [], cached: false,
      apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    };
  } catch (err) {
    return sourceError(provider, displayName, err, {
      apiUrl, metadata: { ttlSeconds: CACHE_TTL.url / 1000, fetchedAt: Date.now() }
    });
  }
}

function buildUrlSummary(sources) {
  let riskScore = 0;
  let verdict = 'unknown';
  const tags = [];

  const urlscan = sources.find((s) => s.provider === 'urlscan' && s.status === 'success');
  const urlhaus = sources.find((s) => s.provider === 'urlhaus' && s.status === 'success');
  const phishtank = sources.find((s) => s.provider === 'phishtank' && s.status === 'success');
  const vt = sources.find((s) => s.provider === 'virustotal' && s.status === 'success');

  // PhishTank — verified phish = immediate high risk
  if (phishtank?.data?.verified) {
    riskScore = Math.max(riskScore, 90);
    tags.push('phishing');
    verdict = 'malicious';
  } else if (phishtank?.data?.inDatabase) {
    riskScore = Math.max(riskScore, 60);
    tags.push('phishing-suspected');
  }

  // URLhaus — known malware URL
  if (urlhaus?.data?.threat) {
    riskScore = Math.max(riskScore, 85);
    tags.push('malware');
    if (urlhaus.data.threat !== 'unknown') tags.push(urlhaus.data.threat.toLowerCase());
    verdict = 'malicious';
  }

  // urlscan.io verdict
  if (urlscan?.data) {
    const score = urlscan.data.score || 0;
    riskScore = Math.max(riskScore, Math.min(100, score));
    if (urlscan.data.verdict === 'malicious') verdict = 'malicious';
    else if (urlscan.data.verdict === 'suspicious' && verdict === 'unknown') verdict = 'suspicious';
    if (urlscan.data.categories) {
      urlscan.data.categories.split(',').map((c) => c.trim()).filter(Boolean).forEach((c) => tags.push(c));
    }
  }

  // VirusTotal detection ratio
  if (vt?.data) {
    const mal = vt.data.malicious || 0;
    const total = (vt.data.malicious || 0) + (vt.data.suspicious || 0) +
      (vt.data.harmless || 0) + (vt.data.undetected || 0);
    if (total > 0) {
      const vtRisk = Math.round((mal / total) * 100);
      riskScore = Math.max(riskScore, vtRisk);
      if (mal > 0) {
        tags.push(`vt:${mal}/${total}`);
        if (verdict === 'unknown') verdict = mal >= 3 ? 'malicious' : 'suspicious';
      }
    }
  }

  if (verdict === 'unknown' && riskScore === 0) verdict = 'clean';

  return {
    verdict,
    confidence: Math.min(1, riskScore / 100),
    tags: [...new Set(tags)],
    riskScore
  };
}

async function runUrlAgent(url, options = {}) {
  const [keys, providerPrefs] = await Promise.all([
    new Promise((resolve) =>
      chrome.storage.local.get(['urlscanApiKey', 'virustotalApiKey', 'abusechApiKey'], resolve)
    ),
    getEnabledProviders()
  ]);

  const isEnabled = (pid) => providerPrefs[pid] !== false;

  const tasks = [
    isEnabled('urlscan')    ? fetchURLscan(url, keys.urlscanApiKey)         : Promise.resolve(null),
    isEnabled('urlhaus')    ? fetchURLhaus(url, keys.abusechApiKey)          : Promise.resolve(null),
    isEnabled('phishtank')  ? fetchPhishTank(url)                           : Promise.resolve(null),
    isEnabled('virustotal') ? fetchVirusTotalUrl(url, keys.virustotalApiKey) : Promise.resolve(null)
  ];

  const settledResults = await Promise.allSettled(tasks);
  const sources = settledResults
    .filter((r) => r.status === 'fulfilled' && r.value)
    .map((r) => r.value);
  const successful = sources.filter((s) => s.status === 'success');
  const nodes = dedupeById(
    sources.flatMap((s) => (Array.isArray(s.nodes) ? s.nodes : []))
  );
  const edges = dedupeById(
    sources.flatMap((s) => (Array.isArray(s.edges) ? s.edges : []))
  );

  const summary = buildUrlSummary(sources);

  return {
    ioc: url,
    iocType: 'url',
    status: successful.length ? 'success' : 'error',
    sources,
    nodes,
    edges,
    summary,
    timestamp: Date.now(),
    metadata: {
      sourcesQueried: sources.length,
      sourcesSucceeded: successful.length
    }
  };
}

// Chrome-only side panel: pin the runtime options to the ?panel=1 layout so
// the panel always opens with the narrow layout, and re-apply the persisted
// toolbar-click preference — setPanelBehavior is browser runtime state that
// resets on every browser restart. Firefox has no chrome.sidePanel (and the
// Firefox build strips the manifest key).
function configureSidePanel() {
  if (!chrome.sidePanel?.setOptions) return;
  chrome.sidePanel.setOptions({ path: 'popup.html?panel=1', enabled: true }).catch(() => {});
  chrome.storage.local.get(['socSettings'])
    .then((res) => {
      if (res?.socSettings?.actionOpensPanel) {
        chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
      }
    })
    .catch(() => {});
}

// Installation and setup handler
chrome.runtime.onInstalled.addListener(async (details) => {
  // On first install, set default settings
  if (details.reason === 'install') {
    chrome.storage.local.set({
      socSettings: {
        autoAnalyze: true,
        contextMenu: true,
        installedDate: new Date().toISOString()
      }
    });
  }

  // Always set up context menus on installation or update
  setupContextMenus();
  configureSidePanel();
});

// NOTE: no floating-window restore on onInstalled/onStartup. A browser quit
// never fires windows.onRemoved for the floating window, so a persisted
// "isOpen" flag stayed true forever and the popout auto-opened on every
// browser launch. The floating window now opens only on user action
// (toolbar button / toggleFloat); only its geometry is persisted.

// Service-worker restarts never re-fire onInstalled, so re-pin the side
// panel options on every top-level startup too.
configureSidePanel();

// Function to set up all context menus
function setupContextMenus() {
  chrome.contextMenus.removeAll(() => {
    // Main analyze option
    chrome.contextMenus.create({
      id: 'analyze-selection',
      title: 'Analyze with SOC Toolkit',
      contexts: ['selection']
    });


  // Separator
  chrome.contextMenus.create({
    id: 'separator1',
    type: 'separator',
    contexts: ['selection']
  });

  // OSINT lookups (top-level for quick access)
  chrome.contextMenus.create({
    id: 'lookup-virustotal',
    title: 'Lookup in VirusTotal',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'lookup-alienvault',
    title: 'Lookup in OTX (AlienVault)',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'lookup-abuseipdb',
    title: 'Check in AbuseIPDB',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'lookup-ipinfo',
    title: 'Check in ipinfo.io',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'lookup-ipaddressto',
    title: 'Check in IPAddress.to',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'lookup-mitre',
    title: 'Lookup MITRE ATT&CK',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'lookup-blockchain',
    title: 'Check Crypto Address',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'separator-osint-end',
    type: 'separator',
    contexts: ['selection']
  });

  // Text Processing submenu
  chrome.contextMenus.create({
    id: 'text-processing',
    title: 'Text Processing',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'defang-iocs',
    parentId: 'text-processing',
    title: 'Defang IOCs (copy to clipboard)',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'extract-iocs',
    parentId: 'text-processing',
    title: 'Extract IOCs Only',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'url-decode',
    parentId: 'text-processing',
    title: 'URL Decode',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'generate-hash',
    parentId: 'text-processing',
    title: 'Generate Hash (SHA1/SHA256)',
    contexts: ['selection']
  });

  // CyberChef Recipes submenu
  chrome.contextMenus.create({
    id: 'cyberchef-recipes',
    title: 'Security Recipes (CyberChef)',
    contexts: ['selection']
  });
  // Create organized submenus to avoid a giant list
  chrome.contextMenus.create({
    id: 'cyberchef-malware',
    parentId: 'cyberchef-recipes',
    title: 'Malware Analysis',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'cyberchef-exif',
    parentId: 'cyberchef-recipes',
    title: 'Image / EXIF Tools',
    contexts: ['selection']
  });

  chrome.contextMenus.create({
    id: 'cyberchef-formatting',
    parentId: 'cyberchef-recipes',
    title: 'Data Formatting',
    contexts: ['selection']
  });

  // Basic encode/decode and general helpers (keep top-level for quick access)
  chrome.contextMenus.create({ id: 'decode-base64', parentId: 'cyberchef-recipes', title: 'Decode Base64', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'encode-base64', parentId: 'cyberchef-recipes', title: 'Encode Base64', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'decode-hex', parentId: 'cyberchef-recipes', title: 'Decode Hex', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'encode-hex', parentId: 'cyberchef-recipes', title: 'Encode Hex', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'decode-rot13', parentId: 'cyberchef-recipes', title: 'Decode ROT13', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'open-cyberchef', parentId: 'cyberchef-recipes', title: 'Open in CyberChef', contexts: ['selection'] });

  // --- Expand CyberChef Recipes, organized into submenus ---
  // OSINT / extraction helpers
  chrome.contextMenus.create({ id: 'cyberchef-extract-base64-inflate', parentId: 'cyberchef-recipes', title: 'Extract Base64, Inflate, Beautify', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-from-charcode', parentId: 'cyberchef-recipes', title: 'From CharCode', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-google-ei-timestamp', parentId: 'cyberchef-recipes', title: 'Google ei Timestamp Decode', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-extract-urls-ooxml', parentId: 'cyberchef-recipes', title: 'Extract URLs from OOXML', contexts: ['selection'] });

  // Malware Analysis submenu
  chrome.contextMenus.create({ id: 'cyberchef-gpp-password', parentId: 'cyberchef-malware', title: 'GPP Password Decrypt', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-extract-hex-hexdump', parentId: 'cyberchef-malware', title: 'Extract Hex / Hexdump', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-defeat-dosfuscation', parentId: 'cyberchef-malware', title: 'Defeat DOSfuscation', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-msfvenom-deob', parentId: 'cyberchef-malware', title: 'Deobfuscate MSF Venom PowerShell', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-cobaltstrike-config', parentId: 'cyberchef-malware', title: 'Parse Cobalt Strike Beacon Config', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'entropy-analysis', parentId: 'cyberchef-malware', title: 'Analyze Entropy', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'extract-strings', parentId: 'cyberchef-malware', title: 'Extract Readable Strings', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-reverse-substitute', parentId: 'cyberchef-malware', title: 'Reverse & Substitute', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-parse-sddl', parentId: 'cyberchef-malware', title: 'Parse SDDL', contexts: ['selection'] });

  // EXIF / image tools submenu
  chrome.contextMenus.create({ id: 'cyberchef-extract-exif', parentId: 'cyberchef-exif', title: 'Extract EXIF Data', contexts: ['selection'] });

  // Data formatting submenu
  chrome.contextMenus.create({ id: 'cyberchef-format-apache-log', parentId: 'cyberchef-formatting', title: 'Format Apache Access Log', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-decode-jwt', parentId: 'cyberchef-formatting', title: 'Decode JWT Token', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-decode-saml', parentId: 'cyberchef-formatting', title: 'Decode SAML Assertion', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-base45-decode', parentId: 'cyberchef-formatting', title: 'Base45 Decode', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-safelinks-decode', parentId: 'cyberchef-formatting', title: 'Decode Microsoft Safelinks', contexts: ['selection'] });
  chrome.contextMenus.create({ id: 'cyberchef-vtgrep', parentId: 'cyberchef-formatting', title: 'To VirusTotal Grep Query', contexts: ['selection'] });
  });
}

// Context menu click handler. `tab` is the tab the user right-clicked in;
// clipboard actions copy there rather than in whatever tab is active.
function handleContextMenuClick(info, tab) {
  const selectedText = info.selectionText;
  
  switch (info.menuItemId) {
    case 'analyze-selection':
      // Store the selected text for analysis
      pendingAnalysis = selectedText;
      chrome.storage.local.set({ pendingAnalysis });
      updateBadge(true);
      // openPopup can reject (e.g. another popup focused); the badge already
      // flags the pending analysis, so a failed open is not fatal.
      Promise.resolve(chrome.action.openPopup()).catch(() => {});
      break;
      
    case 'lookup-virustotal':
      openVirusTotalLookup(selectedText);
      break;
      
    case 'lookup-alienvault':
      openAlienVaultLookup(selectedText);
      break;
      
    case 'lookup-abuseipdb':
      openAbuseIPDBLookup(selectedText);
      break;
      
    case 'lookup-ipinfo':
      openIpInfoLookup(selectedText);
      break;

    case 'lookup-ipaddressto':
      openIpAddressToLookup(selectedText);
      break;

    case 'lookup-mitre':
      openMitreLookup(selectedText);
      break;
      
    case 'lookup-blockchain':
      openBlockchainLookup(selectedText);
      break;
      
    case 'defang-iocs':
      defangAndCopy(selectedText, tab);
      break;
      
    case 'extract-iocs':
      extractIOCsOnly(selectedText);
      break;
      
    case 'url-decode':
      urlDecodeText(selectedText, tab);
      break;
      
    case 'generate-hash':
      generateHashOfText(selectedText, tab);
      break;
      
    case 'decode-base64':
      decodeBase64Text(selectedText, tab);
      break;
      
    case 'decode-hex':
      decodeHexText(selectedText, tab);
      break;
      
    case 'encode-base64':
      encodeBase64Text(selectedText, tab);
      break;
      
    case 'encode-hex':
      encodeHexText(selectedText, tab);
      break;
      
    case 'decode-rot13':
      decodeROT13Text(selectedText, tab);
      break;

    // --- CyberChef Recipes ---
    case 'cyberchef-extract-base64-inflate':
      openCyberChefRecipe(selectedText, 'extract-base64-inflate');
      break;
    case 'cyberchef-from-charcode':
      openCyberChefRecipe(selectedText, 'from-charcode');
      break;
    case 'cyberchef-gpp-password':
      openCyberChefRecipe(selectedText, 'gpp-password');
      break;
    case 'cyberchef-google-ei-timestamp':
      openCyberChefRecipe(selectedText, 'google-ei-timestamp');
      break;
    case 'cyberchef-extract-hex-hexdump':
      openCyberChefRecipe(selectedText, 'extract-hex-hexdump');
      break;
    case 'cyberchef-reverse-substitute':
      openCyberChefRecipe(selectedText, 'reverse-substitute');
      break;
    case 'cyberchef-extract-urls-ooxml':
      openCyberChefRecipe(selectedText, 'extract-urls-ooxml');
      break;
    case 'cyberchef-extract-exif':
      openCyberChefRecipe(selectedText, 'extract-exif-data');
      break;
    case 'cyberchef-defeat-dosfuscation':
      openCyberChefRecipe(selectedText, 'defeat-dosfuscation');
      break;
    case 'cyberchef-parse-sddl':
      openCyberChefRecipe(selectedText, 'parse-sddl');
      break;
    case 'cyberchef-base45-decode':
      openCyberChefRecipe(selectedText, 'base45-decode');
      break;
    case 'cyberchef-safelinks-decode':
      openCyberChefRecipe(selectedText, 'safelinks-decode');
      break;
    case 'cyberchef-vtgrep':
      openCyberChefRecipe(selectedText, 'vtgrep');
      break;
    case 'cyberchef-decode-jwt':
      openCyberChefRecipe(selectedText, 'decode-jwt');
      break;
    case 'cyberchef-decode-saml':
      openCyberChefRecipe(selectedText, 'decode-saml');
      break;
    case 'cyberchef-format-apache-log':
      openCyberChefRecipe(selectedText, 'format-apache-log');
      break;
    case 'cyberchef-msfvenom-deob':
      openCyberChefRecipe(selectedText, 'msfvenom-deob');
      break;
    case 'cyberchef-cobaltstrike-config':
      openCyberChefRecipe(selectedText, 'cobaltstrike-config');
      break;
      
    case 'open-cyberchef':
      openInCyberChef(selectedText);
      break;
      
    case 'entropy-analysis':
      analyzeEntropy(selectedText, tab);
      break;
      
    case 'extract-strings':
      extractStrings(selectedText, tab);
      break;
  }
}
chrome.contextMenus.onClicked.addListener(handleContextMenuClick);

// Helper functions for context menu actions

// Map recipe keys to CyberChef recipe JSON (URL encoded)
const cyberchefRecipes = {
  'extract-base64-inflate': encodeURIComponent('[{"op":"Regular expression","args":["User defined","[a-zA-Z0-9+/=]{30,}",true,true,false,false,false,false,"List matches"]},{"op":"From Base64","args":["A-Za-z0-9+/=",true]},{"op":"Raw Inflate","args":[0,0,"Adaptive",false,false]},{"op":"Generic Code Beautify","args":[]}]'),
  'from-charcode': encodeURIComponent('[{"op":"Regular expression","args":["User defined","([0-9]{2,3}(,\\s|))+",true,true,false,false,false,false,"List matches"]},{"op":"From Charcode","args":["Comma",10]}]'),
  'gpp-password': encodeURIComponent('[{"op":"From Base64","args":["A-Za-z0-9+/=",true]},{"op":"To Hex","args":["None"]},{"op":"AES Decrypt","args":[{"option":"Hex","string":"4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b"},{"option":"Hex","string":""},"CBC","Hex","Raw",{"option":"Hex","string":""}]},{"op":"Decode text","args":["UTF16LE (1200)"]}]'),
  'google-ei-timestamp': encodeURIComponent('[{"op":"From Base64","args":["A-Za-z0-9-_=",true]},{"op":"To Hex","args":["None"]},{"op":"Take bytes","args":[0,8,false]},{"op":"Swap endianness","args":["Hex",4,true]},{"op":"From Base","args":[16]},{"op":"From UNIX Timestamp","args":["Seconds (s)"]}]'),
  'extract-hex-hexdump': encodeURIComponent('[{"op":"Regular expression","args":["User defined","[a-fA-F0-9]{200,}",true,true,false,false,false,false,"List matches"]},{"op":"From Hex","args":["Auto"]},{"op":"To Hexdump","args":[16,false,false]}]'),
  'reverse-substitute': encodeURIComponent('[{"op":"Reverse","args":["Character"]},{"op":"Find / Replace","args":[{"option":"Regex","string":"%"},"A",true,false,true,false]},{"op":"Find / Replace","args":[{"option":"Regex","string":"×"},"T",true,false,false,false]},{"op":"Find / Replace","args":[{"option":"Simple string","string":"÷"},"V",true,false,false,false]},{"op":"From Base64","args":["A-Za-z0-9+/=",true]},{"op":"To Hexdump","args":[16,false,false]}]'),
  'extract-urls-ooxml': encodeURIComponent('[{"op":"Unzip","args":["",false]},{"op":"Extract URLs","args":[false]},{"op":"Filter","args":["Line feed","http://schemas.\\openxmlformats.\\org/",true]},{"op":"Filter","args":["Line feed","http://schemas.\\microsoft.\\com/",true]},{"op":"Filter","args":["Line feed","http://purl.\\org/",true]},{"op":"Filter","args":["Line feed","http://www.\\w.\\org/",true]},{"op":"Defang URL","args":[true,true,true,"Valid domains and full URLs"]}]'),
  'defeat-dosfuscation': encodeURIComponent('[{"op":"Comment","args":["Strip CMD caret (^) obfuscation: t^h^i^s -> this"]},{"op":"Find / Replace","args":[{"option":"Simple string","string":"^"},"",true,false,true,false]},{"op":"Comment","args":["Strip PowerShell backtick (`) obfuscation: po`wer -> power"]},{"op":"Find / Replace","args":[{"option":"Simple string","string":"`"},"",true,false,true,false]},{"op":"Comment","args":["Extract IOCs from deobfuscated output"]},{"op":"Extract URLs","args":[false]},{"op":"Extract domains","args":[true]}]'),
  'parse-sddl': encodeURIComponent('[{"op":"Comment","args":["subsection for the content before the ACE strings"]},{"op":"Subsection","args":["(.*?)\\(.*",false,true,false]},{"op":"Comment","args":["Each \"G:\" and \"D:\" on its own line"]},{"op":"Find / Replace","args":[{"option":"Regex","string":"([GD]):"},"\\n$1:",true,false,true,false]},{"op":"Comment","args":["add separator"]},{"op":"Find / Replace","args":[{"option":"Regex","string":"$"},"\\n######\\n",true,false,false,false]},{"op":"Merge","args":[]},{"op":"Comment","args":["subsection for the ACE strings"]},{"op":"Subsection","args":["######\\n(.*)",false,true,false]},{"op":"Find / Replace","args":[{"option":"Simple string","string":")("},"\\n",true,false,true,false]},{"op":"Find / Replace","args":[{"option":"Regex","string":"\\n"},"",true,false,true,false]}]'),
  'base45-decode': encodeURIComponent('[{"op":"From Base45","args":[]}]'),
  'safelinks-decode': encodeURIComponent('[{"op":"Split","args":["?","\\n"]},{"op":"Split","args":["&","\\n"]},{"op":"Split","args":["=","\\n"]},{"op":"Regular expression","args":["User defined","url\\s([^\\s]+)",true,true,false,false,false,false,"List capture groups"]},{"op":"URL Decode","args":[]}]'),
  'vtgrep': encodeURIComponent('[{"op":"To Hex","args":["Space",0]},{"op":"Find / Replace","args":[{"option":"Regex","string":"^"},"content:{",true,false,true,false]},{"op":"Find / Replace","args":[{"option":"Regex","string":"$"},"}",true,false,true,false]}]'),
  'decode-jwt': encodeURIComponent('[{"op":"URL Decode","args":[true]},{"op":"Fork","args":[".","\\n",false]},{"op":"From Base64","args":["A-Za-z0-9+\/=",true,false]},{"op":"Filter","args":["Line feed","^{.*}$",false]},{"op":"JSON Beautify","args":["  ",false,true]}]'),
  'decode-saml': encodeURIComponent('[{"op":"URL Decode","args":[true]},{"op":"From Base64","args":["A-Za-z0-9+\/=",true,false]},{"op":"Raw Inflate","args":[0,0,"Adaptive",false,true]},{"op":"XML Beautify","args":["\\t"]}]'),
  'format-apache-log': encodeURIComponent('[{"op":"Regular expression","args":["User defined","^(\\\S+) \\S+ \\S+ \\[([^\\]]+)\\] \\\"(\\\S+) (.*?) (\\\S+)\\\" (\\d+) (\\d+) \\\"([^\\\"]*)\\\" \\\"([^\\\"]*)\\\"",true,true,false,false,false,false,"List capture groups"]},{"op":"Find / Replace","args":[{"option":"Regex","string":"^(.*)$"},"Client: $R0\\nTime: $R1\\nMethod: $R2\\nPath: $R3\\nProto: $R4\\nStatus: $R5\\nBytes: $R6\\nReferrer: $R7\\nUser-Agent: $R8",false,false,true,false]}]'),
  'msfvenom-deob': encodeURIComponent('[{"op":"From Base64","args":["A-Za-z0-9+/=",true]},{"op":"To Hex","args":["None"]}]'),
  // EXIF / image extraction (simple matcher for EXIF markers)
  'extract-exif-data': encodeURIComponent('[{"op":"Regular expression","args":["User defined","Exif|GPS|Orientation",true,true,false,false,false,false,"List matches"]}]'),
  'cobaltstrike-config': encodeURIComponent('[{"op":"To Hex","args":["None",0]},{"op":"Register","args":["([\\s\\S]*)",true,false,false]},{"op":"Regular expression","args":["User defined","(^(?:.*?)ffffff)",true,true,false,false,false,false,"List matches"]},{"op":"Find / Replace","args":[{"option":"Regex","string":"(..)"},"$1\\n",true,false,true,false]},{"op":"Add line numbers","args":[]},{"op":"Tail","args":["Line feed",1]},{"op":"Find / Replace","args":[{"option":"Regex","string":"(\\d+)"},"$1 4",true,false,true,false]},{"op":"Divide","args":["Space"]},{"op":"Find / Replace","args":[{"option":"Regex","string":"([0-9\\.]+)"},"$1 2",true,false,true,false]},{"op":"Sum","args":["Space"]},{"op":"Find / Replace","args":[{"option":"Regex","string":"(\\d+)"},"$1 4",true,false,true,false]}]'),
};

// Open CyberChef with a specific recipe and input
async function openCyberChefRecipe(text, recipeKey) {
  const recipe = Object.prototype.hasOwnProperty.call(cyberchefRecipes, recipeKey) ? cyberchefRecipes[recipeKey] : null;
  if (!recipe) {
    showNotification('CyberChef Error', `Unknown recipe: ${recipeKey}`);
    return;
  }
  try {
    const result = await chrome.storage.local.get(['cyberchefUrl']);
    const cyberchefUrl = result.cyberchefUrl || 'https://gchq.github.io/CyberChef';
    const maxLength = 1500;
    const truncatedText = text.length > maxLength ? text.substring(0, maxLength) + '...' : text;
    // CyberChef expects Base64 encoded input (UTF-8 -> Base64)
    const encodedInput = utf8ToBase64(truncatedText);
    const url = `${cyberchefUrl}/#recipe=${recipe}&input=${encodedInput}`;
    chrome.tabs.create({ url });
    if (text.length > maxLength) {
      showNotification('Text Truncated', `Input truncated to ${maxLength} characters for URL compatibility`);
    }
  } catch (e) {
    showNotification('CyberChef Error', 'Failed to open CyberChef with recipe');
  }
}
function openVirusTotalLookup(text) {
  const cleanText = text.trim();
  // URLs need the /gui/url/<base64url-id> report route; /gui/search 404s on the
  // encoded slashes. Everything else (IP/domain/hash) resolves fine via search.
  const url = /^https?:\/\//i.test(cleanText)
    ? `https://www.virustotal.com/gui/url/${vtUrlId(cleanText)}`
    : `https://www.virustotal.com/gui/search/${encodeURIComponent(cleanText)}`;
  chrome.tabs.create({ url });
}

function openAlienVaultLookup(text) {
  const cleanText = text.trim();
  // Detect IOC type for proper AlienVault endpoint
  let iocType = 'general';
  
  // Check if it's an IP address
  if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(cleanText)) {
    iocType = 'ip';
  }
  // Check if it's a hash (MD5, SHA1, SHA256)
  else if (/^[a-f0-9]{32}$/i.test(cleanText)) {
    iocType = 'file'; // MD5
  }
  else if (/^[a-f0-9]{40}$/i.test(cleanText)) {
    iocType = 'file'; // SHA1
  }
  else if (/^[a-f0-9]{64}$/i.test(cleanText)) {
    iocType = 'file'; // SHA256
  }
  // Check if it looks like a domain
  else if (/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(cleanText)) {
    iocType = 'domain';
  }
  // Check if it's a URL
  else if (/^https?:\/\//i.test(cleanText)) {
    iocType = 'url';
  }
  
  let url;
  switch (iocType) {
    case 'ip':
      url = `https://otx.alienvault.com/indicator/ip/${encodeURIComponent(cleanText)}`;
      break;
    case 'domain':
      url = `https://otx.alienvault.com/indicator/domain/${encodeURIComponent(cleanText)}`;
      break;
    case 'file':
      url = `https://otx.alienvault.com/indicator/file/${encodeURIComponent(cleanText)}`;
      break;
    case 'url':
      url = `https://otx.alienvault.com/indicator/url/${encodeURIComponent(cleanText)}`;
      break;
    default:
      // Use general search for unknown types
      url = `https://otx.alienvault.com/browse/global/pulses?q=${encodeURIComponent(cleanText)}`;
  }
  
  chrome.tabs.create({ url });
}

function openAbuseIPDBLookup(text) {
  const cleanText = text.trim();
  const url = `https://www.abuseipdb.com/check/${encodeURIComponent(cleanText)}`;
  chrome.tabs.create({ url });
}

function openIpInfoLookup(text) {
  const cleanText = text.trim();
  const url = `https://ipinfo.io/${encodeURIComponent(cleanText)}`;
  chrome.tabs.create({ url });
}

function openIpAddressToLookup(text) {
  const cleanText = text.trim();
  const url = `https://ipaddress.to/lookup/${encodeURIComponent(cleanText)}`;
  chrome.tabs.create({ url });
}

function openMitreLookup(text) {
  const cleanText = text.trim().toUpperCase();
  // Extract MITRE technique ID if present (format: T1234 or T1234.567)
  const mitreMatch = cleanText.match(/T\d{4}(?:\.\d{3})?/);
  if (mitreMatch) {
    // Sub-techniques use a path separator: T1055.001 -> T1055/001
    const url = `https://attack.mitre.org/techniques/${mitreMatch[0].replace('.', '/')}/`;
    chrome.tabs.create({ url });
  } else {
    showNotification('Invalid MITRE Technique', 'Format should be T1234 or T1234.567');
  }
}

function openBlockchainLookup(text) {
  const cleanText = text.trim();
  let url;
  
  // Check if it's a Bitcoin address (starts with 1, 3, or bc1)
  if (/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(cleanText) || /^bc1[a-z0-9]{39,59}$/i.test(cleanText)) {
    url = `https://www.blockchain.com/explorer/addresses/btc/${encodeURIComponent(cleanText)}`;
  }
  // Check if it's an Ethereum address (0x followed by 40 hex chars)
  else if (/^0x[a-fA-F0-9]{40}$/.test(cleanText)) {
    url = `https://etherscan.io/address/${encodeURIComponent(cleanText)}`;
  }
  // Otherwise, try generic blockchain explorers
  else {
    url = `https://www.blockchain.com/explorer/search?search=${encodeURIComponent(cleanText)}`;
  }
  
  chrome.tabs.create({ url });
}

function defangAndCopy(text, tab) {
  // Mirror popup.js SOCToolkit#defangText so the output round-trips through the
  // popup's refang, which expects [.] and [at] and protocol-anchored hxxp/fxp.
  // The old chain used bare /ftp/g (mangling words like "software") and [@]
  // (which the popup's refang does not reverse).
  const defanged = text
    .replace(/https:\/\//gi, 'hxxps://')
    .replace(/http:\/\//gi, 'hxxp://')
    .replace(/ftp:\/\//gi, 'fxp://')
    .replace(/\./g, '[.]')
    .replace(/@/g, '[at]');

  return copyAndNotify(defanged, tab, 'IOCs Defanged', 'Defanged IOCs copied to clipboard');
}

function extractIOCsOnly(text) {
  // Use the same IOC extraction logic from popup.js
  chrome.storage.local.set({
    pendingAction: 'extract-iocs',
    pendingText: text
  });
  Promise.resolve(chrome.action.openPopup()).catch(() => {});
}

function urlDecodeText(text, tab) {
  let decoded;
  try {
    decoded = decodeURIComponent(text);
  } catch (e) {
    showNotification('URL Decode Error', 'Invalid URL encoding');
    return Promise.resolve(false);
  }
  return copyAndNotify(decoded, tab, 'URL Decoded', 'Decoded text copied to clipboard');
}

async function generateHashOfText(text, tab) {
  let result;
  try {
    const encoder = new TextEncoder();
    const data = encoder.encode(text);
    
    // Generate SHA1 and SHA256 in parallel
    const [sha1Buffer, sha256Buffer] = await Promise.all([
      crypto.subtle.digest('SHA-1', data),
      crypto.subtle.digest('SHA-256', data)
    ]);
    
    // Convert buffers to hex strings more efficiently
    const sha1 = bufferToHex(sha1Buffer);
    const sha256 = bufferToHex(sha256Buffer);
    
    result = `SHA1: ${sha1}\nSHA256: ${sha256}`;
  } catch (e) {
    showNotification('Hash Error', 'Failed to generate hashes');
    return false;
  }
  return copyAndNotify(result, tab, 'Hashes Generated', 'SHA1 and SHA256 copied to clipboard');
}

// Helper function to convert buffer to hex string efficiently
function bufferToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  const hexParts = [];
  for (let i = 0; i < bytes.length; i++) {
    hexParts.push(bytes[i].toString(16).padStart(2, '0'));
  }
  return hexParts.join('');
}

// --- UTF-8 aware transform helpers (BG-12). Pure, throw on bad input. ---

// Bytes -> string. Valid UTF-8 decodes as text; anything else (binary
// payloads) falls back to one char per byte so nothing is silently lost.
function bytesToText(bytes) {
  let pct = '';
  for (let i = 0; i < bytes.length; i++) {
    pct += '%' + bytes[i].toString(16).padStart(2, '0');
  }
  try {
    return decodeURIComponent(pct);
  } catch (e) {
    let latin1 = '';
    for (let i = 0; i < bytes.length; i++) latin1 += String.fromCharCode(bytes[i]);
    return latin1;
  }
}

function base64ToText(text) {
  // Accept base64url and missing padding; whitespace is ignored.
  let b64 = String(text).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!b64 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new Error('Invalid Base64 encoding');
  b64 = b64.replace(/=+$/, '');
  if (b64.length % 4 === 1) throw new Error('Invalid Base64 length');
  b64 += '='.repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytesToText(bytes);
}

function textToBase64(text) {
  return utf8ToBase64(String(text));
}

function hexToText(text) {
  // Allow whitespace, 0x / \x prefixes and : or - byte separators.
  const hex = String(text).replace(/0x|\\x/gi, '').replace(/[\s:-]/g, '');
  if (!hex) throw new Error('No hex digits found');
  if (!/^[0-9a-fA-F]+$/.test(hex)) throw new Error('Invalid hex: only 0-9 and a-f are allowed');
  if (hex.length % 2 !== 0) throw new Error('Invalid hex: odd number of digits');
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  return bytesToText(bytes);
}

function textToHex(text) {
  return bufferToHex(new TextEncoder().encode(String(text)));
}

function decodeBase64Text(text, tab) {
  let decoded;
  try {
    decoded = base64ToText(text);
  } catch (e) {
    showNotification('Base64 Error', e.message || 'Invalid Base64 encoding');
    return Promise.resolve(false);
  }
  return copyAndNotify(decoded, tab, 'Base64 Decoded', 'Decoded text copied to clipboard');
}

function encodeBase64Text(text, tab) {
  let encoded;
  try {
    encoded = textToBase64(text);
  } catch (e) {
    showNotification('Base64 Error', 'Failed to encode text');
    return Promise.resolve(false);
  }
  return copyAndNotify(encoded, tab, 'Base64 Encoded', 'Encoded text copied to clipboard');
}

function decodeHexText(text, tab) {
  let decoded;
  try {
    decoded = hexToText(text);
  } catch (e) {
    showNotification('Hex Error', e.message || 'Invalid hex encoding');
    return Promise.resolve(false);
  }
  return copyAndNotify(decoded, tab, 'Hex Decoded', 'Decoded text copied to clipboard');
}

function encodeHexText(text, tab) {
  let encoded;
  try {
    encoded = textToHex(text);
  } catch (e) {
    showNotification('Hex Error', 'Failed to encode text');
    return Promise.resolve(false);
  }
  return copyAndNotify(encoded, tab, 'Hex Encoded', 'Encoded text copied to clipboard');
}

function decodeROT13Text(text, tab) {
  const decoded = text.replace(/[a-zA-Z]/g, char => {
    const base = char <= 'Z' ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - base + 13) % 26) + base);
  });
  return copyAndNotify(decoded, tab, 'ROT13 Decoded', 'Decoded text copied to clipboard');
}

async function openInCyberChef(text) {
  try {
    // Load custom CyberChef URL from settings
    const result = await chrome.storage.local.get(['cyberchefUrl']);
    const cyberchefUrl = result.cyberchefUrl || 'https://gchq.github.io/CyberChef';
    
    // Limit text length to prevent URL length issues (browsers typically support ~2000 chars)
    const maxLength = 1500; // Leave room for URL structure
    const truncatedText = text.length > maxLength ? text.substring(0, maxLength) + '...' : text;
    
    // CyberChef expects Base64 encoded input (UTF-8 -> Base64)
    const encodedInput = utf8ToBase64(truncatedText);
    const url = `${cyberchefUrl}/#input=${encodedInput}`;
    
    chrome.tabs.create({ url });
    
    // Notify user if text was truncated
    if (text.length > maxLength) {
      showNotification('Text Truncated', `Input truncated to ${maxLength} characters for URL compatibility`);
    }
  } catch (e) {
    showNotification('CyberChef Error', 'Failed to open CyberChef');
  }
}

function analyzeEntropy(text, tab) {
  const entropy = calculateEntropy(text);
  const result = `Text: ${text.substring(0, 50)}${text.length > 50 ? '...' : ''}\nEntropy: ${entropy.toFixed(4)}\nAnalysis: ${entropy > 4.5 ? 'High (possibly encrypted/encoded)' : entropy > 3.5 ? 'Medium' : 'Low (readable text)'}`;
  return copyAndNotify(result, tab, 'Entropy Analysis', 'Results copied to clipboard');
}

function calculateEntropy(str) {
  const freq = {};
  for (let char of str) {
    freq[char] = (freq[char] || 0) + 1;
  }
  
  let entropy = 0;
  const len = str.length;
  for (let char in freq) {
    const p = freq[char] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function extractStrings(text, tab) {
  // Extract readable ASCII strings (4+ characters)
  const strings = text.match(/[ -~]{4,}/g) || [];
  const result = strings.join('\n');
  return copyAndNotify(result, tab, 'Strings Extracted', `${strings.length} strings copied to clipboard`);
}

// Pages where extensions can never inject or write the clipboard.
const RESTRICTED_PAGE_RE = /^(chrome|edge|about|view-source|chrome-extension|moz-extension|devtools|data|blob):|^https:\/\/(chrome\.google\.com\/webstore|chromewebstore\.google\.com|addons\.mozilla\.org|microsoftedge\.microsoft\.com\/addons)/i;
const CLIPBOARD_REPLY_TIMEOUT_MS = 5000;

function getActiveTab() {
  return new Promise((resolve) => {
    try {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        void (chrome.runtime && chrome.runtime.lastError);
        resolve((tabs && tabs[0]) || null);
      });
    } catch (e) {
      resolve(null);
    }
  });
}

// Copy text through content.js in `tab` (the clicked tab; active tab as a
// fallback). Resolves { success, error }. Success only when content.js
// confirms the clipboard write resolved; no reply / lastError / timeout is a
// failure.
async function copyToClipboard(text, tab) {
  // Content script copies from the message payload below; the previous
  // storage.local write of `clipboardText` was never read and only left copied
  // text (which may include IOCs / page selection) sitting on disk.
  const target = tab && typeof tab.id === 'number' && tab.id >= 0 ? tab : await getActiveTab();
  if (!target || typeof target.id !== 'number' || target.id < 0) {
    return { success: false, error: 'No tab to copy in' };
  }
  if (target.url && RESTRICTED_PAGE_RE.test(target.url)) {
    return { success: false, error: 'This page does not allow extensions' };
  }
  try {
    await ensureContentScript(target.id);
  } catch (err) {
    return { success: false, error: err && err.message ? err.message : String(err) };
  }
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => { if (!settled) { settled = true; resolve(value); } };
    const timer = setTimeout(() => finish({ success: false, error: 'No reply from page' }), CLIPBOARD_REPLY_TIMEOUT_MS);
    try {
      chrome.tabs.sendMessage(target.id, { action: 'copyToClipboard', text }, (reply) => {
        clearTimeout(timer);
        const lastError = chrome.runtime && chrome.runtime.lastError;
        if (lastError) {
          finish({ success: false, error: lastError.message || String(lastError) });
          return;
        }
        if (reply && reply.success === true) {
          finish({ success: true });
        } else {
          finish({ success: false, error: (reply && reply.error) || 'Copy not confirmed by page' });
        }
      });
    } catch (err) {
      clearTimeout(timer);
      finish({ success: false, error: err && err.message ? err.message : String(err) });
    }
  });
}

// Copy, then notify with the real outcome.
async function copyAndNotify(text, tab, title, message) {
  const res = await copyToClipboard(text, tab);
  if (res.success) {
    showNotification(title, message);
    return true;
  }
  console.warn('SOC Toolkit: clipboard copy failed:', res.error);
  showNotification('Copy Failed', 'This page does not allow the extension to copy to the clipboard. Try again on a regular web page, or use the popup.');
  return false;
}

function showNotification(title, message) {
  chrome.notifications.create({
    type: 'basic',
    iconUrl: 'icons/icon48.png',
    title,
    message
  });
}

// Message handling
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'getPendingAnalysis') {
    (async () => {
      // Fall back to the storage copy: the MV3 service worker can be killed
      // between the context-menu click and the popup opening, which would wipe
      // the in-memory global. Always clear the storage copy so selected page
      // text is not left on disk.
      let text = pendingAnalysis;
      if (!text) {
        const stored = await new Promise((r) => chrome.storage.local.get(['pendingAnalysis'], r));
        text = stored.pendingAnalysis || null;
      }
      pendingAnalysis = null;
      await new Promise((r) => chrome.storage.local.remove(['pendingAnalysis'], r));
      updateBadge(false);
      sendResponse({ text: text || null });
    })();
    return true;
  }

  if (request.action === 'agentEnrich' && request.ioc) {
    (async () => {
      try {
        const res = await runAgent(request.iocType || 'ip', request.ioc, request.options || {});
        sendResponse(res);
      } catch (err) {
        sendResponse({ status: 'error', errorMessage: err.message });
      }
    })();
    return true;
  }
  
  if (request.action === 'toggleFloat') {
    handleFloatingWindow(sendResponse);
    return true; // Keep the message channel open for async response
  }

  if (request.action === 'getRateLimitStatus') {
    (async () => {
      await rateLimiter.ensureLoaded();
      const status = {};
      for (const [provider, limit] of Object.entries(RATE_LIMITS)) {
        const log = rateLimiter.requestLog.get(provider) || [];
        const now = Date.now();
        const recent = log.filter(ts => now - ts < limit.window);
        status[provider] = {
          used: recent.length,
          limit: limit.requests,
          window: limit.window,
          resetInMs: recent.length > 0 ? Math.max(0, Math.min(...recent) + limit.window - now) : 0
        };
      }
      sendResponse({ status });
    })();
    return true;
  }

  // Explicit, user-clicked live urlscan.io scan (enrichment only searches).
  if (request.action === 'urlscanSubmit') {
    (async () => {
      try {
        const url = typeof request.url === 'string' ? request.url.trim() : '';
        const st = await new Promise((resolve) => chrome.storage.local.get(['urlscanApiKey'], resolve));
        const res = await submitURLscan(url, st.urlscanApiKey);
        if (res.status === 'success') {
          // Drop the cached "nothing found" URL aggregate so the next
          // enrichment picks the new scan up.
          await new Promise((resolve) => chrome.storage.local.remove([`agent2_url_url_${url}`], resolve));
        }
        sendResponse(res);
      } catch (err) {
        sendResponse(sourceError('urlscan', 'urlscan.io', err));
      }
    })();
    return true;
  }

  // Passive DNS enrichment handler (VirusTotal fallback to web UI)
  if (request.action === 'passiveDnsEnrich') {
    (async () => {
      const domain = typeof request.domain === 'string' ? request.domain.trim().toLowerCase() : '';
      if (!isValidDomain(domain)) {
        sendResponse({ error: 'Invalid domain name', errorCode: 'INVALID_IOC' });
        return;
      }
      try {
        const cachedKey = `pdns_cache_${domain}`;
        const cache = await new Promise(resolve => chrome.storage.local.get([cachedKey], resolve));
        const cached = cache[cachedKey];
        const now = Date.now();
        // Use cache if fresh (24h)
        if (cached && cached.timestamp && (now - cached.timestamp) < CACHE_LIMITS.lookupTtlMs) {
          sendResponse({ provider: cached.provider, records: cached.records, cached: true });
          return;
        }

        const st = await new Promise(resolve => chrome.storage.local.get(['virustotalApiKey'], resolve));
        const apiKey = st.virustotalApiKey;

        if (!apiKey) {
          // No API key -> open VirusTotal web UI for manual lookup
          openVirusTotalLookup(domain);
          sendResponse({ fallback: 'web', opened: true });
          return;
        }

        // Same 4/min budget as the agent path; fall back to the web UI when spent.
        if (!(await rateLimiter.acquire('virustotal'))) {
          openVirusTotalLookup(domain);
          sendResponse({ fallback: 'web', opened: true, reason: 'rate_limited' });
          return;
        }

        // Call VirusTotal Domain resolutions endpoint
        const url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}/resolutions`;
        const resp = await fetchWithBackoff(url, { headers: { 'x-apikey': apiKey } });
        const j = await resp.json();
        const records = [];
        if (j && j.data && Array.isArray(j.data)) {
          for (const item of j.data) {
            const attrs = item.attributes || {};
            // VT returns { ip_address, last_seen } in attributes for resolutions
            records.push({ ip: attrs.ip_address || attrs.value || null, lastSeen: attrs.last_seen || null });
          }
        }

        // Cache normalized result
        await setCacheEntry(cachedKey, { provider: 'virustotal', records, timestamp: Date.now() });

        sendResponse({ provider: 'virustotal', records });
      } catch (err) {
        console.error('Passive DNS enrichment error:', err);
        // On error, open web UI
        openVirusTotalLookup(domain);
        sendResponse({ fallback: 'web', opened: true, error: err.message, errorCode: errorCodeFor(err) });
      }
    })();
    return true; // Keep message channel open for async response
  }

  // ASN enrichment for IPs (VirusTotal when keyed, ipinfo.io otherwise)
  if (request.action === 'asnEnrich') {
    (async () => {
      const rawIp = typeof request.ip === 'string' ? request.ip.trim() : '';
      if (!isValidIP(rawIp)) {
        sendResponse({ error: 'Invalid IP address', errorCode: 'INVALID_IOC' });
        return;
      }
      if (isPrivateIP(rawIp)) {
        sendResponse({ error: 'Private/internal IP addresses are not enriched.', errorCode: 'PRIVATE_IP' });
        return;
      }
      const ip = normalizeIP(rawIp);
      try {
        const cachedKey = `asn_cache_${ip}`;
        const cache = await new Promise(resolve => chrome.storage.local.get([cachedKey], resolve));
        const cached = cache[cachedKey];
        const now = Date.now();
        if (cached && cached.timestamp && (now - cached.timestamp) < CACHE_LIMITS.lookupTtlMs) {
          sendResponse({ cached: true, asn: cached.asn });
          return;
        }
        // Prefer VirusTotal if API key present for richer ASN/prefix/registry info
        const cfg = await new Promise(resolve => chrome.storage.local.get(['virustotalApiKey', 'ipinfoApiKey'], resolve));
        const vtKey = cfg.virustotalApiKey;
        let asn = null;
        if (vtKey) {
          // Same 4/min budget as the agent path; fall back to the web UI when spent.
          if (!(await rateLimiter.acquire('virustotal'))) {
            openVirusTotalLookup(ip);
            sendResponse({ fallback: 'web', opened: true, reason: 'rate_limited' });
            return;
          }
          try {
            const vtUrl = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;
            const vtResp = await fetchWithBackoff(vtUrl, { headers: { 'x-apikey': vtKey } });
            const vj = await vtResp.json();
            const attrs = (vj && vj.data && vj.data.attributes) || {};
            // network is a CIDR string and the RIR is a sibling attribute.
            if (attrs.asn || attrs.as_owner) {
              asn = {
                number: attrs.asn ? `AS${attrs.asn}` : null,
                name: attrs.as_owner || null,
                prefix: attrs.network || null,
                registry: attrs.regional_internet_registry || null
              };
            }
          } catch (e) {
            console.warn('VirusTotal ASN lookup failed, falling back to ipinfo', e);
          }
        }

        // Fallback to ipinfo if VT didn't return ASN info. Same limiter and
        // stored token as the agent path.
        if (!asn) {
          if (!(await rateLimiter.acquire('ipinfo'))) {
            openIpInfoLookup(ip);
            sendResponse({ fallback: 'web', opened: true, reason: 'rate_limited' });
            return;
          }
          const url = `https://ipinfo.io/${encodeURIComponent(ip)}/json`;
          const headers = { Accept: 'application/json' };
          if (cfg.ipinfoApiKey) headers.Authorization = `Bearer ${cfg.ipinfoApiKey}`;
          const resp = await fetchWithBackoff(url, { headers });
          const j = await resp.json();
          if (j && j.org) {
            // ipinfo returns neither announced prefix nor registry — don't fake
            // them from the looked-up IP / country code.
            const m = j.org.match(/AS(\d+)\s*(.*)/);
            if (m) {
              asn = { number: `AS${m[1]}`, name: (m[2] || '').trim(), prefix: null, registry: null };
            } else {
              asn = { number: null, name: j.org, prefix: null, registry: null };
            }
          }
        }

        // Cache only hits: caching {asn:null} would blank ASN lookups for 24h
        // after a single transient failure.
        if (asn) {
          await setCacheEntry(cachedKey, { asn, timestamp: Date.now() });
        }
        sendResponse({ asn });
      } catch (err) {
        console.error('ASN enrichment error:', err);
        openIpInfoLookup(ip);
        sendResponse({ fallback: 'web', opened: true, error: err.message, errorCode: errorCodeFor(err) });
      }
    })();
    return true;
  }

  // No handler matched: return false so the message channel closes immediately
  // instead of being held open (which hangs any sender awaiting sendResponse).
  return false;
});

// Inject content.js into a tab on demand (used by snippet overlay + selected-text
// features). Throws when injection is impossible (PDF viewer, store pages,
// view-source:, file: without access) so callers cannot report false success.
async function ensureContentScript(tabId) {
  if (typeof tabId !== 'number' || tabId < 0) {
    throw new Error('No injectable tab');
  }
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      files: ['content.js']
    });
    return true;
  } catch (err) {
    const msg = err && err.message ? err.message : String(err);
    console.warn('SOC Toolkit: content script injection failed:', msg);
    throw new Error(`Cannot access this page: ${msg}`);
  }
}

// Command handler
chrome.commands.onCommand.addListener((command) => {
  // Note: '_execute_action' is a reserved command — Chrome opens the popup
  // itself and never delivers it to onCommand, so there is no branch for it.
  if (command === 'toggle-snippets') {
    // Toggle snippet expansion in active tab (inject content.js first; do not auto-inject on every page)
    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
      if (!tabs || !tabs[0]) return;
      const tabId = tabs[0].id;
      try {
        if (tabs[0].url && /^chrome:|^about:|^edge:/.test(tabs[0].url)) return; // can't inject into chrome:// pages
        await ensureContentScript(tabId);
        chrome.tabs.sendMessage(tabId, { action: 'toggleSnippets' }, (response) => {
          if (chrome.runtime.lastError) {
            console.error('Snippet toggle failed:', chrome.runtime.lastError.message);
          }
        });
      } catch (err) {
        console.error('toggle-snippets failed:', err);
      }
    });
  }
});

// Floating window state management
async function saveFloatingWindowState() {
  try {
    await chrome.storage.local.set({ floatingWindowState });
  } catch (error) {
    console.error('Error saving floating window state:', error);
  }
}

async function loadFloatingWindowState() {
  try {
    const result = await chrome.storage.local.get(['floatingWindowState']);
    if (result.floatingWindowState) {
      floatingWindowState = { ...floatingWindowState, ...result.floatingWindowState };
    }
  } catch (error) {
    console.error('Error loading floating window state:', error);
  }
}

// Floating window id lives in session storage (fallback local) so a
// service-worker restart still knows which window is ours; listeners are
// registered at top level so they survive restarts too (BG-9).
const FLOATING_WINDOW_ID_KEY = 'floatingWindowId';
let floatingWindowId = null;
let floatingWindowIdLoaded = null;

function loadFloatingWindowId() {
  if (!floatingWindowIdLoaded) {
    floatingWindowIdLoaded = new Promise((resolve) => {
      try {
        sessionStorageArea().get([FLOATING_WINDOW_ID_KEY], (res) => {
          const id = res && res[FLOATING_WINDOW_ID_KEY];
          if (floatingWindowId === null && typeof id === 'number') floatingWindowId = id;
          resolve(floatingWindowId);
        });
      } catch (e) {
        resolve(floatingWindowId);
      }
    });
  }
  return floatingWindowIdLoaded.then(() => floatingWindowId);
}

function setFloatingWindowId(id) {
  floatingWindowId = typeof id === 'number' ? id : null;
  const area = sessionStorageArea();
  if (floatingWindowId === null) {
    return new Promise((resolve) => area.remove([FLOATING_WINDOW_ID_KEY], () => {
      void (chrome.runtime && chrome.runtime.lastError);
      resolve();
    }));
  }
  return storageSet(area, { [FLOATING_WINDOW_ID_KEY]: floatingWindowId });
}

// Does the window still exist? Without windows.get we cannot tell, so trust it.
async function floatingWindowExists(id) {
  if (typeof id !== 'number') return false;
  if (!chrome.windows.get) return true;
  try {
    const win = await chrome.windows.get(id);
    return !!win;
  } catch (e) {
    return false;
  }
}

// Floating window management
async function handleFloatingWindow(sendResponse) {
  try {
    // Close the existing floating window if it is really still open.
    const existingId = await loadFloatingWindowId();
    if (existingId !== null) {
      if (await floatingWindowExists(existingId)) {
        await setFloatingWindowId(null);
        try {
          await chrome.windows.remove(existingId);
        } catch (e) {
          // Already gone between the check and the remove: treat as closed.
        }
        sendResponse({ success: true, action: 'closed' });
        return;
      }
      // Stale id (window closed while the worker was asleep): forget it.
      await setFloatingWindowId(null);
    }

    // Create new floating window at the last saved geometry (the service
    // worker may have restarted since the bounds were recorded).
    await loadFloatingWindowState();
    const window = await chrome.windows.create({
      url: chrome.runtime.getURL('popup.html?float=1'),
      type: 'popup',
      width: floatingWindowState.width,
      height: floatingWindowState.height,
      left: floatingWindowState.left,
      top: floatingWindowState.top,
      focused: true
    });

    await setFloatingWindowId(window.id);
    sendResponse({ success: true, windowId: window.id, action: 'opened' });
  } catch (error) {
    console.error('Error creating floating window:', error);
    sendResponse({ success: false, error: error.message });
  }
}

// Window closed handler (top level: survives worker restarts).
chrome.windows.onRemoved.addListener((windowId) => {
  loadFloatingWindowId().then((id) => {
    if (id !== null && id === windowId) setFloatingWindowId(null);
  });
});

// Persist geometry of our floating window. Chrome-only API: Firefox has no
// windows.onBoundsChanged, so there the window reopens at the last geometry
// saved by Chrome or the default.
if (chrome.windows.onBoundsChanged && chrome.windows.onBoundsChanged.addListener) {
  chrome.windows.onBoundsChanged.addListener((win) => {
    loadFloatingWindowId().then((id) => {
      if (!win || id === null || win.id !== id) return;
      floatingWindowState.width = win.width;
      floatingWindowState.height = win.height;
      floatingWindowState.left = win.left;
      floatingWindowState.top = win.top;
      saveFloatingWindowState();
    });
  });
}

// Badge setup
chrome.action.setBadgeBackgroundColor({ color: '#3b82f6' });

function updateBadge(hasPending) {
  chrome.action.setBadgeText({ text: hasPending ? '!' : '' });
}
