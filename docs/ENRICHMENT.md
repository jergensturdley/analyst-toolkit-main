# Enrichment Architecture

How IOC enrichment works in SOC Analyst Toolkit: providers per IOC type, the
normalized result format, caching, rate limiting, error handling, consent,
and the checklist for adding a new provider. All enrichment runs in the MV3
service worker (`background.js`); the popup only renders results.

## Current providers

| IOC type | Providers (in fetch order) | API key |
|---|---|---|
| IP | ipinfo.io, AbuseIPDB, IPAddress.to, Scamalytics, VirusTotal | ipinfo (optional), AbuseIPDB, Scamalytics (username + key + node); IPAddress.to and VirusTotal-fallback paths keyless |
| Hash | VirusTotal, MalwareBazaar | VirusTotal; MalwareBazaar needs the abuse.ch Auth-Key (`abusechApiKey`) |
| URL | urlscan.io (search only), VirusTotal, URLhaus, PhishTank | urlscan, VirusTotal; URLhaus needs the abuse.ch Auth-Key; PhishTank keyless |
| Domain | VirusTotal (resolutions + reputation), crt.sh (certificate SANs), RDAP (registration/age), DNS (DoH current resolution) | VirusTotal; crt.sh, RDAP and DNS keyless |

Keyless providers work with zero configuration. When a keyed provider has no
key its fetch is skipped and the source reports `status: 'error'`,
`errorCode: 'API_KEY_MISSING'` (no network call). abuse.ch (MalwareBazaar and
URLhaus) requires a free per-user Auth-Key, sent as the `Auth-Key` header.

**urlscan.io never scans during enrichment.** A live scan makes urlscan fetch
the (possibly attacker-controlled) URL, which can tip off the operator or burn
one-time links. Enrichment only searches existing scans
(`/api/v1/search/?q=task.url:"<url>" OR page.url:"<url>"`) and, on a hit,
reads that scan's `/api/v1/result/<uuid>/` for verdicts. When nothing is
found the source is `no_data` with `canSubmit: true`; the popup can then
offer a button that sends `urlscanSubmit` (explicit user click only).

### RDAP (domain registration)

`fetchRdap` (background.js, `// === f-enrich ===` block) queries
`https://rdap.org/domain/<domain>`. rdap.org is a bootstrap redirector: it
answers `302` to the authoritative registry RDAP server (e.g.
`rdap.verisign.com`, `rdap.publicinterestregistry.org`, `rdap.nominet.uk`,
`pubapi.registry.google`). Those servers send `Access-Control-Allow-Origin: *`
(RFC 7480 section 5.6), so the redirected request succeeds as an ordinary CORS
fetch and only `https://rdap.org/*` needs a host permission. We chose this over
shipping the IANA bootstrap (`data.iana.org/rdap/dns.json`) plus a fixed list
of registry hosts: the bootstrap maps to hundreds of hosts, and listing the top
registries would still leave the long tail unreachable while widening the
permission prompt. A registry without CORS fails as `NETWORK_ERROR`.

- Data: `registered`, `ageDays`, `newlyRegistered` (< 30 days), `registrar`,
  `status`, `nameservers`, `expires`, `lastChanged`, and `queriedDomain` when a
  parent name answered
- Subdomains: registries 404 on `www.example.com`, so a 404 retries the parent
  name (up to 4 names, never fewer than two labels); each try costs a slot
- Nothing found: `no_data` / `NO_DATA`. A non-object body: `PARSE_ERROR`.
  A 401/403 is reported as `UNKNOWN_ERROR` ("RDAP server refused the
  request"), not `API_KEY_INVALID`: the service is keyless. rdap.org's
  Cloudflare front end returns 403 to non-browser User-Agents such as Node's
  `node`, which browsers never send
- Summary: `domainAgeDays`, `registered`, `newlyRegistered` and the tag
  `newly-registered`. The verdict is not changed
- Cache: its own entry `agent2_rdap_domain_<domain>` for 7 days (success and
  `no_data`), so a short-TTL aggregate (e.g. VirusTotal key missing) does not
  re-query RDAP

### DNS (DNS-over-HTTPS)

`fetchDnsResolution` resolves A, AAAA, MX, NS and TXT (one request each) via
`https://cloudflare-dns.com/dns-query?name=<d>&type=<T>` with
`accept: application/dns-json`. A failed query (network, HTTP error, or rcode
other than NOERROR/NXDOMAIN) is retried per type against
`https://dns.google/resolve?name=<d>&type=<T>`; `data.resolver` says which
answered.

- Data: `a`, `aaaa`, `mx`, `ns`, `txt` (TXT character-strings unquoted and
  joined, trailing dots stripped, CNAME chain answers dropped), `resolver`,
  `nxdomain`, `failedTypes` when some types failed
- NXDOMAIN / no records: `no_data`. Every type failed: `error` with the
  classified code. Some types failed: `success` with `errorMessage`
- Graph: each A/AAAA answer is an `ip` node (id = the IP, so it merges with
  VirusTotal passive DNS) with a `resolves-to` edge from the domain. IPs are
  not enriched automatically; the user can right-click and "Enrich IP".
  Private answers carry `properties.private: true` and `runAgent` refuses them
  (`PRIVATE_IP`)
- Summary: `currentIPs` and tag `DNS:<n>`
- Cache: `agent2_dns_domain_<domain>` for 1 hour (only when every type
  answered); the domain aggregate keeps its normal TTL

## Flow

```
popup.js                     background.js                       provider
  │  agentEnrich {ioc, type}    │                                  │
  │ ──────────────────────────► │ consent already gated in popup   │
  │                             │ ├─ cache hit? → return cached    │
  │                             │ ├─ rate limiter allows?          │
  │                             │ ├─ fetchWithBackoff ────────────►│
  │                             │ ├─ normalize to source format    │
  │                             │ ├─ cache under agent2_* key      │
  │ ◄──── aggregated result ────┘                                  │
  │ render per-source facts, source cards, graph nodes              │
```

Message-router actions (see `background.js` `onMessage`):

- `agentEnrich` , full per-type enrichment (`runAgent` dispatches to
  `runIpAgent` / `runHashAgent` / `runDomainAgent` / `runUrlAgent`)
- `passiveDnsEnrich` , domain → resolving IPs (VirusTotal), cached under `pdns_cache_*`
- `asnEnrich` , IP → network CIDR, prefix, registry (VirusTotal, ipinfo fallback), cached under `asn_cache_*`
- `urlscanSubmit` , `{ action: 'urlscanSubmit', url }` submits an unlisted
  urlscan.io scan and polls for the result; replies with one urlscan source
  result. Only for an explicit user click, never from enrichment

`passiveDnsEnrich` / `asnEnrich` validate their input (`isValidDomain` /
`isValidIP`) and always reply: `{ error, errorCode: 'INVALID_IOC' }`, or
`'PRIVATE_IP'` for non-public IPs, which are never sent anywhere.

## Normalized result format

Each provider returns one source result; the agent aggregates them.

```javascript
// Per source (what a fetchXxx() returns):
{
  provider: 'abuseipdb',          // lowercase identifier
  displayName: 'AbuseIPDB',
  status: 'success',              // success | error | no_data
  cached: false,
  data: { abuseConfidenceScore: 85, countryCode: 'CN', /* provider-specific */ },
  nodes: [ /* graph nodes: geo_*, asn_* */ ],
  edges: [ /* graph edges: edge_<ip>_geo, edge_<ip>_asn */ ],
  errorMessage: null,
  errorCode: null,                // see error taxonomy
  apiUrl: 'https://api.abuseipdb.com/...',
}

// Aggregated (what the popup receives):
{
  ioc: '1.2.3.4',
  iocType: 'ip',
  sources: [ /* the per-source results above */ ],
  summary: {
    verdict: 'malicious',         // clean | suspicious | malicious | unknown
    confidence: 0.85,             // 0..1
    tags: ['vpn', 'datacenter'],  // lowercase flag tags
    riskScore: 85,                // 0..100
  },
  metadata: { enrichmentTime: 342, sourcesQueried: 2, sourcesSucceeded: 2 },
}
```

### What the UI shows

The popup does not display `summary.verdict` or `summary.riskScore`. Rows,
the enrichment panel, toasts, exports and saved cases show what each source
reported, attributed to it (`features/evidence.js`, `SocEvidence.factsLine`):
`VT 12/70 · AbuseIPDB 85% · URLhaus: listed`, or "no data". The input is an
alert another security tool raised; the toolkit adds no rating of its own.
`summary` is kept for compatibility (old case files, tests).

### Internal summary score chain (IP, not displayed)

First contributor wins; later sources only fill gaps:

1. **AbuseIPDB** `abuseConfidenceScore` (≥75 malicious, ≥40 suspicious, else clean)
2. **VirusTotal** detection ratio raises the score if higher; sets verdict only from unknown/clean
3. **IPAddress.to** `fraud_score` , only when AbuseIPDB contributed nothing
4. **Scamalytics** score, only when neither AbuseIPDB nor IPAddress.to contributed

Flag sources (`is_vpn`, `is_proxy`, `is_tor`, `is_hosting`, `is_datacenter`,
`blacklisted`) always merge into `summary.tags` regardless of who won the score.

Node/edge ids are stable across providers (`geo_<ip>`, `asn_<num>`,
`edge_<ip>_geo`) so `dedupeById` merges sources into one graph instead of
duplicating nodes.

## Caching

- **Location**: `chrome.storage.local`
- **Keys**: `agent2_<agentId>_<iocType>_<ioc>` (plus `pdns_cache_<domain>`, `asn_cache_<ip>`).
  IOCs are normalized first: domains and hashes lowercase, IPv6 in RFC 5952
  form (lowercase, compressed)
- **TTL** (`CACHE_TTL` in background.js): ip 24h, domain 7d, hash 7d, url 6h, email 7d, certificate 30d;
  `pdns_cache_*` / `asn_cache_*` 24h
- **What is cached** (`agentCacheTtlFor`):
  - every source succeeded or returned `no_data`: full TTL
  - at least one source succeeded but another is in `status: 'error'`
    (RATE_LIMIT_EXCEEDED, NETWORK_ERROR, TIMEOUT, API_KEY_*, PARSE_ERROR, ...):
    10 minutes only (`PARTIAL_CACHE_TTL_MS`), so a transient failure is not
    pinned for a day
  - no source succeeded: not cached
  - saving or changing any API key drops the short-TTL entries at once
  - ASN lookups cache only hits
- **Caps** (`CACHE_LIMITS`): 1000 `agent2_` entries, 500 each of
  `pdns_cache_` / `asn_cache_`, and about 4 MB total (JSON length) across all
  three; oldest entries go first, expired ones before that
- **Pruning** runs at most every 5 minutes or every 25 writes (not a
  `get(null)` per write). A write that fails (`chrome.runtime.lastError`,
  e.g. quota) is logged, triggers an immediate prune and is retried once
- Cache hits return with `cached: true`; the UI shows the fetched age
- Users can clear stored data from Settings

## Rate limiting

`RATE_LIMITS` in background.js, one bucket per provider. `rateLimiter.acquire`
checks and reserves slots with no `await` in between, so concurrent requests
cannot overshoot, and it charges one slot per real HTTP call (IPAddress.to
lookup + score = 2, VirusTotal domain resolutions + details = 2, urlscan
search + result read = 2). The timestamp log is persisted to
`chrome.storage.session` (falls back to `chrome.storage.local` where session
storage is missing) and reloaded on first use after a service-worker restart.
Retries inside `fetchWithBackoff` are not charged separately.

| Provider | Budget | Backoff on limit |
|---|---|---|
| abuseipdb | 1,000 / day | 5 min |
| ipinfo | 50,000 / day | 1 min |
| virustotal | 4 / min | 15 min |
| urlscan | 100 / day | 1 min |
| urlhaus | 500 / day | 1 min |
| phishtank | 500 / day | 1 min |
| ipaddressto | 500 / day | 1 min |
| scamalytics | 5,000 / 30 days | 1 min |
| malwarebazaar | 1,000 / day | 1 min |
| crtsh | 60 / hour | 5 min |
| rdap | 10 / 10 s (rdap.org's published Cloudflare limit) | 1 min |
| dns | 1,000 / hour (5 per domain, +1 per Google fallback) | 1 min |

Transport-level resilience is `fetchWithBackoff` (background.js): every
attempt has a 15 s deadline (`FETCH_TIMEOUT_MS`, 30 s for crt.sh) that
aborts the request and surfaces as `TIMEOUT` (not retried). Only network
errors, 429 and 5xx are retried (3 attempts); `Retry-After` is honoured in
both delta-seconds and HTTP-date form, capped at 60 s, otherwise exponential
backoff capped at 30 s. Any other HTTP status is thrown at once with
`.status`. When a provider is exhausted, the agent falls back (next provider,
cached result, or web UI) instead of failing the whole enrichment.

## Error taxonomy

`errorCodeFor` classifies whatever a provider fetch throws (HTTP status via
`httpErrorCode`, timeout, JSON parse failure, network failure); `sourceError`
builds the source result. A source with `NO_DATA` has `status: 'no_data'`;
every other code has `status: 'error'`.

| Code | Meaning |
|---|---|
| `API_KEY_MISSING` | No key configured for a keyed provider (no request made) |
| `API_KEY_INVALID` | Provider rejected the key (401/403) |
| `RATE_LIMIT_EXCEEDED` | Local budget spent, 429, or provider-side credit exhaustion |
| `NETWORK_ERROR` | Fetch failed / DNS / offline (also crt.sh, which used to say `no_data`) |
| `TIMEOUT` | Request exceeded its deadline, or a submitted urlscan scan did not finish in time |
| `PARSE_ERROR` | Provider answered with a body that is not valid JSON |
| `INVALID_IOC` | IOC failed pre-flight validation, never sent to the provider |
| `PRIVATE_IP` | Non-public IP, never enriched: RFC 1918, 0/8, 100.64/10, 127/8, 169.254/16, 192.0.0/24, documentation (192.0.2/24, 198.51.100/24, 203.0.113/24), 198.18/15, 224/4, 240/4, 255.255.255.255; IPv6 `::`, `::1`, fc00::/7, fe80::/10, ff00::/8, 2001:db8::/32, IPv4-mapped, any zone id |
| `UNSUPPORTED_TYPE` | `agentEnrich` called with an IOC type that has no agent |
| `NO_DATA` | Provider answered but had nothing (404 or empty result; not an error) |
| `UNKNOWN_ERROR` | Anything else (other HTTP statuses, unexpected app-level status) |

## Consent & privacy

- Enrichment is user-initiated; every entry point goes through
  `_ensureConsent('enrichment')` in the popup (first-run consent modal)
- **Auto-enrich is off by default.** When enabled, it enriches only the first
  5 IOCs per type after an analysis; the rest wait behind "Enrich remaining (N)"
  in the Actions menu
- API keys live only in `chrome.storage.local`; never logged, masked in the UI
- Only the IOC value is sent to providers, no page context, no notes
- The consent state can be reviewed and reset in Settings

## Adding a provider

1. **Fetch + normalize**, `fetchXxx()` in background.js returning the source
   result shape above (status/data/errorCode; add graph nodes/edges only if
   they belong on the shared graph)
2. **Wire into the agent**, call it from the matching `run<Type>Agent`, and
   if it produces a score, extend `build<Type>Summary` (respect the existing
   fallback chain)
3. **Rate limit**, add a `RATE_LIMITS` entry and call
   `await rateLimiter.acquire(id, <number of HTTP calls>)` before fetching
4. **Settings**, key inputs under the provider id (`<provider>ApiKey`); a
   missing key returns `API_KEY_MISSING` without a request, and the key must
   be added to `API_KEY_STORAGE_KEYS` (background.js) so saving it drops
   short-TTL cache entries,
   enable/disable toggle in the provider toggle list (`providerToggle_<id>`)
5. **OSINT link**, add the web-UI lookup in `generateOSINTLinks` (popup.js)
   so every IOC row links out even without a key
6. **Tests**, fetch/normalize tests in `tests/verify_background.js` (fetch is
   stubbed by the harness); summary-chain tests in `tests/verify_features.js`
   against the real `buildIpSummary`. Mock shapes belong in the test, not in
   a parallel copy of production code
7. **Docs**, provider table above, docs/FEATURES.md, CHANGELOG

## Not implemented (roadmap candidates)

- Email agent: MX/SPF validation, HaveIBeenPwned breach checks (needs key +
  explicit privacy warning, querying reveals the address)
- Certificate agent: crt.sh CT-log expansion into domain nodes
- Shodan / Censys port and service data (paid/keys)
- Export connectors: MISP, STIX/TAXII, SIEM formats
- Per-provider TTL overrides in Settings
