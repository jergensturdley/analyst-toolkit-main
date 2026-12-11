# QA audit: v0.6.2

Scope: `main` at 838658d. Method: code read plus Node probes that load the real
`popup.js` / `background.js` through `tests/popup_harness.js` and
`tests/background_harness.js`. "Verified" means reproduced; everything else
was found by reading the code. IDs are referenced by the fix branches.

## Background (`background.js`)

- **BG-1 (high)** Partial aggregates cached for the full TTL. Aggregate
  status is `success` if any one source succeeded, so errored sources
  (RATE_LIMIT_EXCEEDED, NETWORK_ERROR, API_KEY_*) are cached for 24h (IP) or
  7d (domain). Verified with VT budget exhausted: `agent2_domain_*` cached
  with `virustotal:error:RATE_LIMIT_EXCEEDED`. Contradicts docs/ENRICHMENT.md.
- **BG-2 (high)** `fetchWithBackoff` catches its own thrown HTTP error and
  retries every status. Verified: VT 404 makes 3 fetches; 401 too. Only
  429 and 5xx (and network errors) should retry. `Retry-After` is unbounded.
- **BG-3 (high)** Rate limiter: check-then-record after `await`, so parallel
  calls all pass (verified 10 concurrent VT calls vs 4/min budget). Throws
  skip `recordRequest`. State is an in-memory Map, reset on every worker
  restart. `fetchIpAddressTo` makes 2 calls and records 1. MalwareBazaar and
  crt.sh have no limiter.
- **BG-4 (medium)** `passiveDnsEnrich` / `asnEnrich` skip `isValidDomain` /
  `isValidIP` and the private-IP check. Verified: `asnEnrich {ip:'10.0.0.5'}`
  fetched ipinfo.io. Non-string input throws inside the catch, no
  sendResponse. The ipinfo fallback skips the limiter and the ipinfo key.
- **BG-5 (medium)** abuse.ch (MalwareBazaar, URLhaus) calls send no
  `Auth-Key` header, which abuse.ch now requires (UNVERIFIED live). 401 is
  then retried (BG-2) and reported as API_KEY_INVALID instead of missing.
- **BG-6 (medium)** Clipboard context-menu actions (copy defanged, etc.)
  report success when injection failed (PDF viewer, Web Store,
  view-source:, file:). `ensureContentScript` returns false instead of
  throwing; no `lastError` check; uses the active tab instead of the clicked
  `tab`.
- **BG-7 (medium)** Storage: `pdns_cache_*` and `asn_cache_*` never pruned;
  the `agent2_` cap counts entries not bytes (can exceed 10 MB quota); no
  `set()` checks `lastError`; `setCachedAgentResult` reads `get(null)` on every
  write.
- **BG-8 (medium)** urlscan submits a live scan for every URL enrichment,
  including auto-enrich. urlscan fetches the attacker URL (tip-off,
  one-time tokens). `uuid` interpolated unencoded into the poll URL.
- **BG-9 (medium)** Floating window id and its listeners live in globals
  registered inside the handler; lost on worker restart (second window opens,
  bounds stop saving).
- **BG-10 (low)** `isValidIP` accepts `2001:db8::1]@evil.com/x#` (verified).
  `isPrivateIP` misses multicast, 240/4, 198.18/15, documentation ranges,
  IPv6 ULA/link-local. Hash / IPv6 values not normalized for cache keys.
- **BG-11 (low)** Error taxonomy: no fetch timeout (TIMEOUT only from urlscan
  polling); crt.sh network failure reported as `no_data`; JSON parse errors
  mapped to NETWORK_ERROR; missing key is `no_data` for some providers and
  `error` for others; unsupported type has no errorCode; unreachable
  `if (!resp.ok)` branches after `fetchWithBackoff`.
- **BG-12 (low)** Transform helpers: `encodeBase64Text` uses `btoa` (throws on
  non-Latin-1); base64/hex decode return Latin-1 not UTF-8; bad hex silently
  becomes NUL; `encodeHexText` emits UTF-16 code units.
- **BG-13 (low)** Dead code: no sender for `highlightIOCs`; unused recipes
  (`morse-code`, `malware-extract-strings`, `malware-pe-imports`,
  `format-json-pretty`); unknown recipe key yields `recipe=undefined`.
  ENRICHMENT.md lists Hybrid Analysis which is not implemented.

## Content script (`content.js`) and manifest

- **CS-1 (high)** Keyboard handler never checks `event.isTrusted`. Page JS can
  synthesize Ctrl+Alt+S / Ctrl+Alt+L once the script is injected, enabling
  snippets and rendering `.soc-snippet-list` into the page DOM where the page
  can read snippet names and previews. Even user-opened panels are readable.
- **CS-2 (medium)** `highlightIOCsOnPage` walks text inside
  `<script>/<style>/<textarea>`, contenteditable and SVG; wrapping breaks pages.
  `toLowerCase()` length changes (`'İ'`) shift offsets. `clearHighlights`
  normalizes page elements.
- **CS-3 (low)** Listener replies success before async clipboard copy
  finishes; macOS Ctrl+Option makes `event.key` not `'s'`; toggle races the
  async settings load on first injection; read-modify-write of `socSettings`
  can clobber concurrent popup writes.
- **MF-1 (low)** `toggle-snippets` command default Ctrl/Cmd+Shift+T collides
  with the browser's reopen-closed-tab.

## Popup UI (`popup.js`, `popup.html`, `triage_prompt.js`)

- **UI-1 (high)** `escapeHtml` throws on non-strings. An imported snippet with
  a numeric name or object content kills async `init()` on every open
  (verified): OSINT sources not rendered, pending analysis skipped, TLDs never
  load.
- **UI-2 (high)** `checkPendingAnalysis()` runs before `loadTlds()`, so
  context-menu analysis uses the 23-TLD fallback. Verified:
  `evil.xyz login.top a.online b.club c.com d.shop` yields only `c.com`.
- **UI-3 (high)** Regex tester runs user patterns on the main thread on every
  keystroke with no time limit. Verified `(a+)+$` blocks 4.8s.
- **UI-4 (medium)** Consent modal: Enter anywhere (including on Deny) grants
  consent; no focus trap.
- **UI-5 (medium)** Escape globally calls `clearIOCs()` and deletes
  `savedIOCInput` / `lastAnalysisResults`, including Escape meant for the
  graph context menu, editors and dropdowns. No undo.
- **UI-6 (medium)** Pasted input persisted to `chrome.storage.local` on every
  keystroke, unencrypted, no TTL or opt-out; `analyzeIOCs` overwrites the
  analyst's defanged original with refanged text; writes unchecked.
- **UI-7 (medium)** Ask-AI prompt: pasted `"""` closes the context fence
  (verified); no untrusted-data instruction; IOCs are live (refanged);
  context over 2000 chars dropped silently (verified).
- **UI-8 (medium)** Custom OSINT URL scheme validated only on save. A stored
  `javascript:alert({{IOC}})` renders as a live href (verified). `http://`
  allowed.
- **UI-9 (medium)** Ctrl+Enter handled globally: analyzes the IOC box from any
  textarea and can trigger auto-enrich. No Cmd+Enter on macOS.
- **UI-10 (low)** Regex tester double-escapes capture groups (`&amp;`).
- **UI-11 (low)** Obsidian export always "Category: unknown" (export rows are
  `{value,type}` only).
- **UI-12 (low)** Rate-limit status rows insert values without escaping.
- **UI-13 (low)** Alt+1..4 compares `e.key` (macOS yields `¡`, `™`): use
  `e.code`. `switchTab` never updates `aria-selected`. ~20 unlabeled controls
  (popup.html around 2499, 2503, 2530, 2532, 2638, 2692-2693, 2786-2794,
  2863-2873, 2894).
- **UI-14 (low)** Unchecked async: storage writes without callbacks; a
  synchronous throw from `sendMessage` in `_batchEnrich` leaves the progress
  toast forever.
- **UI-15 (low)** Doc drift: FEATURES.md still describes Investigation Notes,
  snippet tags, template variables, an adaptive context menu, Ctrl+Enter "in
  input field", "no automatic external connections" (auto-enrich exists).
  Settings shortcut list swaps Snippets/Tools vs code. `popup.js:4` points
  `escapeHtml` at a stale line. CLAUDE.md says v0.5.

## IOC extraction (`popup.js` patterns + `extractIOCs` and helpers)

All verified by probe.

- **EX-1 (high)** URLs keep trailing punctuation: `http://b.com/y)`,
  `http://e.com/r;`, `http://a.com/x.`, `a.ps1')` from PowerShell lines.
  Balanced parens inside the path (`/a(b)c`) must still be kept.
- **EX-2 (high)** Domain suppression uses substring `includes`: `evil.com`
  dropped when `https://notevil.com/x` is present; an email suppresses its
  own domain and also unrelated ones (`evil.com` dropped by
  `admin@corp-evil.com`). Should compare exact hostnames.
- **EX-3 (high)** Performance: 1.5 MB log took 18 s (`results.some` per
  domain match is O(n*m)); 60k-char dot run 3.8 s; 80 KB hex run 3.2 s on the
  unanchored IPv6 candidate regex; 200 KB in the cmdline analyzer 40 s.
- **EX-4 (medium)** Defang gaps: `hxxps[:]//evil[.]com/x` loses the URL;
  `evil(.)org`, `1.1.1[,]1`, `h**p`, `[/]` not handled.
- **EX-5 (medium)** `http://user:pass@evil.com/p` -> URL `http://user` plus
  bogus email `pass@evil.com`.
- **EX-6 (medium)** IDN: `https://exämple.com/` -> `https://ex` plus domain
  `mple.com`.
- **EX-7 (medium)** Non-http schemes (ftp, tcp, smb, ws, ldap, stratum+tcp)
  reduced to a bare host; defang/refang of ftp URL loses the URL.
- **EX-8 (medium)** CIDR `185.220.101.0/24` -> single network IP; `1.2.3.4:4444`
  loses the port.
- **EX-9 (low)** False positives: version `2.3.4.5` as IPv4 when preceded by
  "version"/"build"/"v"; `readme.md`, `config.sh`, `libssl.so` as domains;
  `T5000` as MITRE (techniques are T1xxx); `::` as IPv6; JA3 labelled MD5;
  uppercase URL/host not case-normalized for dedupe.

### New indicator types (gap analysis)

A Windows 4688 alert and an AWS line produced zero IOCs.

High value, low false-positive: file paths (Windows, UNC, Unix, `%ENV%`
forms); filenames with risky extensions; registry keys; IP:port; CIDR; non-http
URL schemes; cloud (`s3://`, Azure blob, GCS URLs, AWS ARNs, `AKIA` access key
IDs, EC2 instance ids); webhook / exfil endpoints (Discord webhooks, `t.me/`,
pastebin, transfer.sh); bare v3 `.onion`; Windows SIDs; GUID/CLSID.

Medium (label/context-aware): SHA384, ssdeep, TLSH; imphash / JA3 / JA3S by
label, JA4; user-agents; certificate thumbprints/serials; `key=value` alert
fields (User, Hostname, ParentImage, ProcessId); ASN; ATT&CK TA/S/G ids; CWE;
XMR/LTC/TRX/BCH; mining pool URLs; named pipes; Message-ID; JWT.

Decode, not new types: integer/hex/octal IPv4 normalized; base64 blobs decoded
and mined.

## Command-line analyzer

- **CL-1 (medium)** Only the first base64 blob decoded, one level deep. A
  benign blob before the real `-e` payload hides `cradle-combo` (verified).
- **CL-2 (medium)** Coverage gaps, each scored clean/0 (verified):
  `rundll32 C:\Users\Public\x.dll,Entry`; `wmic shadowcopy delete`;
  `wevtutil cl Security`; `ntdsutil ... ifm`; `reg save HKLM\SAM`;
  `Set-MpPreference -DisableRealtimeMonitoring` / `Add-MpPreference
  -ExclusionPath`; psexec; rclone to mega; python `pty.spawn`; `ssh -R`;
  xmrig / stratum; `/etc/sudoers` append; `ld.so.preload`; `chmod u+s`; macOS
  `launchctl load ~/Library/LaunchAgents`; `xattr -d com.apple.quarantine`.
  Under-weighted: `net localgroup administrators x /add` and
  `nltest /domain_trusts` (low recon only).
- **CL-3 (low)** False positive: `git commit -m "...invoke-expression..."`
  fires `ps-iex`.

## Feature opportunities (ranked)

1. Extraction off the main thread with size limits; privacy setting for
   pasted input.
2. Allowlists / known-good suppression (internal ranges, own domains, major
   infra), per type.
3. Exports carrying enrichment (STIX 2.1, MISP), defanged by default.
4. Redaction and prompt preview before Ask-AI.
5. Named investigations (save, restore, compare) replacing Notes.
6. New IOC types above, plus a type picker on custom OSINT sources.
7. MD5 in file hashing; RDAP/WHOIS domain age and DoH resolution.
8. Custom OSINT placeholders beyond `{{IOC}}` (raw, base64, defanged).
