# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

SOC Analyst Toolkit — a Manifest V3 Chrome extension (also built for Firefox; current version in `manifest.json`) for SOC analysts. Extracts IOCs from selected text, generates OSINT lookup links, manages snippets, opens selected text in CyberChef. Extraction is local; the network is only used for OSINT links, enrichment (on demand or opt-in auto-enrich, consent-gated) and Ask AI (clipboard + a tab the user opens).

There is no build/bundle step. A `package.json` exists but only to pull in Playwright for the store-screenshot script under `scripts/`; the extension source itself is plain JS/CSS served as-is.

## Commands

```bash
# Run the offline test suites (Node, ~no setup)
npm test   # tests/verify_features.js + tests/verify_popup.js + tests/verify_background.js + tests/verify_popup_audit.js

# Build store packages (clean tree required)
#   scripts/build-store-package.sh            → dist/soc-analyst-toolkit-<v>.zip (Chrome)
#   scripts/build-store-package.sh firefox    → dist/soc-analyst-toolkit-firefox-<v>.xpi
#     (same source; manifest patched to event-page background + gecko settings,
#      and the Chrome-only side_panel key is stripped — Firefox has no sidePanel API)

# Release (manual):
#   0. Bump the version EVERYWHERE in one commit — CI fails `npm test` if any drifts:
#        manifest.json, package.json, popup.html #versionLabel fallback,
#        CHANGELOG.md (turn [Unreleased] into the dated release section),
#        STORE_LISTING.md (header + Version History row)
#      then tag v<v> and push the tag.
#   1. Build both packages above (clean tree required), then upload by hand:
#     Chrome: dist/soc-analyst-toolkit-<v>.zip → Web Store dashboard
#     AMO:    dist/soc-analyst-toolkit-firefox-<v>.xpi
#   (The release.yml tag-push workflow was removed — CWS OAuth refresh-token
#   maintenance wasn't worth the automated staged upload. ci.yml still runs
#   tests on push/PR.)

# Load the extension in Chrome
#   chrome://extensions → enable Developer mode → "Load unpacked" → select this directory.
# Changes are picked up via the service-worker reload button; popup.js/html edits require closing+reopening the popup.
```

No linter, formatter, or bundler is configured. All three suites load the real `popup.js`/`background.js` into Node `vm` sandboxes (through `tests/popup_harness.js` and `tests/background_harness.js`) with DOM/chrome/fetch stubs, so every behavior test runs against production code. There is no parallel mock of the extraction pipeline, extend the harness suites, not a copy.

## File map

| File | Role |
|---|---|
| `manifest.json` | MV3 manifest: permissions, commands, content/background/popup wiring, `side_panel` (Chrome-only — the Firefox build strips the key) |
| `popup.html` / `popup.js` | The toolbar popup UI. The `SOCToolkit` class owns state, IOC parsing, OSINT link generation, graph rendering, snippets, settings, Ask-AI panel, command-line heuristics (`CMDLINE_RULES`) |
| `background.js` | MV3 service worker. Owns cross-origin fetch (popup can't fetch directly), `RateLimiter` (background.js:51), cache I/O, the central `chrome.runtime.onMessage` router (background.js:2199), context menus, notifications |
| `triage_prompt.js` | Ask AI prompt builder (UMD: loaded by popup.html before popup.js, `require`d by tests). Defangs IOCs by default and fences pasted context with a random per-prompt id |
| `features/allowlist.js` | Context labels + allowlist matcher (`globalThis.SocAllowlist`: CDN, Cloud, Vendor, Internal, Reserved, Shared hosting, Allowlist; `lowPriority` decides suppression). Plain script loaded by popup.html before `triage_prompt.js`, `require`d by tests. popup.js glue is the `// === allowlist:` block |
| `features/evidence.js` | Attributed enrichment facts (`globalThis.SocEvidence`): "VT 12/70 · AbuseIPDB 85%". The UI never shows `summary.verdict`/`riskScore`; rows, panel, toasts, exports and cases use this |
| `regex_worker.js` | Web Worker for the Tools tab regex tester; the popup terminates it after 500 ms so catastrophic patterns cannot freeze the UI |
| `content.js` | Injected **on demand** via `chrome.scripting.executeScript` (`ensureContentScript` in background.js) — there is no `content_scripts` block in the manifest, so it is not auto-injected into every page. Handles `copyToClipboard` (replies only after the clipboard write settles), `toggleSnippets`, page-snippet UI (closed shadow root, trusted events only). Listens via its own `chrome.runtime.onMessage` |
| `tlds.js` | TLD allow-list used for domain extraction |
| `vis-network.js` | Vendored graph viz library (the popup's IOC graph) |
| `css/`, `icons/`, `webfonts/` | Static assets for the popup UI |
| `tests/verify_features.js` | Node-based IOC parser/regex smoke tests against the real `popup.js` + `background.js` via the VM harnesses |
| `tests/popup_harness.js` / `tests/verify_popup.js` | VM loader for the real `popup.js` and the behavior tests that drive it (dedupe, IPv6 extraction, row actions, settings, snippets, export) |
| `tests/background_harness.js` / `tests/verify_background.js` | VM loader for the real `background.js` (fetch-stubbed) and the enrichment-agent tests (error taxonomy, VT shapes, URLhaus status, cache eviction, rate budget) |
| `docs/ENRICHMENT.md` | Enrichment design doc (providers per IOC type, result format, caching, rate limits, error taxonomy), read before touching enrichment code |
| `FEATURES.md`, `UPGRADE_GUIDE.md`, `CHANGELOG.md` | User-facing/upgrade docs |
| `docs/superpowers/` | Design specs and implementation plans (e.g. Ask AI + QA/security/UX work) — current planned-but-not-shipped work lives here |

## Architecture

Three execution contexts, connected by `chrome.runtime` messages. Each context owns its own globals; nothing is shared in memory.

```
┌─────────────┐  chrome.runtime.sendMessage  ┌──────────────────┐
│   popup     │ ───────────────────────────► │   background.js  │
│  (SOCTool-  │ ◄─────────────────────────── │   service worker │
│   kit)      │       sendResponse           │  fetch / cache / │
└─────┬───────┘                               │  rate-limit      │
      │ chrome.tabs.sendMessage /            └─────────┬────────┘
      │ chrome.runtime.sendMessage to tab              │
      ▼                                                │
┌─────────────┐                                        │
│ content.js  │  page DOM access (selection, highlight)│
│  (selected  │ ◄───────────────────────────────────────┘
│   text)     │
└─────────────┘
```

**Why the background service worker owns the network**: MV3 popups cannot perform arbitrary cross-origin fetches, and CORS would block OSINT APIs anyway. All outbound HTTP goes through `background.js` (see `fetchWithBackoff`, background.js:102) so a single layer enforces rate limiting, retries, and caching.

**Message router pattern**: `background.js:2199` switches on `request.action`. Current actions: `getPendingAnalysis`, `agentEnrich`, `toggleFloat`, `getRateLimitStatus`, `passiveDnsEnrich`, `asnEnrich`. New cross-context actions should be added as new `action` strings on the router, not new channels.

**Async responses**: handlers that do I/O must `return true` from the listener to keep the message channel open until `sendResponse` fires.

## IOC processing flow

1. User selects text on a page, right-clicks → context menu → "Analyze SOC Toolkit" (background.js), or `Ctrl+Shift+S` to open the popup directly.
2. Popup receives the selected text via `getPendingAnalysis` from background (the context menu stashed it in `pendingAnalysis` / `chrome.storage.local`).
3. `SOCToolkit.analyzeIOCs` runs the regex bank against the input, dedupes, classifies (IP / domain / URL / hash / email / CVE / MITRE / crypto / MAC), and renders the result list + the vis-network graph.
4. `generateOSINTLinks` builds per-IOC lookup URLs for ~20 providers; the popup's context menu and `openXxxLookup` family in background.js (`openVirusTotalLookup`, `openAlienVaultLookup`, `openAbuseIPDBLookup`, `openIpInfoLookup`, `openMitreLookup`, `openBlockchainLookup`) open them.
5. Enrichment agents (per `docs/ENRICHMENT.md`) are invoked via `agentEnrich` → `runAgent` in background, with per-provider caching (`agent_<id>_<type>_<ioc>` keys in `chrome.storage.local`) and `RateLimiter` guarding each provider.

## Persistence

State lives in `chrome.storage.local` under namespaced keys:

- `snippets`, `socSettings`, `savedIOCInput` / `lastAnalysisResults` / `savedIOCInputAt` — popup state. The saved input is only written when `socSettings.rememberInput` is on (default) and expires after `socSettings.rememberInputHours` (default 24)
- `agent_<agentId>_<iocType>_<ioc>` — enrichment cache
- `allowlist`: context-label / low-priority config (built-in toggles, user entries text, hide/include/graph toggles, `cdnLowPriority`); key names `hideKnownGood`/`includeKnownGood`/`graphKnownGood` predate the rename and are kept for compatibility; see `features/allowlist.js`
- `pdns_cache_<domain>`, `asn_cache_<ip>` — passive DNS / ASN lookups
- `virustoolApiKey` (and similar `<provider>ApiKey`) — user-supplied API keys
- Custom OSINT sources, theme, agent config — all keys live in `chrome.storage.local`; grep there before adding new top-level keys.

API keys are user-supplied only; never hardcode one. Background fallbacks: when no key is present, many `*Enrich` handlers fall through to opening the provider's web UI rather than calling the API.

## Conventions for new code

- **Context placement**: state belongs in popup, fetches belong in background, DOM access belongs in content. Don't fetch from popup.js.
- **Adding a message**: add an `action` to the background router at `background.js:2199`, then send from popup/content. Return `true` from the listener when async.
- **Adding a new IOC type**: regex + classifier in `popup.js` (see existing `patterns.*` and `analyzeIOCs`), then per-type lookup function in background if there's an OSINT provider for it.
- **Adding an enrichment agent**: follow the checklist in `docs/ENRICHMENT.md` (normalized result format, TTL, rate-limit entry, fallback to web UI). Tests live in `tests/verify_features.js` / `tests/verify_background.js` and run the real production code through the VM harnesses.
- **Visuals**: popup pulls `vis-network.js` and `webfonts/`; themes are `[data-theme="..."]` token blocks in the `popup.html` `<style>` (Arc is `:root`), applied as `data-theme` on `<body>`. New theme = a block defining every token, an option in `#themeSelect`, a key in `THEME_KEYS` (popup.js); `tests/verify_theme_contrast.js` must pass. Retiring a key needs a `LEGACY_THEME_MAP` entry.
- **Plan/spec docs under `docs/superpowers/`**: when a feature has a spec + plan there, treat them as authoritative for scope and naming before touching the code.

## Gotchas

- MV3 service worker can be killed at any time. Don't keep transient state in background globals you can't recover; anything important goes to `chrome.storage.local`.
- Several popup→background `sendMessage` call sites do not check `chrome.runtime.lastError` on the callback. If you add a new call, handle the disconnected-worker case (the `safeResponse` wrapper pattern from the 2026-07-07 plan is the established fix).
- `popup.html` and `popup.js` are large (~80KB / ~140KB); new features belong in the same files unless they introduce a clear new context.
- `tlds.js` is consumed by both popup.js and the test mock — keep the allow-list in one place.
- `vis-network.js` must stay unminified: CWS rejected v0.5.5 under "Code Readability Requirements" when it was the minified build; 48f44a0 fixed it by vendoring the readable source. Do not swap it (or other vendored files) for minified variants to shrink the package — if CWS flags readability again, `css/all.min.css` is the next candidate to unminify.
- No runtime npm dependencies; `vis-network.js` is vendored locally, unminified — see Gotchas. The only dev dependency is Playwright (store screenshots). Don't add runtime deps or external CDN references without a deliberate decision.