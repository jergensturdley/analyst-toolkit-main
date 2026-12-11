# SOC Analyst Toolkit

A browser extension that turns a pasted alert, log line or command line into a
clean list of indicators of compromise (IOCs), then helps you look them up,
explain them and share them safely. Built for SOC analysts and incident
responders.

**[Install from the Chrome Web Store](https://chromewebstore.google.com/detail/soc-analyst-toolkit/kpcfelgeomjepjdbgmpdnaadlmggohin)** · Firefox 128+ build available (see [Install](#install))

![IOC analysis of a sample alert](screenshots/store/screenshot-1.jpg)

Runs in the toolbar popup, a resizable floating window, or Chrome's side
panel. Processing happens in your browser; nothing reaches a network unless
you open a lookup or run enrichment.

## Features

### Extract

Paste text or right-click a selection and choose **Analyze with SOC Toolkit**.
Defanged input (`hxxp`, `[.]`, `[:]`, `(dot)`, `[at]`) is refanged
automatically, duplicates are merged, and version numbers or filenames are not
mistaken for IPs and domains.

| Group | Types |
|---|---|
| Network | IPv4, IPv6, CIDR, IP:port, domains, URLs (http, ftp, smb, tcp, ws, ldap, rdp, s3, gs, stratum+tcp, ...), email, MAC, ASN, onion |
| Files and hashes | MD5, SHA-1, SHA-256, SHA-384, SHA-512, ssdeep, TLSH, Windows/UNC/Unix paths, executable and script filenames |
| Host | Registry keys, named pipes, SIDs, GUIDs, labelled alert fields (`Hostname=`, `User=`, `ParentImage=`) |
| Threat intel | CVE, CWE, MITRE ATT&CK techniques, tactics, software and groups |
| Cloud and secrets | AWS ARNs and access key IDs, S3/Azure/GCS URLs, webhook and exfil endpoints, JWTs |
| Fingerprints | JA3, JA3S, JA4, user agents |
| Other | Bitcoin, Ethereum, Monero, Litecoin, Tron, Bitcoin Cash, browser extension IDs |

### Look up

- **OSINT links** for every indicator: VirusTotal, AbuseIPDB, OTX, ipinfo,
  Shodan, urlscan, URLhaus, MalwareBazaar, crt.sh, MITRE ATT&CK, blockchain
  explorers and more. Links open in background tabs.
- **Custom sources** with placeholders (`{{IOC}}`, `{{IOC_RAW}}`,
  `{{IOC_B64}}`, `{{IOC_DEFANGED}}`, `{{IOC_LOWER}}`, `{{TYPE}}`,
  `{{DOMAIN}}`, `{{IP}}`, `{{FILENAME}}`), a per-source type picker, and an
  optional recommended pack. HTTPS only.
- **Enrichment** that shows what each provider reported, attributed
  (`VT 12/70 · AbuseIPDB 85% · URLhaus: listed`), from the providers you enable (see
  [Enrichment providers](#enrichment-providers)). Manual by default;
  auto-enrich is opt-in and asks for consent once. The toolkit adds no risk
  score or verdict of its own: the alert already came from a security tool,
  and you decide.
- **Context labels**: CDN, Cloud, Vendor, Internal, Reserved, Shared hosting,
  and Allowlist for your own domains, `*.domain`, IPs, CIDRs and hashes.
  A label says what an indicator is, not that it is harmless. Low-priority
  labels (Allowlist, Internal, Reserved, Vendor, Cloud) stay visible but are
  skipped by enrichment, the graph, copy and export. CDN and shared hosting
  are labelled for context only, since malicious content is often served from
  them; a setting can treat CDN hosts as low-priority.

### Understand

- **Command Line Analyzer** (Tools tab): explains Windows, Linux and macOS
  command lines in plain English. 70 heuristics mapped to MITRE ATT&CK
  techniques and grouped by tactic (Execution, Defense evasion, Command and
  control, Persistence, ...); decodes nested Base64, gzip/deflate and
  char-code payloads up to three layers; flags caret, backtick, mixed-case
  and `%VAR%` obfuscation; links every indicator it finds. It lists what it
  observed, with no score or verdict.
- **Relationship graph** between indicators, exportable as PNG or SVG.
- **Ask AI**: builds a triage prompt for the AI chat you pick (Claude,
  ChatGPT, Gemini, Copilot, Perplexity, Mistral or any URL). A preview shows
  the exact prompt and redacts usernames, internal IPs and hosts, emails and
  secrets with stable placeholders before anything is copied. Indicators are
  defanged and the pasted text is fenced as untrusted data. The extension
  never sends the prompt anywhere itself.

### Share and keep

- **Export** CSV, JSON, Markdown, Markdown with links, Obsidian graph,
  STIX 2.1 bundle or MISP event. What each enrichment source reported and
  the context label are included when present; defanging is a per-format
  option.
- **Cases**: save the current analysis as a named investigation with notes
  and tags, restore it later, compare two cases, and see a timeline.
- **Snippets**: a searchable library for queries, notes and response
  templates, insertable on any page.

### Tools

All local: transform workbench (defang/refang, Base64, URL encoding, ROT13,
SHA-1/SHA-256 of text, JWT decode, Unix timestamps), live regex tester (runs
in a worker with a timeout), URL unfurl and bulk URL extraction, and MD5 /
SHA-1 / SHA-256 file hashing.

Right-click menu on selected text: analyze, OSINT lookups, defang and copy,
extract IOCs, URL/Base64/hex/ROT13 decoding, hashing, and CyberChef recipes
(your own CyberChef instance URL is configurable).

## Privacy

- No account, analytics, telemetry or remote code. The author runs no server.
- Settings, snippets, cases, allowlist, API keys and caches stay in browser
  storage.
- Pasted input is remembered between opens by default and forgotten after 24
  hours. Settings > Privacy & Consent turns it off, changes the retention or
  clears it.
- Enrichment sends only the indicator value, only to providers you enable,
  and never sends private, loopback or documentation-range IPs.

Full policy: [docs/PRIVACY.md](docs/PRIVACY.md).

## Enrichment providers

Toggle each provider in Settings > Enrichment Providers. Keyed providers make
no request until you add your own key.

| Indicator | Provider | Key |
|---|---|---|
| IP | ipinfo.io | optional token |
| IP | IPAddress.to | none |
| IP | AbuseIPDB | required |
| IP | Scamalytics | required (username + key) |
| IP, domain, URL, hash | VirusTotal | required |
| Domain | crt.sh | none |
| Domain | RDAP via rdap.org (age, registrar; flags domains under 30 days) | none |
| Domain | DNS over HTTPS (Cloudflare, Google fallback) | none |
| URL | urlscan.io (search only; live scan on explicit click) | required |
| URL | URLhaus | abuse.ch Auth-Key |
| URL | PhishTank | none |
| Hash | MalwareBazaar | abuse.ch Auth-Key |

Results are cached (10 minutes to 30 days depending on type) and
rate-limited per provider. Details: [docs/ENRICHMENT.md](docs/ENRICHMENT.md).

## Keyboard shortcuts

| Keys | Action |
|---|---|
| Ctrl+Shift+S (Cmd+Shift+S) | Open the toolkit |
| Alt+Shift+S (Option+Shift+S) | Toggle snippet expansion on the current page |
| Ctrl+Alt+L / Ctrl+Alt+S | On a page: show snippets / toggle the snippet system |
| Ctrl/Cmd+Enter | Analyze (in the IOC input) or run the focused tool |
| Alt+1 to Alt+4 | IOC Analysis, Tools, Snippets, Settings |
| Esc | Close the open menu or dialog; otherwise clear, with Undo |
| ? | Shortcut reference |

Browser-level shortcuts can be changed at `chrome://extensions/shortcuts`.

## Install

**Chrome / Edge / Brave:** install from the
[Chrome Web Store](https://chromewebstore.google.com/detail/soc-analyst-toolkit/kpcfelgeomjepjdbgmpdnaadlmggohin),
or load the source: open `chrome://extensions`, enable Developer mode, click
**Load unpacked** and select the repository folder.

**Firefox 128+:** the checked-in manifest targets Chrome, so build the Firefox
variant first (the build rewrites the background to an event page and adds
the gecko settings):

```
bash scripts/build-store-package.sh firefox
```

Then open `about:debugging#/runtime/this-firefox`, click **Load Temporary
Add-on** and select `dist/staging-firefox/manifest.json`. The side panel is
Chrome-only; use the popup or the floating window.

## Development

No build step: the extension runs straight from the repository.

| Path | Role |
|---|---|
| `manifest.json` | MV3 manifest (Chrome); the Firefox build patches a copy |
| `background.js` | Service worker: context menus, enrichment providers, caching, rate limits |
| `popup.html`, `popup.js` | Main UI (popup, floating window and side panel share it) |
| `features/*.js` | Feature modules: allowlist, exports, redaction, cases, MD5, OSINT templates |
| `content.js` | Injected on demand after a user action: clipboard writes, snippet panel |
| `triage_prompt.js` | Ask AI prompt builder |
| `regex_worker.js` | Regex tester worker |
| `tlds.js`, `vis-network.js` | IANA TLD list, bundled graph library |

```
npm ci                               # dev dependency: Playwright, only for screenshots and the smoke test
npm test                             # full Node test suite, no browser needed
node scripts/smoke-real-browser.js   # loads the unpacked extension in Chromium (needs Playwright)
```

`npm test` also checks that every version string matches `manifest.json`. On
the release machine it also checks that the local `STORE_LISTING.md` lists
exactly the manifest's permissions and hosts (the file is gitignored; CI skips
those checks).

### Release

1. Bump the version in `manifest.json`, `package.json`, the `#versionLabel`
   fallback in `popup.html`, `CHANGELOG.md` and the local `STORE_LISTING.md`.
2. Build from a clean tree and assemble the upload bundle:
   ```
   bash scripts/build-store-package.sh
   bash scripts/build-store-package.sh firefox
   bash tests/verify_package.sh
   bash scripts/make-store-bundle.sh
   ```
3. Upload `dist/store-bundle-<version>/` contents as described in the local
   `STORE_LISTING.md` (store copy, kept out of git).

## Documentation

- [FEATURES.md](FEATURES.md): feature reference
- [docs/ENRICHMENT.md](docs/ENRICHMENT.md): enrichment architecture, result format, caching, rate limits, adding a provider
- [docs/PRIVACY.md](docs/PRIVACY.md): privacy policy
- [CHANGELOG.md](CHANGELOG.md): release history
- [docs/AUDIT-0.6.2.md](docs/AUDIT-0.6.2.md): QA audit that drove 0.7.0

## Contributing

Bug reports and pull requests are welcome via
[GitHub issues](https://github.com/jergensturdley/analyst-toolkit-main/issues).
Run `npm test` before opening a PR; CI runs the same suite.

## License

MIT. See [LICENSE](LICENSE).
