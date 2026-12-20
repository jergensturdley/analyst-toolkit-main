# SOC Analyst Toolkit

A browser extension that turns a pasted alert, log line or command line into
a clean list of IOCs, then helps you look them up, explain them and share
them safely.

![IOC analysis of a sample alert](docs/img/01-ioc-analysis.png)

## What it does

- **Extracts** 40+ indicator types (IPs, domains, URLs, hashes, paths,
  registry keys, cloud ARNs, JA3/JA4, CVEs, ATT&CK IDs, crypto addresses),
  refangs `hxxp` / `[.]` input and drops duplicates.
- **Looks up** each indicator: one-click OSINT links, custom HTTPS sources,
  and optional enrichment that shows what each provider reported, with no
  score or verdict of its own.
- **Explains** Windows, Linux and macOS command lines: about 70 heuristics
  mapped to MITRE ATT&CK, with nested Base64, gzip and char-code decoding.
- **Shares safely**: Ask AI prompts with usernames, internal hosts and
  secrets redacted first; export to CSV, JSON, Markdown, STIX 2.1 or MISP.
- **Keeps context**: saved cases with compare, a relationship graph,
  context labels (CDN, Cloud, Vendor, Internal, Allowlist) and snippets.
- Runs in the toolbar popup, a floating window or Chrome's side panel.

| Command Line Analyzer | Ask AI redaction |
|---|---|
| ![Command Line Analyzer](docs/img/03-cmdline-analyzer.png) | ![Ask AI prompt preview](docs/img/05-ask-ai-redaction.png) |

## Install

- **Release zip:** download `soc-analyst-toolkit-<version>.zip` from
  [Releases](https://github.com/jergensturdley/analyst-toolkit-main/releases/latest),
  unzip, open `chrome://extensions`, turn on Developer mode, click
  **Load unpacked** and pick the folder.
- **Chrome Web Store:**
  [SOC Analyst Toolkit](https://chromewebstore.google.com/detail/soc-analyst-toolkit/kpcfelgeomjepjdbgmpdnaadlmggohin).
- **Firefox 128+** and keyboard shortcuts: see [docs/INSTALL.md](docs/INSTALL.md).

## Privacy

Extraction and the tools run locally. Nothing leaves the browser unless you
open a lookup, run enrichment or use Ask AI, and enrichment sends only the
indicator value to providers you enable (never private or documentation-range
IPs). VirusTotal, AbuseIPDB, Scamalytics, urlscan.io and abuse.ch (URLhaus,
MalwareBazaar) need your own API key; ipinfo.io takes an optional token;
IPAddress.to, crt.sh, RDAP, DNS over HTTPS and PhishTank need none. No
account, analytics or telemetry. Full policy: [docs/PRIVACY.md](docs/PRIVACY.md).

## Documentation

| Page | Covers |
|---|---|
| [docs/FEATURES.md](docs/FEATURES.md) | Every feature: IOC types, OSINT sources, labels, exports, themes, tools |
| [docs/INSTALL.md](docs/INSTALL.md) | Chrome, Firefox, source install, keyboard shortcuts |
| [docs/ENRICHMENT.md](docs/ENRICHMENT.md) | Providers, result format, caching, rate limits, adding a provider |
| [docs/PRIVACY.md](docs/PRIVACY.md) | Privacy policy |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Code layout, tests, release steps, screenshots, contributing |
| [docs/AUDIT-0.6.2.md](docs/AUDIT-0.6.2.md) | QA audit that drove 0.7.0 |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Tests

```
npm ci
npm test
```

`npm test` runs the Node test suite with no browser. CI runs it on every push
and pull request, plus manifest checks and the Chrome and Firefox package
builds.

## License

MIT. See [LICENSE](LICENSE).
