# Store assets

Source files for the Chrome Web Store listing. Nothing here ships in the
extension package.

## Files

- `marquee.svg` / `marquee.png` — 1400×560 marquee tile.
- `small-promo.svg` / `small-promo.png` — 440×280 small promo tile.
- `sample-alert-v0.7.txt` — the EDR alert pasted into the popup for the store
  screenshots. Documentation-only values: RFC 5737 IPs, `example.*` domains,
  AWS's published example access key, made-up hosts and users.
- `sample-alert.html` — the same alert as an email, shown beside the side
  panel in screenshot 9.

The SVGs are the source; the PNGs are rendered from them by
`node screenshots/take.js --promo` (Chromium, exact store size).

## Screenshots

Upload-ready files: `screenshots/store/screenshot-1..9.jpg` (1280×800).
The source PNGs sit next to `screenshots/take.js`. Regenerate the whole set
from a clean tree:

```sh
bash scripts/build-store-package.sh       # dist/staging
node screenshots/take.js                  # screenshots/01..08-*.png
bash scripts/make-store-jpegs.sh          # screenshots/store/screenshot-1..8.jpg
node scripts/capture-feature-shots.js     # screenshots/09-side-panel.png + store/screenshot-9.jpg
node screenshots/take.js --promo          # marquee.png, small-promo.png
```

`take.js` needs `playwright` (devDependency, or `NODE_PATH` pointing at a
checkout that has it). It drives the real popup in Playwright's Chromium at
800×600, 2× scale, default Arc theme. Enrichment results come from canned
provider responses served by a stubbed `fetch` inside the service worker, so
no API keys are needed and nothing leaves the machine.

| # | File | Shows |
|---|------|-------|
| 1 | `01-ioc-analysis.png` | Alert parsed into IOC types (paths, registry, CIDR, IP:port, cloud, JA3, ...) with per-source enrichment facts and context labels |
| 2 | `02-enrichment-panel.png` | Domain enrichment detail: VirusTotal, RDAP (newly registered), DNS |
| 3 | `03-cmdline-analyzer.png` | Command Line Analyzer on a `-enc` PowerShell cradle: findings inside decoded Base64 and gzip layers |
| 4 | `04-ioc-graph.png` | IOC relation graph: domains linked through shared passive-DNS/DNS IPs |
| 5 | `05-ask-ai-redaction.png` | Ask AI prompt preview with usernames, internal IPs/hosts and secrets redacted |
| 6 | `06-allowlist-known-good.png` | Context label badges (Internal, Vendor, Allowlist ...) with the detail, above the Context labels settings card (file name kept for the store bundle scripts) |
| 7 | `07-export-stix-misp.png` | Export menu with STIX 2.1 and MISP plus per-format defang |
| 8 | `08-cases-compare.png` | Named cases and a case-to-case comparison |
| 9 | `09-side-panel.png` | Side panel triaging the alert beside the page |
