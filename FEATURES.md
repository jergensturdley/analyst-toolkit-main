# SOC Analyst Toolkit - Feature Guide

## 🔍 IOC Detection & Extraction

### Supported IOC Types

#### Network Indicators
- **IPv4 Addresses**: Standard IPv4 format (e.g., 192.168.1.1)
- **IPv6 Addresses**: Full, compressed, and mixed formats
- **Domains**: Validates against 1000+ TLDs
- **URLs**: HTTP/HTTPS protocols with full path support
- **Email Addresses**: Standard email format with domain validation

#### File Indicators
- **MD5 Hashes**: 32-character hexadecimal
- **SHA1 Hashes**: 40-character hexadecimal
- **SHA256 Hashes**: 64-character hexadecimal

#### Threat Intelligence
- **CVE Identifiers**: CVE-YYYY-NNNNN format
- **MITRE ATT&CK Techniques**: T1234 and T1234.567 formats

#### Cryptocurrency (NEW in v0.4)
- **Bitcoin Addresses**:
  - Legacy P2PKH (starts with 1)
  - P2SH (starts with 3)
  - Bech32/SegWit (starts with bc1)
- **Ethereum Addresses**: 0x followed by 40 hex characters

#### Hardware Identifiers (NEW in v0.4)
- **MAC Addresses**: Supports both colon and hyphen separators

#### Browser Identifiers (NEW)
- **Extension IDs**: 32-character Chrome Web Store / Edge Add-ons IDs, detected standalone in alert text or inside store detail URLs

## 🌐 OSINT Integration

### Threat Intelligence Platforms
- **VirusTotal**: Multi-engine malware scanner
- **AlienVault OTX**: Open Threat Exchange
- **ThreatFox**: Abuse.ch threat intelligence (NEW)
- **Pulsedive**: Threat intelligence and IOC analysis

### IP Address Analysis
- **AbuseIPDB**: IP abuse reporting and checking
- **ipinfo.io**: IP geolocation and ASN information
- **Shodan**: Internet device search engine (NEW)

### URL & Domain Analysis
- **urlscan.io**: URL and website scanner
- **URLhaus**: Malware URL sharing platform (NEW)

### Hash & Malware Analysis
- **MalwareBazaar**: Malware sample sharing (NEW)
- **Hybrid Analysis**: Automated malware analysis (NEW)

### Vulnerability Research
- **NVD**: National Vulnerability Database
- **MITRE CVE**: CVE details and references
- **CVE Details**: Vulnerability statistics
- **Exploit-DB**: Exploit database

### MITRE ATT&CK (NEW in v0.4)
- **MITRE ATT&CK**: Official technique documentation
- **D3FEND**: Defensive countermeasures

### Cryptocurrency (NEW in v0.4)
- **Blockchain.com**: Bitcoin blockchain explorer
- **BlockCypher**: Multi-blockchain API
- **Etherscan**: Ethereum blockchain explorer
- **Ethplorer**: Ethereum analytics

### Hardware (NEW in v0.4)
- **macvendors.com**: MAC address vendor lookup
- **macvendorlookup.com**: MAC address information

### Browser Stores
- **chromewebstore.google.com**: Chrome extension listing lookup
- **microsoftedge.microsoft.com**: Edge add-on listing lookup

### Custom Sources

- Add your own internal tools and platforms
- Use {{IOC}} placeholder for dynamic URLs
- Filter by IOC type or apply to all types
- URL templates must be `https://`; stored sources with any other scheme are disabled (flagged in Settings) until edited

## ⚡ Auto-Enrichment

In Firefox 140+, turning auto-enrich on also asks for Firefox's optional "website content" data permission; declining keeps it off, and revoking it in about:addons switches it off.

"Auto-enrich found IOCs" sits next to "Auto-analyze IOCs" and is off by default. When on, a finished analysis queues enrichment for the first 5 IOCs per type (IPs, domains, hashes, URLs). The Actions menu shows "Enrich remaining (N)" for anything held back.

Each result row shows a verdict chip and risk score once enriched. Click the chip to expand per-provider facts, each with its own copy button; "Details" opens the full enrichment panel. The Links button toggles the OSINT link list per row.

Enrichment asks for consent on first use, honors per-provider toggles and API keys, and reads the enrichment cache, so re-analyzing the same text within the cache TTL spends no quota. Closing the popup stops an in-flight queue. Completed results stay cached, and after reopening each remaining IOC enriches in one click from its row's Enrich button, with cache hits costing no quota.

## ✅ Allowlist (known-good suppression)

Settings > Allowlist marks IOCs you already know are benign. Matches are never removed:
the row is muted with a **known-good** badge and the reason, and it is skipped by
auto-enrich, the relation graph and Copy All / Copy by type / export-all. Toggles let you
include known-good IOCs in copies/exports or the graph, and **Hide known-good (N)** in the
results header hides the rows. The check button on a result row adds it to your list.

- **Built-in lists** (each toggleable): private/reserved IPs, `localhost` and
  `.local`/`.internal`/`.corp`/`.lan` names, and a short list of major infrastructure domains
  (microsoft.com, google.com, Akamai, cloudflare.com, github.com, amazonaws.com root only ...).
  The infrastructure list applies to bare domains only, never to URLs or emails, and never
  to shared/free hosting (github.io, pages.dev, workers.dev, S3 buckets, ngrok, duckdns ...).
- **Your list**, one entry per line: `example.com`, `*.example.com` (domain and subdomains),
  `8.8.8.8`, `10.20.0.0/16`, `2001:db8::/32`, a URL, a hash, or `type:value`
  (`domain:x.com`, `file:C:\Windows\System32\svchost.exe`). `#` starts a comment.
  Wildcards on shared hosting are refused. Import/Export as a text file.

## 🛠️ Batch Operations

### Deduplicate
- Removes duplicate IOCs from input
- Case-insensitive matching
- Preserves original case of first occurrence

### Sort
- Alphabetically sorts all IOCs
- Case-insensitive sorting
- Maintains line-by-line format

### Statistics Dashboard
- Real-time IOC counts by type
- Visual grid layout
- Color-coded stat cards
- Total count display

## 📋 Quick Copy Features

### Copy All IOCs
Copies all extracted IOCs to clipboard

### Copy by Type
Individual buttons for:
- All IPs (IPv4 and IPv6)
- All Domains
- All URLs
- All Hashes (MD5, SHA1, SHA256)
- All CVEs
- All MITRE ATT&CK Techniques (NEW)
- All Cryptocurrency Addresses (NEW)
- All MAC Addresses (NEW)

## 📤 Export Options

### Formats
- **CSV**: Comma-separated values with headers
- **JSON**: Structured JSON with type metadata
- **Markdown**: Human-readable markdown format
- **Obsidian**: Graph-enabled markdown for Obsidian

### Graph Export
- PNG image export
- SVG vector export

## ⌨️ Keyboard Shortcuts

### Extension Control
- **Ctrl+Shift+S** (Cmd+Shift+S on Mac): Open SOC Toolkit
- **Alt+Shift+S** (Option+Shift+S on Mac): Toggle snippet expansion

### Page-Level Actions
- **Ctrl+Alt+L**: Show snippets for copying
- **Ctrl+Alt+S**: Toggle snippet system on/off

### Popup Shortcuts
- **Ctrl/Cmd+Enter**: Analyze IOCs while the IOC input has focus; in the Transform, Command Line, URL Unfurl, snippet and OSINT editor fields it runs that field's own primary action instead
- **Alt+1 / 2 / 3 / 4** (Option on Mac): IOC Analysis / Tools / Snippets / Settings tab
- **Arrow keys** on a focused tab move between tabs
- **Esc**: closes the open menu, dropdown, dialog or editor first; otherwise clears the analysis (an "Undo" toast restores it for about 8 seconds) or, in the floating window, closes the window
- **?**: Show the shortcut reference

## 🎨 Themes

### Available Themes
- **Arc** (default): ink-slate dark
- **Ember**: warm, low-blue dark for night shifts
- **Graphite**: neutral grey dark
- **Dusk**: dim mid-dark, softer than the near-black themes
- **Paper**: warm off-white light
- **Frost**: cool grey-blue light
- **High Contrast**: near-black with brighter text and borders
- **Auto (System)**: Arc in dark mode, Paper in light mode
- Saved choices from earlier versions move to the closest palette: Coffee and Earth → Ember, Monokai → Graphite, Oceanic and Solarized → Dusk, Midnight → Arc

### Theme Features
- Muted surfaces and off-white / off-black text; color is kept for verdicts, severity, known-good and the primary action
- Every text and background pair meets WCAG AA (checked by `tests/verify_theme_contrast.js`)
- Verdict colors (malicious, suspicious, clean) differ in lightness as well as hue, so they stay apart with red-green color blindness
- The IOC graph uses the active theme's type colors and re-colors when the theme changes

## 🪟 Floating Window, Side Panel & Layout

### Side Panel
- Open the toolkit in the browser's side panel from the header button or Settings → Window & Layout (Chrome only)
- Narrow layout: segmented pill navigation along the top, full-width content below, statistics in two columns, wrapping button groups — no horizontal scrolling at panel width
- Optional: "Toolbar click opens the sidebar instead of this popup" toggle in Settings → Window & Layout
- Firefox has no side panel API, so the entries are hidden there and the Firefox build strips the `side_panel` manifest key

### Floating Window
- Open the toolkit in a persistent window from the header button or Settings → Window & Layout
- Fluid sizing: the UI fills whatever size you resize the window to
- Drag the bottom-right grip to resize the window
- Esc closes the floating window (in the toolbar popup, Esc clears the analysis with an Undo toast); an open dialog, menu or editor takes precedence
- Position and size are remembered between sessions on Chrome (Firefox reopens at the default geometry)

### Navigation Layout
- Tabs across the top (default) or a sidebar rail on the left — choose in Settings → Window & Layout

### OSINT Links
- Links open in a background tab so the window stays open; toggle in Settings → Window & Layout
- Middle-click and Ctrl/Cmd/Shift/Alt-click keep normal browser behavior

## 🔒 Privacy & Security

### Local Processing
- All IOC extraction happens locally in your browser
- No data sent to external servers for processing

### Network Activity
- OSINT links open only when you click them
- Enrichment calls third-party provider APIs when you click Enrich, use the graph menu, or turn on "Auto-enrich found IOCs" (off by default; asks for consent on first use)
- urlscan.io never scans a URL live unless you press "Submit live urlscan scan" (urlscan.io then visits the URL)
- Ask AI copies a prompt to the clipboard and opens your chosen AI chat; it asks for consent on first use. Indicators are defanged by default and the pasted alert text is fenced as untrusted data (context over 2000 characters is truncated with a visible marker)
- Clipboard operations require user action

### Data Storage
- Snippets, settings, API keys and enrichment caches live in the browser's extension storage (`chrome.storage.local`, not encrypted)
- Pasted input and the last results are remembered between opens by default; Settings → Privacy & Consent can turn this off, set how long they are kept (24 hours by default) and clear them now
- No cloud sync or external storage

## 📝 Snippet Management

### Features
- Create reusable text snippets (name + content)
- Search by name or content
- Export/import as JSON (internal format or VS Code snippets), merge or replace on import

### Usage
- Quick access via popup
- On-page snippet insertion
- Keyboard shortcuts for efficiency

## 🧰 Tools

Domain enrichment includes two keyless sources (toggle in Settings > Enrichment Providers): **RDAP** (registration date, domain age, registrar, status, nameservers via rdap.org; domains registered under 30 days ago are tagged `newly-registered`) and **DNS** (current A/AAAA/MX/NS/TXT over DNS-over-HTTPS, Cloudflare with Google fallback). Resolved IPs are added to the graph linked to the domain; they are not enriched until you right-click one and choose "Enrich IP", and private answers are never enriched.

Every card collapses to its header and drag-resizes via its bottom grip; both states are remembered between sessions.

### File Hash Analysis
- Select a local file and compute its MD5 / SHA-1 / SHA-256 (nothing leaves the browser). MD5 is a bundled pure-JS implementation (`features/md5.js`, Web Crypto has no MD5) that hashes the file buffer in chunks without copying it; it is for lookups, not integrity
- Files over 500 MB show a warning: hashing reads the whole file into memory
- Copy the hashes straight into a ticket or the IOC input

### Transform Workbench
- One input, one operation, one click: defang/refang, Base64 encode/decode, URL encode/decode, ROT13, SHA-1/SHA-256 of text, JWT decode (pretty-printed header + payload), Unix epoch → UTC and UTC → Unix epoch (seconds/milliseconds auto-detected)
- "Use output as input" chains operations; bad input shows an inline error instead of failing silently

### Regex Tester
- Matching runs live as you type (150ms debounce); shows the match count and each match's index and capture groups
- Patterns run in a background worker with a 500 ms budget, so a catastrophic pattern reports "timed out" instead of freezing the popup; test text is capped at 200,000 characters
- Presets for IPv4, domain, URL, email, MD5, SHA256 and JWT reuse the same patterns as IOC extraction

### URL Unfurl
- Breaks a URL into scheme, host, port, path, fragment and each decoded query parameter
- "Extract URLs" lists every URL found in pasted text (defanged URLs are refanged first)

### Command Line Analyzer
- Paste a Windows, sh/bash or macOS command line and get a plain-English explanation of every suspicious pattern: what it does, why it is flagged, and a MITRE ATT&CK technique link
- ~70 local heuristics: encoded PowerShell, download cradles (IEX/DownloadString, certutil, bitsadmin, msiexec), LOLBin proxy execution (mshta, rundll32 from user-writable paths, regsvr32, mavinject, InstallUtil, MSBuild), persistence (schtasks, run keys, cron, LaunchAgents), credential access (lsass, `ntdsutil ifm`, `reg save HKLM\SAM`, `cmdkey /list`, keychain), defense evasion (Defender tampering, event log / USN journal clearing, firewall off, security agents stopped, Gatekeeper/SIP off), lateral movement (PsExec, remote `sc create`), exfiltration (rclone to cloud remotes), crypto miners, reverse shells (bash, nc/ncat, mkfifo, python/perl/php one-liners), SSH tunnels, sudoers / `ld.so.preload` / setuid backdoors, `curl | bash`, and more
- Quoted text that is only data (a `git commit -m` message, `echo` / `Write-Host` / `grep` arguments that are not piped or redirected) does not trigger the IEX rule
- Cuts through common obfuscation before matching: caret splitting (`c^u^r^l`), backtick escaping, mixed-case spelling (`iNvOkE-eXpReSsIoN`), string concatenation, `%VAR%` assembly, each obfuscation trick is reported as its own finding
- Every embedded Base64 blob decodes inline (UTF-8 and UTF-16LE, covering PowerShell `-EncodedCommand`), including gzip/deflate-compressed payloads (`GzipStream` / `DeflateStream`), `[char]` code arrays (`-join`) and `\x` hex escapes. Decoding recurses up to 3 layers deep (nested `-enc`, Base64 inside Base64), capped at 10 layers and 200 KB; each layer is shown and the rules run against all of them
- Inputs over 128 KB are truncated (and say so) so analysis stays fast
- Indicators found in or around a match (URLs, domains, IPs, hashes) render beneath the finding with the same OSINT lookup links the IOC rows use, plus an "Indicators in this text" pivot block for everything else the line contains
- Verdict chip + 0-100 heuristic score; results are advisory, never a claim
- When IOC analysis input looks like a command line, a small "Analyze as command line" button appears in the results header and jumps straight to the tool with the text loaded

All tools run locally in the popup, no network calls.

## 🎯 Context Menu Integration

### Right-Click Actions (on selected text)
- Analyze with SOC Toolkit
- Lookups: VirusTotal, OTX (AlienVault), AbuseIPDB, ipinfo.io, IPAddress.to, MITRE ATT&CK, crypto addresses
- Text Processing: defang IOCs (copy to clipboard), extract IOCs only, URL decode, generate hash (SHA1/SHA256)
- CyberChef recipes (decode/encode, malware analysis, EXIF, data formatting)

The menu is the same for every selection; pick the lookup that fits the selected value.
