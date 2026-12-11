
# SOC Analyst Toolkit

A browser extension for security operations center (SOC) analysts and cybersecurity professionals to streamline the analysis of indicators of compromise (IOCs).

**Install from the [Chrome Web Store](https://chromewebstore.google.com/detail/soc-analyst-toolkit/kpcfelgeomjepjdbgmpdnaadlmggohin).**

## Overview

This extension provides a suite of tools to accelerate the investigation of security alerts. It extracts IOCs (IPs, domains, URLs, hashes, etc.) from selected text, provides quick links to popular OSINT services, and includes text manipulation utilities for common analyst tasks. All processing is done locally in the browser for privacy and security.

## Features

### IOC Detection & Analysis
- **IOC Extraction**: Automatically detects and extracts:
  - IP addresses (IPv4 and IPv6)
  - Domains and URLs
  - Email addresses
  - File hashes (MD5, SHA1, SHA256)
  - CVE identifiers
  - MITRE ATT&CK technique IDs (T1234, T1234.567)
  - Cryptocurrency addresses (Bitcoin, Ethereum)
  - MAC addresses
  - Browser extension IDs (Chrome Web Store / Edge Add-ons)
- **IOC Statistics**: Real-time statistics dashboard showing counts by IOC type
- **Batch Operations**: Deduplicate and sort IOCs with one click
- **Defanging/Refanging**: Convert IOCs to safe formats for sharing

### OSINT Integration
- **Threat Intelligence**: Quick lookup in 20+ OSINT platforms including:
  - VirusTotal, AlienVault OTX, AbuseIPDB, ipinfo.io, IPAddress.to
  - Shodan (for IPs)
  - URLhaus, urlscan.io (for URLs/domains)
  - MalwareBazaar, Hybrid Analysis (for hashes)
  - MITRE ATT&CK, D3FEND (for techniques)
  - Blockchain explorers (for crypto addresses)
  - MAC vendor lookups
  - Chrome Web Store and Edge Add-ons (for browser extension IDs)
- **Agent Enrichment**: Configurable IP enrichment (ipinfo.io, IPAddress.to, AbuseIPDB, VirusTotal, Scamalytics) with caching and rate limits, triggered from the IOC graph right-click menu.
- **Custom OSINT Sources**: Add your own internal tools and platforms
- **Context Menu Integration**: Right-click any selected text for instant OSINT lookups

### Productivity Features
- **Snippet Library**: Personal, searchable library for frequently used notes, commands, and templates
- **Tools Tab**: All-local utilities for triage
  - Command Line Analyzer: paste a Windows or sh/bash command line and get a plain-English explanation of what it does, heuristics match through common obfuscation (`c^u^r^l`, `iNvOkE-eXpReSsIoN`), decode embedded Base64, and link every indicator to OSINT lookups, with MITRE ATT&CK references
  - Transform workbench: defang/refang, Base64 and URL encode/decode, ROT13, SHA-1/SHA-256 text hashing, JWT decode, Unix timestamp conversion
  - Live regex tester with IOC pattern presets
  - URL unfurling with decoded query parameters, plus bulk URL extraction
  - File hash analysis (SHA-1/SHA-256)
- **CyberChef Integration**: Open selected text in CyberChef for advanced processing and analysis
  - Support for custom/self-hosted CyberChef instances
  - Configurable URL in settings
- **Export Options**: Export IOCs in multiple formats (CSV, JSON, Markdown, Obsidian-compatible)
- **Ask AI**: Copies a triage prompt — formatted from your current IOCs and the original raw input — to your clipboard and opens your chosen AI chat in a new tab. Configure the target URL and prompt template from the Ask AI section of Settings (preset dropdown covers Claude, ChatGPT, Gemini, Copilot, Perplexity, and Mistral; pick "Custom…" for any other URL). Custom templates support `{{iocs}}` and `{{rawInput}}` placeholders. Indicators are defanged in the prompt by default (Settings can send live values), and the pasted alert text is fenced as untrusted data with a random per-prompt marker; text over 2000 characters is truncated with a visible `[truncated N chars]` marker.
- **Keyboard Shortcuts**: Efficient workflow with customizable hotkeys
- **Modern Themes**: 7 Bearded-inspired themes optimized for extended use:
  - Arc (Default - GitHub-inspired)
  - Coffee (Warm brown)
  - Monokai (Classic vibrant)
  - Oceanic (Cool and calming)
  - Solarized (Precise and refined)
  - Earth (Natural and grounded)
  - Midnight (Deep and mysterious)

### Privacy & Security
- **Privacy-Focused**: IOC extraction and storage happen locally in your browser
- **No Tracking**: No analytics or telemetry. Network traffic is limited to OSINT links you open, enrichment you trigger (or opt in to with auto-enrich), and the AI chat tab Ask AI opens; enrichment and Ask AI ask for consent on first use
- **Pasted input**: Remembered between opens by default and forgotten after 24 hours; Settings → Privacy & Consent turns it off, changes the retention, or clears it now
- **Open Source**: Fully transparent codebase for security review

## Installation

### Chrome

1. Open your browser and navigate to `chrome://extensions/`.
2. Enable "Developer mode".
3. Click "Load unpacked" and select the directory containing this project's files.
4. Pin the extension to your toolbar for easy access.

### Firefox

Requires Firefox 128 or later. The checked-in `manifest.json` targets Chrome, so build the Firefox variant before loading it — Firefox MV3 has no service workers, and the build rewrites the background to an event page and adds the `browser_specific_settings.gecko` block.

1. Run `scripts/build-store-package.sh firefox` from the repository root. The build refuses to run on a dirty tree, so commit or stash first. It writes `dist/staging-firefox/` and `dist/soc-analyst-toolkit-firefox-<version>.xpi`.
2. Navigate to `about:debugging#/runtime/this-firefox`.
3. Click "Load Temporary Add-on" and select `dist/staging-firefox/manifest.json`.

Temporary add-ons are removed when Firefox closes, so repeat step 3 after each restart.

## Usage

- **IOC Analysis**: Select text on any webpage and right-click to "Analyze with SOC Toolkit". The popup will open with the extracted IOCs.
- **OSINT Lookups**: Select an IOC and right-click to open it directly in an OSINT tool.
- **Text Processing**: Right-click selected text and navigate to "Text Processing" or "Security Recipes (CyberChef)" submenu for encoding/decoding and analysis operations.
- **CyberChef Integration**: Select text and right-click → "Security Recipes (CyberChef)" → "Open in CyberChef" to process in your configured CyberChef instance.
- **Snippet Access**: Click the extension icon in your toolbar to open the popup and access the snippet library.
- **Theme Customization**: Open the extension popup → Settings tab → Theme Selection to choose your preferred theme.

## Technical Details

- **Manifest Version**: 3
- **Permissions**: `storage`, `clipboardWrite`, `clipboardRead`, `contextMenus`, `notifications`, `activeTab`, `scripting`.
- **Host Permissions**: Scoped to the 11 API hosts the background service worker fetches for enrichment. Tab-opened lookups (VirusTotal pages, CyberChef, MITRE, and other browse sites) need no host permission — see `manifest.json`.
- **Storage**: Uses local browser storage for all user data.

## Contributing

Contributions are welcome. Please feel free to submit bug reports, feature requests, or pull requests.

### Developer Documentation

- **[docs/ENRICHMENT.md](docs/ENRICHMENT.md)**: Enrichment architecture, providers per IOC type, result format, caching, rate limits, error handling, and the checklist for adding a new provider.
- **[FEATURES.md](FEATURES.md)**: Detailed feature documentation for all IOC types and OSINT integrations.
- **[UPGRADE_GUIDE.md](UPGRADE_GUIDE.md)**: Guide for upgrading between major versions.

## License

See the LICENSE file for details.
