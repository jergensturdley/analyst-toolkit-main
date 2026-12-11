# SOC Analyst Toolkit: Privacy Policy

Effective for version 0.7.0 and later.

SOC Analyst Toolkit is a free, open-source (MIT) browser extension. It has no
account, no ads, no analytics, no telemetry and no paid tier. The author runs
no server and receives no data from the extension.

## What stays on your device

Everything below is stored in your browser's extension storage
(`chrome.storage.local`, or `chrome.storage.session` where noted) and is never
sent to the author:

- Settings, theme, layout and keyboard preferences
- Snippets you create
- The text you paste for analysis and its results, only while "Remember pasted
  input" is on (default on, forgotten after 24 hours; Settings > Privacy &
  Consent turns it off, changes the retention or clears it now)
- Named investigations (cases) you save, including notes and tags
- Your allowlist and context-label settings
- Custom OSINT sources and Ask AI settings
- API keys you enter for enrichment providers
- Cached enrichment results (expire after 10 minutes to 30 days depending on
  indicator type and result, size-capped)
- Rate-limit counters (session storage)

Uninstalling the extension deletes all of it.

## When data leaves your device

Only in these cases, and only to the service named:

1. **Enrichment.** When you click Enrich (or turn on auto-enrich, which is off
   by default and asks for consent first), the indicator value itself is sent
   to the providers enabled in Settings > Enrichment Providers:
   - IP addresses: ipinfo.io, IPAddress.to, AbuseIPDB*, VirusTotal*,
     Scamalytics*
   - Domains: VirusTotal*, crt.sh, rdap.org (which forwards to the registry
     for that domain's TLD), Cloudflare DNS-over-HTTPS (`cloudflare-dns.com`,
     with Google Public DNS `dns.google` as fallback)
   - URLs: urlscan.io* (search of existing scans only), URLhaus*,
     PhishTank, VirusTotal*
   - File hashes: VirusTotal*, MalwareBazaar*

   Providers marked * are only contacted when you have entered your own API
   key; the key is sent to that provider only. In Firefox 140 and later,
   auto-enrich also asks for Firefox's optional "website content" data
   permission when you turn it on, and stops if you revoke it. Private, loopback, link-local
   and other non-public IP addresses are never sent. Indicators on your
   allowlist are not auto-enriched. Only the indicator is sent, never the
   surrounding text.
2. **urlscan live scan.** Only when you click "Submit live urlscan scan" for a
   URL. urlscan.io then visits that URL; the scan is submitted as unlisted.
3. **OSINT links.** Clicking a lookup link opens the provider's website in a
   normal tab, exactly as if you typed the address.
4. **Ask AI.** The extension builds a prompt, shows you a preview with
   redaction of usernames, internal IPs and hostnames, emails and secrets,
   and copies the result to your clipboard. It can open your chosen AI chat
   in a new tab. The extension never sends the prompt to any AI service; you
   decide whether to paste it.

Each third-party service handles requests under its own privacy policy.

## Clipboard and page access

- The Paste button reads the clipboard only when you click it.
- Copy actions write to the clipboard only when you trigger them.
- The extension has no access to the pages you visit. When you use a
  right-click action or the snippet shortcut, the browser grants temporary
  access to that one tab (`activeTab`), and the extension injects a small
  script to complete that action (clipboard copy, snippet panel). It reads no
  page content beyond the text you selected.

## Remote code

None. All code ships in the extension package.

## Changes

Changes to this policy are recorded in `CHANGELOG.md` in the project
repository.

## Contact

Open an issue at https://github.com/jergensturdley/analyst-toolkit-main/issues
