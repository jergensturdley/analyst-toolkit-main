# Development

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

## Release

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

## Screenshots

`docs/img/` holds copies of the store screenshots used by the README and docs.
The originals and the capture scripts live in `screenshots/` and
`tools/store-assets/` (see [tools/store-assets/README.md](../tools/store-assets/README.md)).
They load the packaged extension in Playwright's Chromium, paste the
documentation-only sample alert (`tools/store-assets/sample-alert-v0.7.txt`:
RFC 5737 IPs, `example.*` domains, AWS's published example key) and serve
canned enrichment responses, so no API keys are used and nothing leaves the
machine. After regenerating, copy the six README shots into `docs/img/`.

## Contributing

Bug reports and pull requests are welcome via
[GitHub issues](https://github.com/jergensturdley/analyst-toolkit-main/issues).
Run `npm test` before opening a PR; CI runs the same suite.
