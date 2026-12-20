# Install

## From the release zip (Chrome, Edge, Brave)

1. Download `soc-analyst-toolkit-<version>.zip` from the
   [latest release](https://github.com/jergensturdley/analyst-toolkit-main/releases/latest)
   and unzip it.
2. Open `chrome://extensions` and turn on **Developer mode**.
3. Click **Load unpacked** and select the unzipped folder.

## From the Chrome Web Store

[SOC Analyst Toolkit on the Chrome Web Store](https://chromewebstore.google.com/detail/soc-analyst-toolkit/kpcfelgeomjepjdbgmpdnaadlmggohin).

## From source

Clone the repository, then load the repository folder with **Load unpacked**
as above. There is no build step.

## Firefox 128+

The checked-in manifest targets Chrome, so build the Firefox variant first
(the build rewrites the background to an event page and adds the gecko
settings):

```
bash scripts/build-store-package.sh firefox
```

Then open `about:debugging#/runtime/this-firefox`, click **Load Temporary
Add-on** and select `dist/staging-firefox/manifest.json`. The side panel is
Chrome-only; use the popup or the floating window.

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
