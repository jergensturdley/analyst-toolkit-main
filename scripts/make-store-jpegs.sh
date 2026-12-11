#!/usr/bin/env bash
# Convert the screenshots/take.js captures (popup at 800x600, captured at 2x)
# into Chrome Web Store JPEGs: scale to fit 1280x800 (800 high for the popup
# shots), pad onto the popup's background colour. Screenshot 9 (side panel)
# is produced end-to-end by scripts/capture-feature-shots.js. Full recipe:
# top of screenshots/take.js.
set -euo pipefail
cd "$(dirname "$0")/.."
shots=(
  screenshots/01-ioc-analysis.png
  screenshots/02-enrichment-panel.png
  screenshots/03-cmdline-analyzer.png
  screenshots/04-ioc-graph.png
  screenshots/05-ask-ai-redaction.png
  screenshots/06-allowlist-known-good.png
  screenshots/07-export-stix-misp.png
  screenshots/08-cases-compare.png
)
mkdir -p screenshots/store
i=1
for f in "${shots[@]}"; do
  [[ -f "$f" ]] || { echo "missing $f (run node screenshots/take.js first)" >&2; exit 1; }
  ffmpeg -y -v error -i "$f" \
    -vf "scale=w='min(1280,iw*800/ih)':h='min(800,ih*1280/iw)':flags=lanczos,pad=1280:800:(ow-iw)/2:(oh-ih)/2:color=#0d1117" \
    -q:v 2 "screenshots/store/screenshot-$i.jpg"
  i=$((i+1))
done
echo "wrote screenshots/store/screenshot-1..${#shots[@]}.jpg"
