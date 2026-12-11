#!/usr/bin/env bash
# Assemble everything needed for a Chrome Web Store / AMO submission into
# dist/store-bundle-<version>/. Run after building both packages:
#   bash scripts/build-store-package.sh
#   bash scripts/build-store-package.sh firefox
#   bash tests/verify_package.sh
#   bash scripts/make-store-bundle.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
cd "$REPO_ROOT"

VERSION="$(node -p "require('./manifest.json').version")"
CHROME_ZIP="dist/soc-analyst-toolkit-${VERSION}.zip"
FIREFOX_XPI="dist/soc-analyst-toolkit-firefox-${VERSION}.xpi"
OUT="dist/store-bundle-${VERSION}"

for f in "$CHROME_ZIP" "$FIREFOX_XPI"; do
  if [ ! -f "$f" ]; then
    echo "ERROR: $f not found. Build it first (scripts/build-store-package.sh [firefox])." >&2
    exit 1
  fi
done

rm -rf "$OUT"
mkdir -p "$OUT/screenshots" "$OUT/promo"

cp -p "$CHROME_ZIP" "$FIREFOX_XPI" "$OUT/"
if [ -f STORE_LISTING.md ]; then
  cp -p STORE_LISTING.md "$OUT/"
else
  echo "warning: STORE_LISTING.md not found (it is local-only, gitignored); bundle has no listing copy" >&2
fi
cp -p docs/PRIVACY.md "$OUT/PRIVACY.md"
cp -p icons/icon128.png "$OUT/promo/icon-128.png"

shopt -s nullglob
shots=( screenshots/store/screenshot-*.jpg )
shopt -u nullglob
if [ "${#shots[@]}" -eq 0 ]; then
  echo "ERROR: no screenshots/store/screenshot-*.jpg found." >&2
  exit 1
fi
cp -p "${shots[@]}" "$OUT/screenshots/"

for f in tools/store-assets/small-promo.png tools/store-assets/marquee.png; do
  if [ -f "$f" ]; then cp -p "$f" "$OUT/promo/"; else echo "WARN: $f missing" >&2; fi
done

# Store-required image sizes. sips ships with macOS; elsewhere skip the check.
if command -v sips >/dev/null 2>&1; then
  check_size() {
    local file="$1" want="$2" got
    got="$(sips -g pixelWidth -g pixelHeight "$file" | awk '/pixelWidth/{w=$2} /pixelHeight/{h=$2} END{print w"x"h}')"
    if [ "$got" != "$want" ]; then
      echo "ERROR: $file is $got, expected $want" >&2
      exit 1
    fi
  }
  for s in "$OUT"/screenshots/*.jpg; do check_size "$s" 1280x800; done
  [ -f "$OUT/promo/small-promo.png" ] && check_size "$OUT/promo/small-promo.png" 440x280
  [ -f "$OUT/promo/marquee.png" ] && check_size "$OUT/promo/marquee.png" 1400x560
  check_size "$OUT/promo/icon-128.png" 128x128
fi

( cd "$OUT" && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256 > SHA256SUMS )

echo "Store bundle: $OUT"
( cd "$OUT" && find . -type f | sort )
