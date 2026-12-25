#!/bin/zsh
# Builds the distributable DMG from the signed Production app. Distribution is DMG-only (never the App Store).
# Usage: Scripts/make-dmg.sh [App.app] [output.dmg]
set -euo pipefail
APP="${1:-build/prod/Build/Products/Production/DNS Resolver.app}"
VER=$(/usr/libexec/PlistBuddy -c "Print :CFBundleShortVersionString" "$APP/Contents/Info.plist")
OUT="${2:-build/DNS-Resolver-$VER.dmg}"
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
cp -R "$APP" "$STAGE/"
# The licence and third-party notices sit beside the app as well as inside it.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cp "$ROOT/LICENSE" "$STAGE/LICENSE.txt"
cp "$ROOT/THIRD_PARTY_NOTICES.md" "$STAGE/Third-Party Notices.md"
ln -s /Applications "$STAGE/Applications"
rm -f "$OUT"
hdiutil create -volname "DNS Resolver" -srcfolder "$STAGE" -fs HFS+ -format UDZO -imagekey zlib-level=9 "$OUT" >/dev/null
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  codesign --force ${TIMESTAMP:---timestamp} --sign "$SIGN_IDENTITY" "$OUT"
fi
echo "$OUT"
shasum -a 256 "$OUT"
