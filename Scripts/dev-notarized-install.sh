#!/bin/zsh
# Dev loop for the system extension. Two separate steps, so that nothing on this Mac changes until the owner says so:
#
#   Scripts/dev-notarized-install.sh stage     build Production, sign, notarize (uploads the build to Apple), staple and VERIFY a copy in
#                                              build/stage. Does not quit, replace or open anything installed.
#   Scripts/dev-notarized-install.sh install   copy the verified staged app over /Applications, keeping the previous one for rollback.
#   Scripts/dev-notarized-install.sh rollback  put the previous app back (verified first). An interrupted install is recovered automatically.
#
# Needs SIGN_IDENTITY, PROFILE, PROXY_PROFILE and NOTARY_PROFILE (a notarytool keychain profile) for `stage`.
# Notarization uploads the build to Apple: run `stage` only with the owner's go-ahead; run `install` only with a separate one.
set -euo pipefail
cd "$(dirname "$0")/.."
source Scripts/install-lib.sh
STAGE="build/stage/DNS Resolver.app"
ROLLBACK="build/rollback/DNS Resolver.app"
ROOT="${INSTALL_ROOT:-/Applications}"      # tests point this at a scratch folder
DEST="$ROOT/DNS Resolver.app"

verify_app() {   # $1: app path. Fails unless the signature, the notarization ticket and the Gatekeeper assessment are all good.
  # A failure names the check and keeps its output: one install failed here with no message, which left the cause unknown.
  local out
  out=$(codesign --verify --deep --strict "$1" 2>&1) || { echo "verify: codesign failed for $1: $out" >&2; return 1; }
  out=$(xcrun stapler validate "$1" 2>&1) || { echo "verify: stapler validate failed for $1: $out" >&2; return 1; }
  out=$(spctl -a -vv -t exec "$1" 2>&1)
  [[ "$out" == *"source=Notarized Developer ID"* ]] || { echo "verify: Gatekeeper assessment failed for $1: $out" >&2; return 1; }
}

case "${1:-}" in
stage)
  : "${NOTARY_PROFILE:?set NOTARY_PROFILE}"
  A="build/prod/Build/Products/Production/DNS Resolver.app"
  # The extension build number changes only when the extension's own inputs change; UI-only builds keep it.
  Scripts/extension-version.sh --update
  Scripts/extension-version.sh --check
  xcodegen generate >/dev/null
  xcodebuild -project DNSResolver.xcodeproj -scheme DNSResolver -configuration Production -destination 'generic/platform=macOS' \
    -derivedDataPath build/prod CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build > build/prod-build.log 2>&1 || { grep error: build/prod-build.log | head; exit 1; }
  Scripts/sign-production.sh >/dev/null
  rm -f build/notary.zip; ditto -c -k --keepParent "$A" build/notary.zip
  xcrun notarytool submit build/notary.zip --keychain-profile "$NOTARY_PROFILE" --wait 2>&1 | grep -E "status:|id:" | tail -2
  xcrun stapler staple "$A" >/dev/null
  verify_app "$A" || { echo "staged build failed verification; nothing was changed"; exit 1; }
  rm -rf build/stage; mkdir -p build/stage; ditto "$A" "$STAGE"
  verify_app "$STAGE" || { echo "staged copy failed verification; nothing was changed"; exit 1; }
  # Record what was staged, taken from the staged bundle itself (not from the source tree): version, build, the embedded extension's
  # build and the executable's hash. The install step compares against this, so a different build cannot be installed by mistake.
  app_identity "$STAGE" > build/stage/STAGED.txt
  # Production executables are stripped: this build's dSYMs are what symbolicates its crash reports. Keep them per build (a later
  # stage replaces build/stage), and only when their UUIDs match the staged executables exactly.
  X="Contents/Library/SystemExtensions/com.dnsresolver.app.dnsproxy.systemextension/Contents/MacOS/com.dnsresolver.app.dnsproxy"
  P="build/prod/Build/Products/Production"
  uuids() { dwarfdump --uuid "$1" | awk '{print $2, $3}' | sort; }
  [[ -n "$(uuids "$STAGE/Contents/MacOS/DNS Resolver")" ]] \
    && [[ "$(uuids "$STAGE/Contents/MacOS/DNS Resolver")" == "$(uuids "$P/DNS Resolver.app.dSYM")" ]] \
    && [[ "$(uuids "$STAGE/$X")" == "$(uuids "$P/com.dnsresolver.app.dnsproxy.systemextension.dSYM")" ]] \
    || { rm -f build/stage/STAGED.txt; echo "the dSYMs do not match the staged executables; not installable, nothing was changed"; exit 1; }
  D="build/dsyms/$(awk -F'|' '{print "ext" $3 "-" substr($4, 1, 12)}' build/stage/STAGED.txt)"
  rm -rf "$D"; mkdir -p "$D"
  for s in "$P"/*.dSYM; do ditto "$s" "$D/${s:t}"; done
  echo "dSYMs kept in $D"
  echo "staged and verified: $(cat build/stage/STAGED.txt)"
  echo "nothing installed. Run: Scripts/dev-notarized-install.sh install   (with approval)"
  ;;
install)
  [[ -d "$STAGE" ]] || { echo "no staged build; run stage first"; exit 1; }
  recover_stale "$ROOT"
  verify_app "$STAGE" || { echo "the staged build no longer verifies; run stage again"; exit 1; }
  [[ -f build/stage/STAGED.txt ]] && [[ "$(app_identity "$STAGE")" == "$(cat build/stage/STAGED.txt)" ]] \
    || { echo "the staged app is not the build that was staged (identity differs); run stage again"; exit 1; }
  rm -rf build/rollback; mkdir -p build/rollback
  [[ -d "$DEST" ]] && ditto "$DEST" "$ROLLBACK"
  osascript -e 'tell application "DNS Resolver" to quit' 2>/dev/null || true
  swap_in "$ROOT" "$STAGE" "$ROLLBACK" || exit 1
  open "$DEST"; echo installed; echo "previous app kept at $ROLLBACK"
  ;;
rollback)
  [[ -d "$ROLLBACK" ]] || { echo "no rollback copy"; exit 1; }
  verify_app "$ROLLBACK" || { echo "the rollback copy does not verify; nothing was changed"; exit 1; }
  recover_stale "$ROOT"
  osascript -e 'tell application "DNS Resolver" to quit' 2>/dev/null || true
  swap_in "$ROOT" "$ROLLBACK" "$ROLLBACK" || exit 1
  open "$DEST"; echo "rolled back to the previous app"
  ;;
*) echo "usage: $0 stage|install|rollback"; exit 2 ;;
esac
