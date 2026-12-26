#!/bin/zsh
# Writes the Sparkle appcast for one release: the DMG is signed with the EdDSA key kept in the login Keychain (account
# "dnsresolver"; a copy lives outside the repository), the release notes are embedded, and the feed itself is signed, which the
# app requires (SURequireSignedFeed). Earlier items of the existing appcast are kept.
#
#   Scripts/make-appcast.sh <dmg> <release-notes.md> <tag>
#     e.g. Scripts/make-appcast.sh build/DNS-Resolver-0.1.0-b87.dmg build/notes-b87.md build-87
#
# DOWNLOAD_PREFIX replaces the GitHub release download URL, APPCAST the existing feed and OUT the file written (both default to
# appcast.xml at the repository root).
set -euo pipefail
cd "$(dirname "$0")/.."
DMG=${1:?dmg}; NOTES=${2:?release notes (.md)}; TAG=${3:?tag, e.g. build-87}
[[ -f "$DMG" && -f "$NOTES" ]] || { echo "missing $DMG or $NOTES" >&2; exit 1; }
BIN=${SPARKLE_BIN:-build/prod/SourcePackages/artifacts/sparkle/Sparkle/bin}
PREFIX=${DOWNLOAD_PREFIX:-https://github.com/lokeshreddyveer/DNSResolver/releases/download/$TAG/}
APPCAST=${APPCAST:-appcast.xml}; OUT=${OUT:-appcast.xml}
WORK=$(mktemp -d build/appcast.XXXXXX); trap 'rm -rf "$WORK"' EXIT

[[ -f "$APPCAST" ]] && cp "$APPCAST" "$WORK/appcast.xml"
ditto "$DMG" "$WORK/${DMG:t}"
cp "$NOTES" "$WORK/${DMG:t:r}.md"
"$BIN/generate_appcast" --account dnsresolver --embed-release-notes --maximum-deltas 0 --disable-signing-warning \
  --download-url-prefix "$PREFIX" --link https://reddyapps.app/apps/dns-resolver "$WORK" >&2
cp "$WORK/appcast.xml" "$OUT"
echo "wrote $OUT"
