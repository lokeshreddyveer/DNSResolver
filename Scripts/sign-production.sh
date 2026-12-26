#!/bin/zsh
# Signs the unsigned Production build with Developer ID: first the DNS proxy system extension, then Sparkle, then the app.
# Local test signing: TIMESTAMP=--timestamp=none. Release/notarization needs the default secure timestamp.
# Usage: SIGN_IDENTITY=<sha1 or name> PROFILE=<app profile> PROXY_PROFILE=<extension profile> Scripts/sign-production.sh [App.app]
set -euo pipefail
APP="${1:-build/prod/Build/Products/Production/DNS Resolver.app}"
: "${SIGN_IDENTITY:?set SIGN_IDENTITY (security find-identity -v -p codesigning)}"
: "${PROFILE:?set PROFILE (app)}"
: "${PROXY_PROFILE:?set PROXY_PROFILE (extension)}"
EXT="$APP/Contents/Library/SystemExtensions/com.dnsresolver.app.dnsproxy.systemextension"
[[ -d "$EXT" ]] || { echo "missing system extension at $EXT"; exit 1; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

ids() { # profile -> sets APPID TEAM
  security cms -D -i "$1" > "$TMP/p.plist"
  APPID=$(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.application-identifier" "$TMP/p.plist")
  TEAM=$(/usr/libexec/PlistBuddy -c "Print :Entitlements:com.apple.developer.team-identifier" "$TMP/p.plist")
}
head='<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>'

# Extension
ids "$PROXY_PROFILE"
cp "$PROXY_PROFILE" "$EXT/Contents/embedded.provisionprofile"
cat > "$TMP/ext.plist" <<PL
$head
<key>com.apple.application-identifier</key><string>$APPID</string>
<key>com.apple.developer.team-identifier</key><string>$TEAM</string>
<key>com.apple.developer.networking.networkextension</key><array><string>dns-proxy-systemextension</string></array>
<key>com.apple.security.application-groups</key><array><string>$TEAM.group.com.dnsresolver.app</string></array>
</dict></plist>
PL
codesign --force --options runtime ${TIMESTAMP:---timestamp} --entitlements "$TMP/ext.plist" --sign "$SIGN_IDENTITY" "$EXT"

# Sparkle, embedded in the app only. The app is not sandboxed, so Sparkle's XPC services (for sandboxed apps) are left out; the
# rest is signed inside-out with the app's identity and the hardened runtime, never with --deep (Sparkle's code-signing notes).
SPK="$APP/Contents/Frameworks/Sparkle.framework"
[[ -d "$SPK" ]] || { echo "missing Sparkle.framework at $SPK"; exit 1; }
rm -rf "$SPK/XPCServices" "$SPK/Versions/B/XPCServices"
for item in "$SPK/Versions/B/Autoupdate" "$SPK/Versions/B/Updater.app" "$SPK"; do
  codesign --force --options runtime ${TIMESTAMP:---timestamp} --sign "$SIGN_IDENTITY" "$item"
done

# App
ids "$PROFILE"
cp "$PROFILE" "$APP/Contents/embedded.provisionprofile"
cat > "$TMP/app.plist" <<PL
$head
<key>com.apple.application-identifier</key><string>$APPID</string>
<key>com.apple.developer.team-identifier</key><string>$TEAM</string>
<key>com.apple.developer.networking.networkextension</key><array><string>dns-settings</string><string>dns-proxy-systemextension</string></array>
<key>com.apple.developer.system-extension.install</key><true/>
<key>com.apple.security.application-groups</key><array><string>$TEAM.group.com.dnsresolver.app</string></array>
</dict></plist>
PL
codesign --force --options runtime ${TIMESTAMP:---timestamp} --entitlements "$TMP/app.plist" --sign "$SIGN_IDENTITY" "$APP"
codesign --verify --strict --deep --verbose=2 "$APP"
codesign -d --entitlements - "$APP" 2>&1 | grep -E "application-identifier|networkextension|dns-|system-extension"
codesign -d --entitlements - "$EXT" 2>&1 | grep -E "application-identifier|dns-proxy"
