#!/bin/zsh
# Keeps the system extension's build number in step with what actually goes into its executable, independently of the app's.
#
#   Scripts/extension-version.sh --check    exit 1 if the extension inputs changed without a new build number (CI, tests)
#   Scripts/extension-version.sh --update   bump EXTENSION_BUILD only if the inputs changed (run before every build)
#   Scripts/extension-version.sh --print    print the current build number and input hash
#
# Inputs = everything linked into or configuring the extension: the extension's own sources and entitlements, and the
# Swift modules it links statically (DNSCore, DNSFilterCore, DNSProxyCore), the package manifest and the resolved versions of every
# third-party dependency (SwiftNIO and friends are compiled into it; app-only packages such as Sparkle are not), the extension target's block of the project definition (not the app's), and the
# shared build configuration files. UI-only changes (the app target, DesignSystem,
# PlatformMacOS, Persistence, DNSProviders, tests, docs) are not inputs, so a UI-only release keeps the same extension version and
# macOS does not replace or restart the extension.
set -euo pipefail
SELF=${0:A}
cd "$(dirname "$0")/.."
XC=Configuration/Build/ExtensionVersion.xcconfig
HASHFILE=Configuration/Build/ExtensionInputs.sha256

inputs() {
  { find Apps/macOS/ProxyExtension -type f ! -name '.DS_Store' \
      ! -name 'Info.plist' | sort
    echo Configuration/Entitlements/Proxy.entitlements
    find Packages/DNSKit/Sources/DNSCore Packages/DNSKit/Sources/DNSFilterCore Packages/DNSKit/Sources/DNSProxyCore -type f -name '*.swift' | sort
    echo Packages/DNSKit/Package.swift
    [[ -f Packages/DNSKit/Package.resolved ]] && echo Packages/DNSKit/Package.resolved
    find Configuration/Build -type f -name '*.xcconfig' ! -name 'ExtensionVersion.xcconfig' 2>/dev/null | sort
  } | sort -u
}
hash_inputs() {
  # Info.plist is hashed with the version line removed, so a version bump does not change the hash it was derived from.
  { for f in $(inputs); do echo "$f"; shasum -a 256 < "$f"; done
    echo project.yml:DNSResolverProxy; awk '/^  DNSResolverProxy:/{f=1;print;next} f&&/^  [A-Za-z]/{f=0} f' project.yml | shasum -a 256
    echo Info.plist; grep -v 'CFBundleVersion' Apps/macOS/ProxyExtension/Info.plist 2>/dev/null | shasum -a 256
  } | shasum -a 256 | cut -d' ' -f1
}
# The Xcode project's Package.resolved also pins app-only packages (Sparkle), so it is not hashed. Instead, every package the
# extension links must be pinned there at exactly the revision DNSKit's Package.resolved (which is hashed) records.
XCODE_PINS=DNSResolver.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved
pins() { awk -F'"' '/"identity"/{id=$4} /"revision"/{print id, $4}' "$1" | sort; }
check_pins() {
  [[ -f "$XCODE_PINS" ]] || return 0
  local missing
  missing=$(comm -23 <(pins Packages/DNSKit/Package.resolved) <(pins "$XCODE_PINS"))
  [[ -z "$missing" ]] || { echo "error: $XCODE_PINS pins the extension's packages differently from Packages/DNSKit/Package.resolved:" >&2
                          print -r -- "$missing" >&2; exit 1; }
}
current_build() { sed -n 's/^EXTENSION_BUILD *= *//p' "$XC"; }
# Replaces a file in one step (write a sibling, then rename), so a reader never sees it empty or half written.
replace() { print -r -- "$2" > "$1.new.$$" && mv -f "$1.new.$$" "$1"; }
trap 'rm -f "$XC.new.$$" "$HASHFILE.new.$$"' EXIT

# --update is a read-compare-write of two files: concurrent runs could each see the old hash and bump in turn, or read the build
# file while another run rewrote it. One --update at a time (lock on this script, released when the process exits), and the
# hash and build number are read only after the lock is held.
if [[ "${1:-}" == --update ]]; then
  zmodload zsh/system
  zsystem flock -t 120 -i 0.05 "$SELF" || { echo "error: another extension-version.sh --update is still running" >&2; exit 1; }
fi
[[ -f "$XC" ]] || { mkdir -p "$(dirname "$XC")"; replace "$XC" "EXTENSION_BUILD = 1"; }
check_pins
now=$(hash_inputs)
recorded=$( [[ -f "$HASHFILE" ]] && cat "$HASHFILE" || echo none )
case "${1:---print}" in
  --print) echo "build $(current_build) inputs $now (recorded $recorded)";;
  --check) if [[ "$now" == "$recorded" ]]; then echo "extension version $(current_build) matches its inputs"; else
             echo "error: the extension's inputs changed but EXTENSION_BUILD was not bumped; run Scripts/extension-version.sh --update" >&2; exit 1; fi;;
  --update) if [[ "$now" == "$recorded" ]]; then echo "extension build $(current_build) unchanged (inputs identical)"; else
             old=$(current_build)
             # Never derive a build from an unreadable number ("" + 1 would restart the extension's builds at 1).
             [[ "$old" == <1-> ]] || { echo "error: $XC does not hold a build number ('$old'); nothing was changed" >&2; exit 1; }
             n=$(( old + 1 ))
             # Build number first, then the hash: if the run stops in between, the next --update bumps once more (a skipped
             # number) instead of leaving changed inputs under the old number.
             replace "$XC" "EXTENSION_BUILD = $n"; replace "$HASHFILE" "$now"
             echo "extension inputs changed: build $old -> $n"; fi;;
  *) echo "usage: $0 --check|--update|--print" >&2; exit 2;;
esac
