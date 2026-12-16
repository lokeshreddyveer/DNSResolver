#!/bin/zsh
# Keeps the system extension's build number in step with what actually goes into its executable, independently of the app's.
#
#   Scripts/extension-version.sh --check    exit 1 if the extension inputs changed without a new build number (CI, tests)
#   Scripts/extension-version.sh --update   bump EXTENSION_BUILD only if the inputs changed (run before every build)
#   Scripts/extension-version.sh --print    print the current build number and input hash
#
# Inputs = everything linked into or configuring the extension: the extension's own sources and entitlements, and the
# Swift modules it links statically (DNSCore, DNSFilterCore, DNSProxyCore), the package manifest and the resolved versions of every
# third-party dependency (SwiftNIO and friends are compiled into it), the extension target's block of the project definition (not the app's), and the
# shared build configuration files. UI-only changes (the app target, DesignSystem,
# PlatformMacOS, Persistence, DNSProviders, tests, docs) are not inputs, so a UI-only release keeps the same extension version and
# macOS does not replace or restart the extension.
set -euo pipefail
cd "$(dirname "$0")/.."
XC=Configuration/Build/ExtensionVersion.xcconfig
HASHFILE=Configuration/Build/ExtensionInputs.sha256

inputs() {
  { find Apps/macOS/ProxyExtension -type f ! -name '.DS_Store' \
      ! -name 'Info.plist' | sort
    echo Configuration/Entitlements/Proxy.entitlements
    find Packages/DNSKit/Sources/DNSCore Packages/DNSKit/Sources/DNSFilterCore Packages/DNSKit/Sources/DNSProxyCore -type f -name '*.swift' | sort
    echo Packages/DNSKit/Package.swift
    for f in Packages/DNSKit/Package.resolved DNSResolver.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved; do [[ -f "$f" ]] && echo "$f"; done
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
current_build() { sed -n 's/^EXTENSION_BUILD *= *//p' "$XC"; }

[[ -f "$XC" ]] || { mkdir -p "$(dirname "$XC")"; echo "EXTENSION_BUILD = 1" > "$XC"; }
now=$(hash_inputs)
recorded=$( [[ -f "$HASHFILE" ]] && cat "$HASHFILE" || echo none )
case "${1:---print}" in
  --print) echo "build $(current_build) inputs $now (recorded $recorded)";;
  --check) if [[ "$now" == "$recorded" ]]; then echo "extension version $(current_build) matches its inputs"; else
             echo "error: the extension's inputs changed but EXTENSION_BUILD was not bumped; run Scripts/extension-version.sh --update" >&2; exit 1; fi;;
  --update) if [[ "$now" == "$recorded" ]]; then echo "extension build $(current_build) unchanged (inputs identical)"; else
             old=$(current_build); n=$(( old + 1 )); echo "EXTENSION_BUILD = $n" > "$XC"; echo "$now" > "$HASHFILE"
             echo "extension inputs changed: build $old -> $n"; fi;;
  *) echo "usage: $0 --check|--update|--print" >&2; exit 2;;
esac
