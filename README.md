# DNS Resolver

A lightweight, native macOS encrypted DNS resolver with advanced local filtering, privacy-focused DNS protocols and VPN
compatibility.

DNS Resolver sends the Mac's DNS lookups to an encrypted resolver that you choose, over DNS-over-HTTPS, DNS-over-TLS,
DNS-over-QUIC, DNS-over-HTTP/3 or Oblivious DoH. It can also filter lookups locally with your own rules and blocklists. Plain
DNS is never used as a transport or as a fallback: if the chosen resolver cannot be reached, lookups fail instead of going
somewhere else.

> **Status:** under active development. The current baseline is **Build 66** (version 0.1.0, tag `build-66`). Phases 0 to 3
> of the [roadmap](Documentation/ROADMAP.md) are complete. Signed binaries are not published yet; build from source.
> Read [Known macOS limitations](#known-macos-limitations) before relying on it: **the app is not leak-proof and not fully
> fail-closed.**

## Features

**Encrypted DNS only**
- DoH (RFC 8484, HTTP/2 and HTTP/1.1), DoT (RFC 7858), DoQ (RFC 9250), DoH3 (RFC 9114) and Oblivious DoH (RFC 9230).
- Resolvers are reached by IP address, so the app never sends a plaintext lookup to find its own resolver. Certificates are
  always verified for the resolver's host name.
- No fallback to the system, ISP, DHCP or VPN resolver. The only optional second choice is an encrypted resolver of the same
  provider, which you turn on yourself and which the status reports when it is in use.
- A curated provider catalogue (Cloudflare, Google Public DNS, Quad9, AdGuard DNS, Control D, OpenDNS, CleanBrowsing and
  others), custom profiles and DNS stamps (`sdns://`).

**Two engines**
- **Native:** the system's encrypted DNS settings (`NEDNSSettingsManager`), for DoH and DoT, with no extra process.
- **DNS proxy:** a system extension (`NEDNSProxyProvider`) that carries every supported protocol, applies local filtering,
  caches answers and reports what it is actually doing to the app over an authenticated XPC channel.

**Local filtering** (optional, in the DNS proxy engine)
- Exact, suffix, keyword, wildcard and bounded regular-expression rules; allow, block, exception and rewrite rules with
  deterministic precedence.
- Record-type filtering, CNAME, DNAME and SVCB/HTTPS chain handling, and IPv4/IPv6 response filtering with CIDR matching.
- Hostname mappings, opt-in DNS rebinding protection, temporary exceptions and a rule tester that shows which rule decided.
- Blocklists from a curated catalogue or your own sources (hosts, domain lists and an AdGuard-syntax subset). Updates are
  conditional, incremental and downloaded only through the encrypted resolver. The last good policy is kept if an update fails.
- Rule groups, presets and optional schedules. See [Filtering syntax](Documentation/Filtering-syntax.md).

**Resolution and reliability**
- Connection reuse, query coalescing, a bounded cache and a short negative cache for failures (RFC 9520).
- IPv4/IPv6 endpoint selection that races addresses and cancels the losers.
- Recovery after network changes (a VPN connecting or disconnecting, Wi-Fi changes): connections from the old route are
  retired and the resolver is verified again on the new one.
- Truthful status: **Active** only after the resolver answered a real encrypted query; otherwise **Unverified** or
  **Degraded**, with the reason.

## Known macOS limitations

These are limits of the platform or of this version. The app's status does not hide them.

- **Not fail-closed during an extension crash or restart.** A DNS proxy provider is not a fail-closed mechanism. In testing,
  after the proxy extension was killed, macOS sent DNS queries to the network's own resolver in plaintext during a gap of
  about one second before the extension restarted. Local filtering is bypassed during that gap too. No supported API closes it.
- **VPN tunnel providers.** With a third-party packet-tunnel VPN connected, lookups made by the VPN's own tunnel process were
  observed going out in plaintext without being handed to the proxy. The app has no API to intercept them.
- **Other bypasses.** Apps with their own encrypted DNS (for example browsers with secure DNS turned on), traffic sent
  straight to IP addresses, and VPNs that capture DNS themselves do not go through the app. Before the proxy is first
  enabled, and after "Restore system DNS", DNS is whatever macOS had.
- **Approvals.** macOS asks once to approve the system extension and the DNS settings; the app cannot approve them itself.
- **Protocol coverage.** DNSCrypt is unavailable, because its certificate is fetched with an unencrypted lookup. AdGuard DNS is
  not offered over DoQ, because it accepted the QUIC handshake but did not answer queries in testing. DoT pipelining is
  disabled; ordinary DoT works.
- **Not yet verified live:** VPN kill-switch behaviour after an unexpected VPN drop, sleep and wake, reboot, Native engine
  approval, slow and blocked-transport routes, and IPv6-only networks (NAT64/DNS64, 464XLAT). These are mandatory checks
  before a final release; see the [roadmap](Documentation/ROADMAP.md).

More detail: [Strict encrypted DNS policy](Documentation/Security/strict-encrypted-dns.md) and
[Threat model](Documentation/Security/threat-model.md).

## Architecture

| Path | Contents |
|---|---|
| `Apps/macOS/Sources` | SwiftUI app and menu-bar extra |
| `Apps/macOS/ProxyExtension` | The DNS proxy system extension |
| `Packages/DNSKit` | Swift package with the engine: `DNSCore` (models, validation, strict policy, state machine), `DNSProviders` (catalogue), `DNSFilterCore` (rules, compiler, list updates), `DNSProxyCore` (encrypted clients, cache, pipeline, XPC runtime), `DNSDiagnostics`, `Persistence`, `DesignSystem`, `PlatformMacOS` |
| `Configuration` | Entitlements and build settings |
| `Scripts` | Test, versioning, signing and packaging scripts |
| `Documentation` | Protocols, filtering syntax, security notes, architecture decisions and the roadmap |

`project.yml` ([XcodeGen](https://github.com/yonaskolb/XcodeGen)) generates the Xcode project. The extension's build number
follows its own inputs (`Scripts/extension-version.sh`), so a UI-only release does not replace the running extension.

Third-party dependencies are Apple's Swift packages only: SwiftNIO, SwiftNIO HTTP/2, SwiftNIO Transport Services, Swift
Atomics, Swift Collections and Swift System (all Apache-2.0), pinned in `Packages/DNSKit/Package.resolved`.

## Building

**Requirements:** macOS 15 or later, Xcode with Swift 6 (developed with Xcode 27.2), and XcodeGen (`brew install xcodegen`).

```sh
xcodegen generate
xcodebuild -project DNSResolver.xcodeproj -scheme DNSResolver -configuration Debug CODE_SIGNING_ALLOWED=NO build
```

| Configuration | Entitlements | Behaviour |
|---|---|---|
| Debug | none | Simulated engine, in memory. Never changes the Mac's DNS. |
| Release | none | Real adapters; applying fails with "entitlement missing". |
| Production | Network Extension (`dns-settings`, DNS proxy), system extension | Real engines. Must be Developer ID signed and notarized. |

**Production builds** need an Apple Developer account with the Network Extensions capability, Developer ID provisioning
profiles for the app and the extension, and your own team identifier. The team identifier is part of the app group and the
extension's XPC service name, so a fork signed by another team must change it in `project.yml`,
`Apps/macOS/ProxyExtension/Info.plist`, `Packages/DNSKit/Sources/DNSCore/ControlServiceName.swift` and the code-signing
requirement in `Packages/DNSKit/Sources/DNSProxyCore/ProxyRuntime.swift`. The signing scripts take everything secret from
environment variables:

```sh
SIGN_IDENTITY=<identity> PROFILE=<app profile> PROXY_PROFILE=<extension profile> Scripts/sign-production.sh
SIGN_IDENTITY=<identity> Scripts/make-dmg.sh "<path to DNS Resolver.app>" <output.dmg>
```

`Scripts/dev-notarized-install.sh stage` builds, signs, notarizes (`NOTARY_PROFILE`, a `notarytool` keychain profile) and
verifies a copy; `install` is a separate step that keeps the previous app for rollback.

## Testing

```sh
Scripts/test-package.sh     # package tests, with bounded parallelism (the timing tests need it)
xcodebuild test -project DNSResolver.xcodeproj -scheme DNSResolver -only-testing:DNSResolverUITests   # UI tests, simulated engine
```

Tests that talk to public resolvers are opt-in, for example `DNS_LIVE_PROTOCOLS=1 swift test --filter LiveProtocolTests`.
They never run by default.

## Installation

No signed release is published yet. Releases will be a notarized Developer ID disk image (not the Mac App Store). To try the
app now, build it from source as described above.

## Contributing and security

- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md): please report vulnerabilities privately.
- [Changelog](CHANGELOG.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
