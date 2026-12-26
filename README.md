<div align="center">
  <img src=".github/icon.png" width="160" height="160" alt="DNS Resolver icon">
  <h1>DNS Resolver</h1>
  <p><strong>Encrypted DNS for your Mac, with local filtering. Native, light and free.</strong></p>

  <a href="https://github.com/lokeshreddyveer/DNSResolver/releases/latest"><img src="https://img.shields.io/github/v/release/lokeshreddyveer/DNSResolver?label=release&style=flat-square" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/macOS-15%2B-0a84ff?style=flat-square" alt="macOS 15 or later">
  <img src="https://img.shields.io/badge/Apple%20silicon%20%26%20Intel-universal-2fe3a6?style=flat-square" alt="Universal: Apple silicon and Intel">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-source--available-8a63f2?style=flat-square" alt="Source-available licence"></a>

  <p>
    <a href="https://github.com/lokeshreddyveer/DNSResolver/releases/latest"><strong>Download for Mac</strong></a> ·
    <a href="https://reddyapps.app/apps/dns-resolver">Website</a> ·
    <a href="https://reddyapps.app/apps/dns-resolver/guide">Guide</a> ·
    <a href="CHANGELOG.md">Changelog</a>
  </p>
</div>

DNS Resolver sends your Mac's DNS lookups to an encrypted resolver you choose, over DNS-over-HTTPS, DNS-over-TLS,
DNS-over-QUIC, DNS-over-HTTP/3 or Oblivious DoH. It can block ads, trackers and malware locally with blocklists and your own
rules, and it shows you exactly what it is doing. No account, no subscription, no ads, and nothing you look up is recorded.

## Install

1. Download the DMG from the [latest release](https://github.com/lokeshreddyveer/DNSResolver/releases/latest).
2. Open it and drag **DNS Resolver** to **Applications**.
3. Open the app, choose a resolver and press **Use**. The first time you use the DNS proxy engine, macOS asks you to allow its
   system extension in **System Settings → General → Login Items & Extensions**.

The app is signed with a Developer ID and notarized by Apple. It needs macOS 15 or later and runs natively on Apple silicon and
Intel Macs.

DNS Resolver keeps itself up to date: it checks once a day and offers each new release, which is signed and verified before it
is installed. Use **DNS Resolver → Check for Updates…** to check now, or **Settings → Updates** to change how it updates. Builds
earlier than 0.1.0 (87) can't update themselves; download the latest release once.

To stop using it, press **Restore system DNS** (Overview or the menu bar), quit the app and move it to the Trash.

## Features

**Encrypted DNS, and nothing else**
- DoH (HTTP/2 and HTTP/1.1), DoT, DoQ, DoH3 and Oblivious DoH.
- Resolvers are reached by IP address, so the app never sends a plaintext lookup to find its own resolver. Certificates are
  always checked against the resolver's host name.
- No silent fallback to your ISP, router or VPN resolver. An optional second resolver from the same provider, which you turn on
  yourself, is the only alternative, and the app tells you when it is in use.
- Built-in providers (Cloudflare, Google Public DNS, Quad9, AdGuard DNS, Control D, NextDNS, OpenDNS, CleanBrowsing, regional
  privacy-focused resolvers and more), your own profiles, and DNS stamps (`sdns://`).

**Two engines**
- **Native** uses macOS's own encrypted DNS settings for DoH and DoT, with no extra process.
- **DNS proxy** adds a small system extension that supports every protocol, filters locally, caches answers, routes private
  domains and reports what it is actually doing.

**Local filtering** (DNS proxy engine)
- Blocklists from a curated catalogue or your own sources (hosts files, domain lists and AdGuard-style rules), updated only
  through your encrypted resolver.
- Your own allow, block, exception and rewrite rules, with clear precedence; record-type and response filtering; DNS rebinding
  protection.
- Temporary exceptions that end by themselves, rule groups, schedules, and a rule tester that shows which rule decided.
  See [Filtering syntax](Documentation/Filtering-syntax.md).

**Private domains and VPNs**
- Send chosen domains, such as a company's internal names, to a specific encrypted resolver.
- Works alongside VPNs, and recovers on its own when the network or VPN changes.

**Diagnostics you can read**
- An honest status: **Active** only after the resolver has answered a real encrypted lookup; otherwise **Unverified** or
  **Degraded**, with the reason.
- Traffic numbers without names, a lookup tool that shows who answered and why, and an opt-in query view that ends by itself
  after 15 minutes.
- A sanitized diagnostic report you can save and share, with resolver addresses, profile identifiers and looked-up names
  left out.

## Privacy

DNS Resolver has no accounts, analytics or telemetry. Profiles, rules and settings stay on your Mac. Statistics live only in
memory. The network traffic it creates is DNS to the resolver you chose, blocklist downloads you turned on, and a daily update
check that asks GitHub for the latest release and sends only the app's version. You can turn update checks off in Settings. Details: [privacy policy](https://reddyapps.app/apps/dns-resolver/privacy).

## Good to know

- **Not leak-proof.** While macOS starts, replaces or restarts the DNS proxy extension, the system can send lookups to the
  network's DNS unencrypted for a moment (about a quarter of a second when the extension is replaced). macOS gives a DNS proxy no
  way to prevent this. Updates that change only the app keep the extension running. More in
  [What macOS does not let this app enforce](Documentation/Security/strict-encrypted-dns.md#what-macos-does-not-let-this-app-enforce).
- Apps with their own built-in encrypted DNS, such as browsers with secure DNS turned on, use their own resolver.
- A VPN that captures DNS itself can take lookups before DNS Resolver sees them.

## Building from source

The source is here so that anyone can read and audit it, and you may build it for your own use (see [LICENSE](LICENSE)).

Requirements: macOS 15 or later, Xcode with Swift 6, and [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`).

```sh
xcodegen generate
xcodebuild -project DNSResolver.xcodeproj -scheme DNSResolver -configuration Debug CODE_SIGNING_ALLOWED=NO build
```

The Debug configuration runs a simulated engine and never changes your Mac's DNS. Real engines need the Production
configuration, Developer ID signing with the Network Extension capability, and your own team identifier, which appears in
`project.yml`, `Apps/macOS/ProxyExtension/Info.plist`, `Packages/DNSKit/Sources/DNSCore/ControlServiceName.swift` and the
code-signing requirement in `Packages/DNSKit/Sources/DNSProxyCore/ProxyRuntime.swift`.

| Path | Contents |
|---|---|
| `Apps/macOS/Sources` | The SwiftUI app and its menu bar extra |
| `Apps/macOS/ProxyExtension` | The DNS proxy system extension |
| `Packages/DNSKit` | The engine: models and policy, providers, filtering, encrypted transports, diagnostics, persistence |
| `Configuration` | Entitlements and build settings |
| `Scripts` | Versioning, signing, packaging and icon scripts |
| `Documentation` | Protocols, filtering syntax, security notes and architecture decisions |

Third-party code is limited to Apple's Swift packages (SwiftNIO, SwiftNIO HTTP/2, SwiftNIO Transport Services, Swift Atomics,
Swift Collections and Swift System) and [Sparkle](https://sparkle-project.org) for app updates. Their licences, and that of the
bundled Public Suffix List, are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Feedback and security

- Questions, bug reports and ideas: support@reddyapps.app. Please leave out resolver addresses and private profile identifiers.
- Security issues: report them privately, as described in [SECURITY.md](SECURITY.md).
- Pull requests are not accepted; see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

DNS Resolver is free to use, and its source is public so that it can be read and audited, but it is not open source.
Copyright © 2026 Reddy Apps. All rights reserved. [LICENSE](LICENSE) says what you may do; anything
else, including redistribution and commercial reuse, needs permission.

The Build 66 snapshot (tag `build-66`) was published under the Apache License 2.0 and stays under it for anyone who has it.
Third-party components keep their own licences.
