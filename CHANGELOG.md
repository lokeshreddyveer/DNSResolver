# Changelog

Builds are numbered. Build 85 was the first signed public release; Build 87 replaces it. The extension has its own build number, which changes only
when the extension's inputs change.

## Build 87 (0.1.0) — 2026-12-26

Replaces Build 85. Extension build 84 is unchanged, so updating does not replace or restart the extension.

### Added
- Automatic updates: **Check for Updates…** in the DNS Resolver menu, and an Updates section in Settings with daily automatic
  checks (on by default), optional automatic download and install, **Check Now** and the time of the last check.
- Every update is verified before it is opened: the update feed is signed, and each disk image carries an EdDSA signature
  checked against the key built into the app.
- Settings → About shows the build next to the version.

### Changed
- Third-party notices and Help → Acknowledgements include Sparkle (MIT) and the code it bundles.

## Build 85 (0.1.0) — 2026-12-25

Performance and resource use, plus licensing and packaging. Extension build 84. Builds 80–84 were internal builds; this
entry covers all of them.

### Changed
- Overview and the menu bar refresh status only when something changes: about 0.1 ms of CPU a second with the window hidden,
  down from about 1.5 ms.
- The extension decodes its filter once at start instead of twice: start CPU 116 → 62 ms, start peak 61.5 → 36 MB.
- A settings-only change writes about 45 KB instead of rewriting the whole 10.7 MB filter; an identical change writes nothing.
- Settings no longer rasterises card borders (first visit about 104 → 62 MB), and the extension frees memory after each read
  (about 34 → 23 MB with the window closed).
- The diagnostic report is built and saved off the main thread and can be cancelled.
- Domain routes lost at launch are sent again, and routes are compared before the resolver is checked again. The Exceptions
  list shows the end time the DNS proxy enforces.
- Idle encrypted connections are shared across resolvers under one budget, and stale ones close when any resolver opens a new
  one, so configurations with many resolvers no longer run out of descriptors.
- Diagnostic reports and copied activity logs leave out every part of a private name and any address.

### Licensing and packaging
- DNS Resolver is proprietary from this build: `LICENSE` ships inside the app and beside it in the disk image. Build 66, published
  earlier under the Apache License 2.0, keeps that licence.
- Help → Acknowledgements shows the licence and the third-party notices (SwiftNIO, SwiftNIO HTTP/2, SwiftNIO Transport Services,
  Swift Atomics, Swift Collections, llhttp) and no longer calls the app Apache-licensed.
- The uncompressed Public Suffix List the app uses ships in the app as its MPL-2.0 source form.
- Copyright shown in Finder, the About panel and Settings → About: "© 2026 Reddy Apps".
- New app icon, drawn from scratch in the same colours.

### Known issues
- Not leak-proof and not fully fail-closed. While macOS replaces or restarts the extension, lookups can go to the network's DNS
  unencrypted. At an extension replacement that was about 12 packets in 0.24 s. Updating the app alone, as from
  Build 84 to 85, doesn't restart the extension. See [What macOS does not let this app enforce](Documentation/Security/strict-encrypted-dns.md#what-macos-does-not-let-this-app-enforce).


## Build 79 (0.1.0) — 2026-12-21

Diagnostics and statistics. Extension build 77.

### Added
- Traffic card on the Diagnostics screen: lookups, cache hits, latency, failures and blocked lookups for the current period, kept
  apart per resolver and per session, with no names. Counts live in the extension's memory only and start again when it restarts.
- Lookup tool: look up a name and record type through the running proxy and see the answer, its records, who answered, the cache
  outcome, the route and any filtering or rebinding decision. "Fresh answer" asks the resolver without reading or changing the
  cache and says whether the resolver was contacted.
- Temporary query inspection, off by default: a list of the Mac's lookups for at most 15 minutes and 200 entries, held in the
  extension's memory only. It ends on Stop, when the time is up, when the app that started it quits or is force-quit, and when the
  extension restarts; its entries are discarded each time and never written anywhere.
- Diagnostic report: a sanitized text report built from an explicit list of fields, previewed before saving, saved only where you
  choose with owner-only permissions. It leaves out resolver URLs, profile identifiers, addresses, host and user names and every
  looked-up or captured name.

### Known issues
- Not leak-proof and not fully fail-closed: see [What macOS does not let this app enforce](Documentation/Security/strict-encrypted-dns.md#what-macos-does-not-let-this-app-enforce).


## Build 78 (0.1.0) — 2026-12-18

Privacy and security. Extension build 76.

### Added
- Ordinary queries over DoT, DoH, DoH3 and DoQ are padded to 128-byte blocks (RFC 7830, RFC 8467). ODoH keeps its own padding.
  Signed and unusual messages go out unchanged; nothing is retried unpadded.
- Every eligible query asks the resolver not to pass this network's subnet on to other servers (the zero-prefix Client Subnet
  request, RFC 7871), including ordinary macOS lookups that arrive without EDNS. An app's Client Subnet carrying an address, its
  DNS cookie and its keepalive are removed before the cache and every resolver. Resolvers decide whether to honour the request.
- Replies are checked for well-formed SRV, TXT, DNAME, SVCB and HTTPS records.
- Local DNS over TCP has connection limits (64 in all, 16 per app) and deadlines; control messages from the app are size-checked
  before any resolver is contacted.
- TLS 1.2 is the minimum for DoT and DoH, with forward-secret AEAD suites only; QUIC transports require TLS 1.3.
- Files the app and the extension write for themselves are readable by the owner only.
- The proxy configuration macOS keeps (readable by every local account) no longer contains resolver names, paths or profile IDs.
  The full configuration stays in the extension's root-only store; with nothing saved the extension refuses lookups and never
  picks a resolver of its own.

### Known issues
- Not leak-proof and not fully fail-closed: see [What macOS does not let this app enforce](Documentation/Security/strict-encrypted-dns.md#what-macos-does-not-let-this-app-enforce).
- The Native engine uses macOS's own encrypted DNS: the app cannot pad its queries or add the Client Subnet request there.
- CleanBrowsing over DoT can time out on networks that filter port 853 intermittently; its DoH endpoint is not affected.


## Build 74 (0.1.0) — 2026-12-18

Split DNS and network interoperability. Extension build 72.

### Added
- Domain routing: send a domain and its subdomains, only that exact name, or only its subdomains to a chosen encrypted resolver
  (a catalog resolver or a custom profile). The longest matching suffix wins, the same way in the app's preview and in the
  extension, and a route can carve a name back out to the main resolver.
- Private-network routes. They never fall back to the public resolver, and rebinding protection applies unless the route allows
  private addresses. A route whose resolver is missing or deleted fails visibly instead of sending the name elsewhere.
- Each route target keeps its own verified resolver settings, cache entries and health.
- Local, upstream and combined exceptions, permanent or temporary, committed together with the routes, with a defined order
  against filtering. Temporary exceptions are timed on a continuous clock.
- The routing card reports "Configuration applied" only after the running extension's routes are read back.
- Domains declared by an active VPN hold the matching routes back. A network change starts a new generation for reachability.
- Regional privacy-focused providers from Europe and Switzerland, each on the transports verified for every published address.

### Fixed in this build
- Successful extension upgrades and rollbacks no longer use up the two-attempt activation limit. Only attempts made while the
  same build stays installed count. The limit still stops repeated failed, cancelled or interrupted activations.

### Known issues
- Not leak-proof and not fully fail-closed: see [What macOS does not let this app enforce](Documentation/Security/strict-encrypted-dns.md#what-macos-does-not-let-this-app-enforce).
- The temporary-exception domain field can be offered one-time-code AutoFill by macOS.


## Build 66 (0.1.0) — 2026-12-16

First public source release (tag `build-66`), under the Apache License 2.0.

### Included
- Encrypted-only resolution over DoH (HTTP/2 and HTTP/1.1), DoT, DoQ, DoH3 and Oblivious DoH, in a Native engine and a DNS
  proxy system extension.
- Verified resolver switching without restarting the extension, with truthful Active, Unverified and Degraded status.
- Local filtering engine: rule types, precedence, rewrites, record-type and response filtering, rebinding protection, temporary
  exceptions and a rule tester.
- Blocklist catalogue and custom sources, secure incremental updates, rule groups, presets and schedules.
- Connection reuse, query coalescing, a bounded cache, negative caching of failures, address racing and recovery after
  network changes.

### Fixed in this build
- A failure remembered on the previous network no longer refuses the same lookup on the new network.
- Recovery and Degraded status now count only replies sent on the current network. A SERVFAIL or REFUSED restarts the
  recovery streak, and late replies from a previous network no longer change the current network's status.
- A DoQ connection that has not answered yet is no longer kept because of an answer on an older connection. Retired
  connections are no longer remembered indefinitely.
- An abandoned DoQ connection attempt is now cancelled when its last waiter leaves.
- Only ordinary lookups may be sent on a second DoQ stream. Signed, key-exchange and zone-transfer queries, and queries with
  unknown EDNS options, are never sent twice.
- A connection attempt started just as an address race finished is now cancelled at once.
- A failure on the previous network no longer starts a fallback cool-down on the new one.

### Known issues
- Not leak-proof and not fully fail-closed: see [What macOS does not let this app enforce](Documentation/Security/strict-encrypted-dns.md#what-macos-does-not-let-this-app-enforce).
- The temporary-exception domain field can be offered one-time-code AutoFill by macOS.
