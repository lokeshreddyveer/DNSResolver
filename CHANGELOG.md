# Changelog

Builds are numbered; the marketing version stays 0.1.0 until the first public release. The extension has its own build number,
which changes only when the extension's inputs change.

## Build 66 (0.1.0) — 2026-12-16

First public source release. Baseline for roadmap Phase 4 (tag `build-66`).

### Included (roadmap Phases 0 to 3)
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
- Live checks still required before a final release: VPN kill switch after an unexpected drop, sleep and wake, reboot, Native
  engine approval, slow and blocked-transport routes, IPv6-only networks (NAT64/CLAT).
- The temporary-exception domain field can be offered one-time-code AutoFill by macOS.
- The UI tests take the first window, so a system pop-up (such as AutoFill) can be picked instead of the app's main window.
