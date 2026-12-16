# DNS Resolver: development roadmap

The approved development roadmap. Phases are delivered one at a time; Phases 0 to 3 are complete, and Phase 4 is next.

## Product objectives

Build a lightweight, secure, reliable and responsive native macOS encrypted DNS utility with advanced local DNS filtering.

Priorities:
- Strict encrypted DNS.
- Minimal CPU and memory consumption.
- Fast DNS resolution and a responsive native UI.
- A small universal application bundle.
- Reliable interoperability with VPNs.
- No new out-of-pocket expenses.
- Developer ID signed and notarized distribution.

Preserve:
- the existing SwiftUI architecture;
- the DNSKit packages;
- the Native DNS engine;
- the DNS Proxy system extension;
- authenticated XPC communication;
- all existing functionality.

## Phase 0: Foundation and stabilization

Preserve the final verified Build 55 baseline, or any later stabilization baseline.

Phase 0 includes all completed work on:
- engine lifecycle;
- transport reliability;
- resolver switching;
- filter synchronization;
- health classification;
- packaging optimization;
- onboarding;
- compatibility guidance.

The one-time Native approval prototype was investigated and rejected on the tested macOS version. Do not repeat it without new evidence. Preserve the safe approval handoff and the documented macOS limitations.

Record the final regression results before closing this phase.

## Phase 1: Advanced DNS filtering engine

Audit, then implement only the capabilities that are missing or incomplete:
- Exact domain, suffix, keyword, wildcard and bounded regex matching.
- Deterministic rule precedence and conflict resolution.
- Allow, block, exception and rewrite rules.
- Advanced DNS record-type filtering.
- CNAME, DNAME and SVCB/HTTPS record handling.
- IPv4/IPv6 response filtering and CIDR matching.
- Typed DNS rewrites and hostname mappings.
- Opt-in DNS rebinding protection, with appropriate private-network exceptions.
- Temporary exceptions and rule inspection.
- Safe, immutable compiled policies and bounded execution.
- DNSSEC-aware handling of modified responses.

Preserve the single global local-filtering switch and the separation between filtering and upstream resolver selection.

## Phase 2: Blocklists and policy management

- A curated blocklist catalog and custom sources.
- Named rule groups and filtering categories.
- Validation of supported formats, and import previews.
- Deduplication and conflict detection.
- Incremental, conditional and secure list updates.
- List health and update-failure reporting.
- Atomic policy publication and exact revision acknowledgement.
- Recovery to the last known good policy.
- Optional schedules and policy presets.
- No redundant compilation, publication or memory spikes.

## Phase 3: Intelligent DNS resolution and transports

**Status:** complete (2026-12-16). Post-completion stabilization of network-change handling, QUIC connection lifecycle, recovery
reporting and cancellation is in Build 66, the current baseline. DoT pipelining stays off; deferred live checks are listed under
"Final: Comprehensive verification".

- Improve the existing DoH, DoT, DoQ, DoH3 and ODoH implementations.
- Investigate whether DNSCrypt can meet the policy, without enabling it prematurely.
- Connection pooling and reuse.
- Query coalescing and correct cancellation.
- Cache efficiency, bounded negative caching and failure handling.
- Adaptive connection deadlines, based on measured evidence.
- Network recovery, and correction of stale Degraded states.
- Protocol recommendations based on actual network conditions.
- Secure fallback policies that are configured explicitly.
- IPv4/IPv6 endpoint selection.
- Stale-answer behaviour, evaluated only under strict security constraints.
- **IPv6 compatibility (finding of 2026-12-14, Phase 2 freeze).** The Mac was on an IPv6-only mobile hotspot (gateway 192.0.0.1,
  local 192.0.0.2, carrier IPv6 only). There:
  - plain IPv4 sockets to resolver addresses timed out (`nc` and Python, ports 853 and 443, AdGuard, Cloudflare, Quad9);
  - `curl https://1.1.1.1/` connected at first, then timed out;
  - switching the proxy to AdGuard DoT at the IPv4 literal 94.140.14.14 failed within 5 ms with "network unreachable".

  The cause is not established. The candidates are whether the transports connect to IPv4 literals without NAT64 address
  synthesis, a broken 464XLAT path on that hotspot, and the route check. This must be confirmed before any connection logic
  changes. Scope:
  - research and verify IPv4-only, IPv6-only and dual-stack networks; NAT64, DNS64 (RFC 6147) and 464XLAT (RFC 6877);
    resolver endpoints that are IPv4-only or IPv6-only; IPv4 address synthesis (RFC 7050, RFC 8880);
  - secure bootstrap, and IPv4/IPv6 connection selection with Happy Eyeballs v2 (RFC 8305);
  - mobile hotspots, VPN transitions and network recovery;
  - every encrypted transport now supported: DoH (HTTP/1.1 and HTTP/2), DoH3, DoT, DoQ, ODoH and DNSCrypt where enabled,
    plus list downloads, which use the selected resolver;
  - keep strict encrypted-only routing, certificate verification, VPN compatibility and the existing transport reliability.

  The Phase 2 test that depended on reaching AdGuard over DoT now runs against a local encrypted fixture. The public check is
  the opt-in live test `liveRuntimeAppliesAdGuardOverDoT` (`DNS_LIVE_DOT=1`).

Do not duplicate the existing transport infrastructure or introduce a plaintext fallback.

**Carried over from Phase 2: deferred live verification, not passed or waived.** Kill-switch disconnect and reconnect; Native
engine approval and compatibility; reboot and configuration persistence; scheduled-list activation and expiration; configuration
restoration and verification.

## Phase 4: Split DNS and network interoperability

- Domain-specific encrypted upstream assignments.
- Named resolver groups.
- Private-domain and internal-network handling.
- Deterministic longest-suffix routing.
- Route-specific isolation of cache, policy and health.
- Network-specific configurations, where macOS supports them.
- Interoperability with VPNs, Private Relay, sleep/wake and network changes.
- Validation and diagnostics of routing decisions.

Preserve operating-system routing and VPN kill-switch behaviour. Never send private queries to public resolvers as an unintended fallback.

**Baseline (2026-12-16):** Build 66 (app 66, extension 66), tag `build-66`.
- Preserve: ordinary DoT, DoT pipelining off (`defaultPipelining = nil`), DoQ sequential stream recovery.
- Carried forward, mandatory before the final release: every deferred live check under "Final: Comprehensive verification".
- Known issues recorded for later correction (not changed in Build 66):
  1. UI tests take `app.windows.firstMatch`; a system pop-up window (AutoFill) can be picked instead of the app's main window.
  2. The temporary-exception domain field can be offered one-time-code AutoFill (seen during the Build 66 UI run).

### Country-specific privacy-focused encrypted DNS providers (added 2026-12-16; not implemented in Phase 3)

Add regional resolvers to the provider catalogue, labelled by the country or region that operates them. The catalogue currently
holds Cloudflare, Google Public DNS, Quad9, AdGuard DNS, NextDNS, Control D, OpenDNS and CleanBrowsing.

**Candidates** (desk research on 2026-12-16 from operators' pages and press; nothing was queried or tested):

| Provider | Operator, location | Encrypted transports (as published) | Filtering | Notes to verify |
|---|---|---|---|---|
| DNS.SB | xTom, Germany | DoH `doh.dns.sb/dns-query` (plus regional DoH hosts), DoT `dot.sb` | None, except where legally required | States no query logging and no client address sent upstream; yearly transparency report |
| DNS4EU | Whalebone-led consortium, EU co-funded (launched June 2025) | DoH and DoT for every variant, e.g. `unfiltered.joindns4.eu` | Five variants: unfiltered, protective, child protection, ad blocking, both | Pick the unfiltered and protective variants first |
| Digitale Gesellschaft | Digital Society Switzerland | DoH `dns.digitale-gesellschaft.ch/dns-query`, DoT on the same name; no plain port 53 | None; DNSSEC validating | States no logging of addresses or names |
| Foundation for Applied Privacy | Austria (servers in Austria and Germany) | DoH `doh.applied-privacy.net/query`, DoT `dot1.applied-privacy.net` | None | DoQ support not confirmed |
| CIRA Canadian Shield | CIRA, Canada | DoH and DoT per tier (`private.`, `protected.`, `family.canadianshield.cira.ca`) | Private, protected (malware), family | Terms limit use to people living in Canada: show this, never offer it as a default elsewhere |
| Switch Public DNS | Switch, Switzerland | DoH `dns.switch.ch/dns-query`, DoT `dns.switch.ch` | Malware firewall and the Swiss gambling-law block list | Described as a free beta; the operator may end it for users outside its network |
| UncensoredDNS | Denmark (individual operator, anycast) | DoT, and DoH since 2020 | None | Confirm the current DoH URL |
| IIJ Public DNS, Quad101 | IIJ, Japan; TWNIC, Taiwan | DoH and DoT | — | Status and privacy terms not confirmed (IIJ was a trial; Quad101 retention reported as 30 days by a third party): include only if the operators' own terms confirm them |

**Excluded:** discontinued or retiring services: AhaDNS (deprecated; its status page also showed a current
endpoint in outage), dns0.eu (discontinued 2025), Mullvad public encrypted DNS (ended 2 November 2026), Surfshark public DNS (retired).

**Requirements when this is built:**
- Recheck every candidate's status, endpoints, privacy policy and eligibility at implementation time, and test each endpoint live
  through the extension (all advertised transports, IPv4 and IPv6, VPN on and off) before it is listed.
- Labels state the operating country and any filtering or legal blocking plainly. No automatic selection by location.
- Each provider gets the same catalogue treatment as the existing ones (bootstrap addresses, no plaintext DNS).
- A process to drop or flag a provider that closes: several in this list have closed within the last year.

## Phase 5: Privacy and security

- Harden DNS protocol parsing and response validation.
- TLS authentication and secure bootstrap verification.
- DNSSEC-aware processing.
- EDNS, ECS, padding and Extended DNS Error handling, where appropriate.
- Authenticated XPC and strict message validation.
- Secure persistence and validation of imported configuration.
- Bounded inputs, memory and concurrency.
- Privacy-preserving diagnostics.
- Verify the platform's interception limitations and document them honestly.

No custom root certificates, no HTTPS interception and no silent security downgrades.

## Phase 6: Diagnostics and statistics

- DNS lookup and record inspection tools.
- Resolver health and latency measurements.
- Cache and filtering statistics.
- An inspector for domain-rule decisions.
- Classification of upstream responses and failures.
- Verification of the actual route and transport.
- Optional, bounded, in-memory query inspection.
- Sanitized diagnostic export.

No permanent browsing history, no per-query logging by default, no telemetry and no unnecessary background probes.

## Phase 7: Performance and resource optimization

- Profile the app and the extension independently.
- Reduce CPU, physical memory, allocations and unnecessary copying.
- Make compiled-rule lookups more efficient.
- Optimize the cache and connection lifecycle.
- Measure cold and warm DNS latency, and throughput.
- Improve launch time and UI responsiveness.
- Keep binary stripping, the universal architecture and dSYM archives.
- Compare against the verified Phase 0 baseline, using controlled Release measurements.

Optimize only demonstrated bottlenecks. Never sacrifice security, reliability or filtering accuracy for benchmark results.

## Phase 8: Configuration portability and recovery

- Configuration export and import.
- Backup of profiles, custom resolvers, rules and blocklists.
- Validated, versioned migration of configuration.
- Transactional restore and rollback.
- DNS-only compatibility import from suitable third-party rule formats.
- Safe recovery from damaged configurations.
- Clean install, upgrade and uninstall behaviour.

Never import executable scripts, MITM certificates or unrelated proxy credentials.

## Phase 9: Final UI/UX

Refine the complete existing macOS interface after functional development has finished:
- Overview, Providers, Profiles, Filtering, Diagnostics and Settings;
- Setup & Help, and the menu-bar experience;
- clear, truthful status indicators;
- compact layouts, navigation and accessibility;
- consistent typography, spacing and visual hierarchy;
- responsive native interactions.

No heavy animations, no unnecessary decorative content, and no redesign that removes functionality.

## Final: Comprehensive verification

Run complete verification:
- unit, integration and regression tests;
- UI and accessibility tests;
- security, performance and protocol tests;
- VPN and real-device verification.

Verify the signed and notarized release artifacts, installation, upgrade, configuration recovery and compatibility with macOS versions.

**Mandatory carried-over live checks (deferred, not verified; must pass before the final release):**
- From Phases 2 and 3, deferred until after Phase 5: a VPN kill switch with an unexpected VPN drop and a manual disconnect
  (Degraded must clear within 20 s of recovery); sleep and wake; Native engine approval and compatibility; reboot, configuration
  persistence and removal of old extension versions; a slow (300 ms) route and a blocked-transport route.
- IPv6-only network checks on a real IPv6-only mobile hotspot. NAT64/CLAT compatibility is not verified until then.

## Development rules for every phase

1. Research at least five relevant, verified primary sources per phase.
2. Inspect actual open-source implementations, their tests, pinned revisions and licensing.
3. Audit the latest repository before modifying anything.
4. Classify each requirement as implemented, partial, missing, rejected or unverified.
5. Reuse existing infrastructure rather than duplicating it.
6. Implement only the approved current phase.
7. Wire new functionality into the existing engine, adapters, screens and Settings.
8. Independently audit every change for correctness, security, concurrency and resource consumption.
9. During development, run the directly affected unit, integration, regression, UI and performance tests.
10. Fix confirmed defects without weakening tests.
11. Report measured before/after results, changed files, test evidence and remaining limitations.
12. Obtain approval before moving to the next phase.

## Research references

Use these as implementation references, not as required dependencies.

**Open-source projects:**
- https://github.com/AdguardTeam/DnsLibs
- https://github.com/AdguardTeam/AdGuardHome
- https://github.com/AdguardTeam/dnsproxy
- https://github.com/0xERR0R/blocky
- https://github.com/pi-hole/FTL
- https://github.com/Control-D-Inc/ctrld
- https://github.com/DNSCrypt/dnscrypt-proxy
- https://github.com/nextdns/nextdns
- https://github.com/hagezi/dns-blocklists
- https://github.com/coredns/coredns
- https://github.com/PowerDNS/pdns
- https://github.com/dler-io/Rules
- https://github.com/wirecatllc/shadowrocket-rules

**Also consult:**
- Apple's Network Extension documentation;
- relevant IETF RFCs;
- Shadowrocket's documented capabilities;
- Surge's DNS documentation.

## Non-negotiable restrictions

- No VPN tunnel or privileged helper.
- No plaintext DNS fallback.
- No forced VPN bypass.
- No unnecessary background polling.
- No unnecessary third-party dependencies.
- No unrelated features or broad architectural rewrites.
- No premature UI redesign.
- No claims of complete DNS interception or leak-proof protection without evidence.
