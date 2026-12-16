# Strict encrypted DNS policy

Status: implemented and covered by automated tests. Remaining live verification is listed in the roadmap (`Documentation/ROADMAP.md`,
"Final: Comprehensive verification").

## Policy

The app never sends DNS to a resolver in the clear.

- Plain DNS (UDP or TCP port 53) is not a transport. `StrictPolicy` refuses it everywhere: the catalog, the profile editor, validation, the proxy configuration, the proxy's upstream factory and the extension's XPC entry points.
- Every resolver is reached through its IP addresses. The app never looks a resolver's name up, so there is no bootstrap query. A profile without addresses cannot be applied.
- There is no fallback to the system, ISP, DHCP or VPN resolver. When a resolver fails, queries fail (SERVFAIL); nothing else answers. The optional "use the provider's DoH or DoT" setting is a visible, user-chosen second *encrypted* resolver of the same provider, reported as such in the status.
- Plain probes were removed: the latency/diagnostic probe uses the same encrypted clients as the proxy.
- Saved plain-DNS profiles still load so the user can see them, but cannot be applied and show why. An installed plain-DNS configuration is reported as a conflict; the app does not replace it with another resolver by itself.
- **DNSCrypt is unavailable.** Its certificate is fetched with an unencrypted TXT query (DNSCrypt v2 specification), which this policy does not allow. The client code and its loopback tests remain, gated by `StrictPolicy.dnscryptCertificateDiscoveryVerified = false`. NextDNS is hidden because it has no fixed addresses to use without a name lookup.
- Supported: DoH (RFC 8484), DoT (RFC 7858), DoH3 (RFC 9114), DoQ (RFC 9250), ODoH (RFC 9230).

Structural guard: `NoPlaintextPathTests` scans the sources and fails if a system name lookup, a `URLSession`, raw UDP outside QUIC and the gated DNSCrypt client, a plain client or port 53 appears.

## Local interception versus upstream traffic

Queries from apps to the DNS proxy are intercepted locally by macOS (flows handed to the extension). That is not upstream traffic. Upstream traffic is only what the extension sends to the resolver, always TLS, HTTPS or QUIC.

## What macOS does not let this app enforce

- **UNRESOLVED (critical): plaintext DNS during an extension crash.** A DNS proxy provider is not a fail-closed mechanism. Observed on build 34 (packet capture): after SIGKILL of the proxy extension, `nesessionmanager` removes the DNS-proxy session for about 1.1 s (restart after about 6 s), and during that gap one IPv4 and one IPv6 plaintext query were sent by the operating system to the router, and both were answered. This also bypasses local filtering. The proxy itself never sends plaintext upstream; the leak is the OS sending outside the proxy's interception lifetime, so avoiding crashes lowers the likelihood but is not a defence. Candidate mitigations (an independent Network Extension egress guard, native encrypted DNS settings without failover as defence in depth) are research only: nothing is built, installed or proven, and each would need its own crash, restart, upgrade and simultaneous-loss tests on an isolated machine. Until then this app must not be described as leak-proof or fully fail-closed.
- Apps with their own encrypted DNS (browsers with secure DNS, apps with built-in DoH) and traffic by IP address do not use the proxy.
- A VPN that installs its own DNS or captures DNS can take queries before the proxy sees them. Which wins depends on the VPN's routing.
- **Observed limit (separate from the crash case above): lookups made by a VPN's own tunnel provider are not handed to the proxy.** With a third-party packet-tunnel VPN connected (WireGuard), build 36 was observed three times in 26 minutes: system-resolver lookups started by the VPN's packet-tunnel provider process (the VPN provider's own API host and www.google.com) were sent by mDNSResponder in plaintext over the physical interface to the router, and the proxy received no flow for them. The proxy was running throughout. Lookups by the VPN's app, by system services and by ordinary processes were handed to the proxy, including unscoped, en0-scoped and tunnel-scoped queries. The app has no API to intercept these lookups. Why the system exempts them is not documented by Apple and is unconfirmed, so this is a platform limit and not worked around. Only those two names were seen. One 600 s capture is not proof that nothing else leaks while a VPN is connected.
- Before the proxy is first enabled, and after "Restore system DNS", DNS is whatever macOS had. The app does not claim otherwise.
- Local network discovery names (mDNS) are not DNS-proxy traffic.

## Resolver switching

Routine switches never stop the proxy.

1. The app sends the new resolver and a generation number over XPC.
2. The extension validates it against the policy, then sends one real query to it over its own encrypted transport (8 s limit). Each client speaks exactly one protocol and never downgrades, so a successful answer proves DoH3 is HTTP/3 (ALPN h3), DoQ is QUIC (ALPN doq), and so on. ODoH reports its relay and target.
3. Only then is the resolver swapped atomically. The cache is cleared, new queries go to the new resolver at once, and queries already in flight finish on the old one (3 s grace) before it is closed.
4. The extension replies with an acknowledgement that echoes the generation and describes the resolver now in use. The app ignores an acknowledgement that does not match.
5. Failure changes nothing: the previous resolver keeps serving, the error names it, there is no fallback. A request not newer than the applied generation is rejected as stale; a request that arrives while another is being verified is rejected as busy. Local filtering is not touched by a switch.

The saved configuration is updated afterwards with `saveToPreferences` while the proxy stays enabled (a running session receives only an "update configuration"), so a reboot starts with the same resolver. The extension also stores the last verified resolver itself.

If the proxy is running but its control channel cannot be reached, the app does not restart it. It reports that the old resolver is still in use and offers **Repair**, which restarts the proxy and says that DNS bypasses the proxy for a moment. No supported mechanism makes that moment fail closed. Darwin notifications (started/stopped) are used only as hints to wait for a restart to finish, never as proof.

Build 17 behaviour measured earlier: stop then start, about 75 ms. That is the window the in-place switch removes.

## Control channel (XPC)

- Handshake: protocol version 2 (`hello`). A mismatch is an explicit error (`versionMismatch`); a signature failure is not retried; other failures retry with 0.3/0.6/1.2 s back-off and then report.
- Both ends check the other's code signature (Apple-issued certificate, our identifiers, our team).
- Status (`fetchStatus`) is what the extension itself observed: applied resolver, last successful and failed upstream answers, consecutive failures, filtering state, whether a fallback is answering.

## Truthful status

"Active" is shown only when the extension reports a verified resolver that matches the request. Otherwise the title is **Unverified** (running, nothing proven, or the extension does not answer) or **Degraded** (a different resolver is applied, a fallback is answering, or five or more upstream failures in a row). The Overview lists requested, applied, what was proved, the proxy build and protocol, filtering state and last answer time. A proxy started from saved settings reports "not verified yet" until the first switch or handshake verifies it.

## Builds 23–26: transport and verification hardening
- Every trusted boundary (persisted profile, XPC, factory, ODoH relays) accepts IP literals only; legacy XPC apply goes through verified switching.
- Verification probes the actual primary (no fallback), validates QR/opcode/ID/question/rcode and reports the negotiated protocol.
- DoH uses HTTP/2 (SwiftNIO, ALPN h2, direct-IP with SNI verification) with HTTP/1.1 fallback only on h1-only ALPN, remembered for 1 h; still encrypted-only.
- Pacing happens at actual send; queue admission and deadlines are bounded; Retry-After honoured (RFC 9110 §10.2.3).
- DoH response media type must match the request (RFC 8484; RFC 9230 for ODoH).
See `Documentation/Security/http2-evaluation.md`.

## Filter list downloads (encrypted resolution, direct-IP HTTPS)

Remote filter lists no longer use `URLSession` and the system resolver. The app resolves the list's host name through the same encrypted upstream client the proxy uses (`UpstreamFactory.makeSingle(config)`: exactly the applied resolver and protocol, never the optional encrypted fallback; IP-literal bootstrap, no plaintext). If that resolver fails, the download fails, the failure is reported and the last-good lists stay in force, then connects to the resolved address with `NWConnection` and speaks HTTP/1.1 over TLS itself (`EncryptedHTTPSTransport`, `Packages/DNSKit/Sources/DNSProxyCore/SecureFetch.swift`):

- Name resolution: A and AAAA queries (interleaved, at most 8 addresses, loopback/unspecified/multicast/link-local answers discarded, CNAME chain only inside one reply). A refused, failed or malformed answer is a failure: there is no system lookup and no fallback to another resolver or protocol. An IP-literal URL host is connected to directly. The connect step also refuses any non-address string, so a name can never reach the system resolver (guarded by a test and by a source scan that forbids `getaddrinfo`, `URLSession`, `CFHost` and name endpoints in this file).
- TLS: SNI is the list's host name although the socket goes to an address; the certificate is evaluated explicitly with `SecPolicyCreateSSL(true, host)` and `SecTrustSetNetworkFetchAllowed(trust, false)` (the system trust service does not fetch missing intermediates over the network; a server that does not send its chain fails securely; revocation behaviour is the system's and is not claimed to be suppressed), TLS 1.2 or newer, ALPN http/1.1. A certificate for another name or from an untrusted issuer is refused and no other address is tried afterwards. (The only exception is a DEBUG-build anchor seam used by tests.)
- Redirects: https only, at most 5, each hop resolved again through the encrypted resolver and validated against its own host.
- Bounds: 6 s connect, 20 s response head, 30 s idle, 300 s total, at most 4 address attempts, head at most 16 KiB, body at most the per-list limit (64 MB) and at most what the other lists leave of the 192 MiB aggregate. Strict response parser: no `Content-Encoding`, no Content-Length together with Transfer-Encoding, no conflicting lengths, bounded chunk sizes; a truncated body is a failure.
- Permission: asked before the request, before each redirect, every 256 KiB and at the end. It is true only while the app's applied encrypted profile is the same one the download started with and nothing is switching or being repaired. When it turns false, or the task is cancelled, the connection is closed at once.
- A failed or abandoned download keeps the last good copy; the working filter is never replaced by a smaller one (see `FilterAssembler`). Lists the user does not want fetched can be local files (`file://`).

Scope: this covers the app's own list downloads. It was verified in the package tests against a local TLS fixture (hostname validation, redirects, IPv4 and IPv6, timeouts, cancellation, size limits, hostile responses). A download over the real network, with a capture proving that no port-53 packet leaves, has not been done.

## Overload and resolver refusals (build 37)
- A query waits for a connection or stream slot and for its pacing turn within one pre-send budget (3 s, the pacer's `maxWait`), on DoH (HTTP/2 and HTTP/1.1), DoT, DoQ, DoH3 and ODoH. Past it the proxy answers SERVFAIL at once ("paced (resolver rate limit backlog)"). Nothing is retried elsewhere, sent unencrypted or downgraded. Before build 37, queries queued in front of the pacer until the outer timeout, so clients hung for 6–8 s (seen live).
- A REFUSED answer from the resolver is passed to the client unchanged and counted on its own. It enters the recent-failure rate and the failure summary ("N refused by the resolver"), so a resolver that declines lookups no longer looks healthy. The Filtering screen explains every lookup that is neither allowed nor blocked: answered locally, failed here, refused or SERVFAIL from the resolver, and cache hits.
- REFUSED is treated as load shedding only when at least 20 % of recent replies are refused at a real sending rate and the refusals stop when less is sent. The rate is then capped at what the resolver was shown to answer. This is a heuristic, not proof.

## Network path changes, private domains and list redirects (build 37)
- **Path changes.** When the system reports a path change (a VPN connects or disconnects, Wi-Fi changes), every upstream connection opened on the old route stops being used. In-flight exchanges are cancelled and retried on a fresh connection, a connection still being set up is discarded, and the resolver is verified again on the new route. Until then the status does not say "Verified". Routing stays the system's: nothing is forced into or around a VPN. The path monitor is only the trigger; where traffic actually went is established by captures and by the provider's view of the source address.
- **Private domains (split DNS without plaintext).** Special-use and locally served names are answered locally (NXDOMAIN). A VPN's or network's private domains (supplemental match domains) go only to an encrypted resolver the user chose for them, verified first. Without one they fail visibly, and they are never sent to the public resolver or in plaintext, not even inside a VPN.
- **List redirects.** A public filter-list source never reaches a private address: private answers for a public host are not contacted, and a redirect to a destination without a public address is refused. A deliberately configured local HTTPS source works, with full certificate validation.
