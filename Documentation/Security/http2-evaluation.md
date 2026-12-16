# HTTP/2 for DoH and ODoH: options evaluated, choice, evidence

Date: 2026-12-12. Applies to the DNS proxy extension (`DNSProxyCore`). Requirements that decided it: connect to a bootstrap **IP
literal** and verify the server as its **host name** (SNI and certificate), no system DNS lookup, no plaintext path, ALPN confirmed
before any HTTP/2 byte is sent, bounded concurrency integrated with the adaptive pacer, no paid dependency, works inside a macOS
system extension.

## Why it was needed

The previous DoH client spoke HTTP/1.1 only (ALPN `http/1.1`). Quad9's DoH endpoint requires HTTP/2, so Quad9 over DoH could not be
verified. RFC 8484 §5.2 allows servers to require HTTP/2; RFC 9113 defines it; RFC 7541 defines HPACK.

## Options

| Option | Result |
|---|---|
| `URLSession` | Rejected. It resolves the host name through the system resolver, takes SNI and the HTTP authority from the URL, and does not allow connecting to an address while verifying a different name. That breaks "no system lookups" and direct-IP connectivity. |
| Custom HTTP/2 + HPACK codec over `NWConnection` | Drafted (frame parser, HPACK with a generated Huffman table) and **discarded before integration or testing**. It would be about 600 lines of protocol code we would have to keep correct against RFC 9113 and RFC 7541 (CONTINUATION handling, HPACK dynamic table, stream state machine, flow-control edge cases, frame-flood limits), without the years of fuzzing and field use a maintained library has. |
| nghttp2 (C, MIT) | Mature and small, but it is a C dependency that must be built and vendored for arm64, needs a hand-written Swift binding for every callback, and adds a second TLS/IO integration. No Swift package in the Apple ecosystem wraps it for this use (`swift-nio-nghttp2-support` is a system-library shim that needs libnghttp2 installed, and is deprecated in favour of swift-nio-http2). |
| **SwiftNIO HTTP/2 (`swift-nio-http2`) over NIO Transport Services (Network.framework TLS)** | **Chosen.** Apache-2.0, maintained by Apple, pure Swift, own HPACK, stream multiplexer, flow control, GOAWAY/RST_STREAM, frame-flood protections. NIOTS uses `NWConnection`, so the same TLS options as the other transports apply. |

## What was measured (scratch package, release build, this Mac)

* Direct IP + explicit SNI/verification name + ALPN `h2` through NIOTS works: 200 of 200 concurrent GETs on **one** connection to Quad9
  (9.9.9.9 / dns.quad9.net), Cloudflare and Google; p50 55 ms / 194 ms / 154 ms at 200 concurrent streams; resident memory of the whole
  test process about 16 MB.
* Binary size: a "hello" executable is 50 KB stripped; the same package with NIO, NIOHTTP2 and NIOTransportServices linked and
  referenced is 5.5 MB stripped. This is the cost of the choice.
* Dependency footprint: swift-nio, swift-nio-http2, swift-nio-transport-services, swift-atomics, swift-collections, swift-system. All
  Apache-2.0. Pinned with `.upToNextMinor` and recorded in `Package.resolved`, which is part of the extension version fingerprint.
* CPU: one extra event-loop thread (`NIOTSEventLoopGroup(loopCount: 1)`) shared by all HTTP/2 connections.

## How it is integrated

* `DoH2Session.connect(address:port:serverName:)` offers **only** `h2` in ALPN. The negotiated protocol is read from the TLS handshake
  (`NIOTypedApplicationProtocolNegotiationHandler`); anything other than `h2` closes the connection and the client uses the existing
  HTTP/1.1 path for that endpoint (remembered for an hour as a hint; TLS still authenticates every connection). No protocol is ever
  chosen without a TLS handshake that authenticated the host name.
* `waitForActivity = false`: a certificate or reachability failure ends the attempt immediately with its real error (so it is
  classified as a TLS failure) instead of waiting out the connect timeout.
* Requests are RFC 8484 GET with the DNS ID zeroed on the wire (§4.1) and restored on the answer; `:authority` is the server name.
* One multiplexed connection; at most 32 requests in flight on it (the server's own MAX_CONCURRENT_STREAMS also applies); at most two
  connections while one drains. A connection idle for 30 s is replaced rather than trusted.
* GOAWAY and RST_STREAM map to `DNSProxyError.http2(code:)`; only ENHANCE_YOUR_CALM (0xb) is treated as a load signal for the pacer.
  HTTP 429/503 with Retry-After (seconds or HTTP-date) feed the pacer; a body over 65,535 bytes is refused.
* Pacing happens at the moment of sending, after the connection or stream is in hand, for the first attempt and the retry alike.
* ODoH relays and targets still use the HTTP/1.1 client (RFC 9230 requests are POST with a body). Moving them to `DoH2Session.request`
  is a follow-up; nothing about ODoH regressed.

## What this does not claim

Frame-level fuzzing, CONTINUATION floods and HPACK bombs are handled inside swift-nio-http2 (see its `NIOHTTP2Handler.Configuration`
limits); this project did not re-fuzz the library. The integration is covered by live interoperability runs against seven resolvers
and by unit tests for everything we wrote around it.

## ODoH over HTTP/2: evaluation and decision (2026-12-12)

**Facts.** `DoH2Session.request(method:path:contentType:accept:body:)` already supports POST with a body, so the codec is not the obstacle. All three built-in relays negotiate h2 (`odoh-relay.edgecompute.app`, `odoh-relay.numa.rs`, `odoh-relay.sh2o.link`: ALPN h2, HTTP 405 to a bare GET over both h2 and HTTP/1.1, checked with curl against the catalog addresses). Measured on HTTP/1.1 through the default relay: cold 287 ms, widths 1/8/32/64 = 12/12, 16/16, 64/64, 128/128, final failures 0 (build/live19/11-matrix-library-rerun.txt).

**What h2 would add.** Fewer TLS connections to a small community relay during a burst (the HTTP/1.1 client opens up to its connection cap; h2 would use one), and no head-of-line wait per connection.

**What it would cost.** Another route in `ODoHClient` (relay h2 session, ALPN fallback to HTTP/1.1, per-relay hint), pacer wiring for a third transport shape, and a change to extension code, with no failure observed that it would fix. A relay that sheds load would see the same request rate either way; the pacer, not the connection count, is what adapts to that.

**Decision.** Not wired in this release. ODoH stays on HTTP/1.1 (pooled, paced, bounded), which is correct, measured and already reaches 128/128. Revisit if a relay is observed refusing parallel connections, or if relay connection counts matter in the installed-extension measurements. Nothing else depends on it. The HTTP/2 media-type, retry and retirement rules added for DoH apply unchanged if it is wired later.
