# Advanced DNS protocols

DNS Resolver is **encrypted-only**: DoH, DoT, DoH3, DoQ and Oblivious DoH. Plain DNS (UDP/TCP 53) is not offered and is never a fallback.
DoH and DoT can run in either engine; DoQ, DoH3 and Oblivious DoH run **only in the DNS proxy engine** (the system's native DNS
settings accept just DoH and DoT). Choosing one of those switches the Mac to the DNS proxy automatically (macOS asks once to
approve the system extension). DNSCrypt is unavailable: its certificate is fetched with an unencrypted lookup, which the strict
policy forbids (the client code remains, gated off; see `Documentation/Security/strict-encrypted-dns.md`).

| Protocol | Where | Notes |
|---|---|---|
| UDP / TCP (port 53) | none | Not a transport. Local apps' queries are intercepted by the proxy; nothing leaves in the clear |
| DoH, DoT | native or proxy | |
| DoQ (RFC 9250) | proxy | Network.framework QUIC, ALPN `doq`, one connection, one stream per query, Message ID 0 on the wire |
| DoH3 (RFC 9114) | proxy | Minimal HTTP/3 on QUIC; QPACK static table only, so no dynamic-table state |
| DNSCrypt v2 | unavailable (strict policy) | X25519 + XChaCha20-Poly1305 (es-version 2) or XSalsa20-Poly1305 (es-version 1), Ed25519-signed certificates; own implementation, no dependency |
| Anonymized DNSCrypt | unavailable (strict policy) | Relay header: 8×0xff, 00 00, 16-byte server address, 2-byte port |
| Oblivious DoH (RFC 9230) | proxy | HPKE DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/AES-128-GCM through CryptoKit; relay and target must differ |
| DNS stamps | profile editor | `sdns://` for plain, DNSCrypt, DoH, DoT, DoQ; relay and ODoH stamps are parsed but are not resolvers |

## Behaviour
- **Strict.** If the chosen protocol can't connect, the lookup fails (SERVFAIL). The optional setting that allows the provider's own
  DoH/DoT is an encrypted second choice the user turns on; plain DNS and the system resolver are never a fallback. Replies must be complete,
  untruncated answers to the exact question; HTTP/3 and HTTP/2 replies must declare `application/dns-message`; a DoQ reply must be one
  message with Message ID 0 (RFC 9250 §4.2.1, §4.3.3).
- Connections are reused and closed after 30 s idle. No timers run otherwise. Early data (0-RTT) is not used.
- Servers are reached by IP address (bootstrap); the proxy never resolves a name itself, so it can't loop into itself.
- Certificates are always verified. DNSCrypt certificates must carry a valid Ed25519 signature from the provider key, be inside
  their validity window, and are refreshed after 6 h at most.
- Names and keys are never logged.
