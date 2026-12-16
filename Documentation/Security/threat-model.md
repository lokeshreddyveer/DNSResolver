# Threat model (draft)
| Threat | Mitigation |
|---|---|
| Malicious/hijacked resolver | Curated catalog only verified endpoints; custom entries labelled; no auto-switch |
| Plaintext downgrade | `allowFailover=false`; state shown as degraded if effective config != desired; fallback behaviour tested/disclosed |
| TLS failure / MITM | System trust only, no validation bypass; hostname required for DoT, https URL for DoH |
| Bootstrap abuse | Bootstrap IPs validated with `IPv4Address`/`IPv6Address`; reject private/loopback unless explicitly custom |
| Config tampering / external change | Observe DidChange notification; reload and verify before reporting active |
| Unsafe profile import | Size cap, schema version, strict validation, no code/URL fetch on import |
| Privilege escalation | No helper, no root process, minimal entitlements |
| Sensitive logging | OSLog `.private` for hosts/URLs; no query logging |
| Unusable DNS after uninstall | Config lives in system prefs; documented removal + app "Restore" action; test uninstall path |
| Plaintext DNS while the proxy extension is down | **Not mitigated.** Observed on build 34: ~1.1 s after SIGKILL the OS sent plaintext queries (IPv4 and IPv6) to the router; local filtering is bypassed too. Research candidates only; not leak-proof, not fail-closed |
| Lookups by a VPN's own tunnel provider | **Not mitigated (platform).** Observed on build 36 with a third-party WireGuard VPN connected: system-resolver lookups started by the packet-tunnel provider process went plaintext over the physical interface and were never handed to the proxy (3 events; 2 names). Mechanism undocumented by Apple; no app-side API; not worked around |
| Filter list download name lookup | Resolved through the app's own encrypted upstream, direct-IP HTTPS with SNI and hostname validation, bounded redirects/size/time; no system lookup |
