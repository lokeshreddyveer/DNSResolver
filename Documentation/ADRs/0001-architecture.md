# ADR 0001 — Native configuration manager on NEDNSSettingsManager

Status: superseded in part (2026-12-12). This records the Phase 1 decision to use `NEDNSSettingsManager`. The shipped architecture adds a DNS proxy
system extension for DoQ, DoH3, ODoH and local filtering, and is encrypted-only (no cleartext, no `allowFailover`): see `README.md`,
`Documentation/Protocols.md` and `Documentation/Security/strict-encrypted-dns.md`.

## Verified facts (Xcode 27.2, MacOSX27.2.sdk, macOS 27.2.1 arm64)
- `NEDNSSettingsManager` (macOS 11+) configures system DNS directly. No VPN, no extension process.
- `NEDNSProtocol` has `.cleartext` (UDP/TCP 53), `.tls` (`NEDNSOverTLSSettings.serverName`), `.https` (`NEDNSOverHTTPSSettings.serverURL`). Source: SDK `NEDNSSettings.h`.
- `NEDNSSettings.servers` is required for all three; for DoH/DoT these are the resolver IPs used to bootstrap, so a provider's IPv4/IPv6 list is still needed.
- `NEDNSSettings.allowFailover` is new in macOS 26: the plaintext-fallback switch. Default must stay false (no silent downgrade).
- `matchDomains`, `searchDomains`, `onDemandRules` exist: split-horizon/local domains can be excluded; per-network activation is possible.
- `NEDNSSettingsConfigurationDidChangeNotification` lets the app observe external changes.
- Entitlement: `com.apple.developer.networking.networkextension` containing `dns-settings`, in the app's own signature, backed by a provisioning profile. Developer ID builds need a Developer ID profile with the Network Extensions capability (forum reports of profile mismatch, esp. the `-systemextension` suffix on other values; `dns-settings` is not suffixed). To be confirmed against Apple's "Developer ID Network Extension" article during Phase 4.
- VPN adapters (utun interfaces of third-party VPNs) commonly supply supplemental resolvers. Real-system tests must treat VPN coexistence as normal.

## Decision
One mechanism for all modes: `NEDNSSettingsManager`.
| Mode | Implementation |
|---|---|
| Traditional IPv4/IPv6 | `NEDNSSettings(servers:)`, protocol `.cleartext` |
| DoH | `NEDNSOverHTTPSSettings` + bootstrap IPs |
| DoT | `NEDNSOverTLSSettings` + bootstrap IPs |
| System default | `removeFromPreferences` (OS reverts to DHCP/manual network DNS untouched) |

The app never reads or writes SystemConfiguration network services, so DHCP/manual/VPN/MDM settings cannot be corrupted and no admin password or privileged helper is needed. SystemConfiguration and `scutil --dns`-equivalent APIs are used read-only for verification (effective resolvers).

## Rejected
- SCPreferences rewriting of per-service DNS: needs admin auth, overwrites DHCP state, races VPNs/MDM, restore is lossy.
- NEDNSProxyProvider system extension: persistent process, extra memory/CPU, approval flow; only justified if a verified gap appears.
- Local forwarding resolver / own recursive server: duplicates the OS data plane (explicitly out of scope).
- Privileged helper (SMAppService daemon): not needed.

## Risks and open items
1. Cleartext via NEDNSSettingsManager is verified in headers but its real-system behaviour (esp. alongside VPN supplemental resolvers, scoped queries) must be measured on hardware — fallback is a read-only-SC + SCPreferences adapter behind the same protocol.
2. Only one NEDNSSettingsManager config per app and OS enables it via System Settings > VPN & Network > DNS: lifecycle state "awaiting approval" is real; the app cannot self-enable.
3. Provisioning: needs App ID with Network Extensions capability created in the developer portal (a developer-account action).
4. Fallback behaviour when DoH/DoT is unreachable must be tested and disclosed, not assumed.

## State machine
systemDefault → applying → awaitingApproval → configuredUnverified → activeVerified; plus degraded, conflicting, restoring, failed. Transaction: read → validate → snapshot → apply → reload → verify → commit/rollback. Coordinator is a Swift actor over a `DNSPlatform` protocol (mock in tests).

## Modules (only those with real responsibility)
DNSCore (models, validation, state machine, coordinator) · DNSProviders (catalog data) · DNSDiagnostics (on-demand latency/benchmark, effective-config read) · Persistence (Codable/UserDefaults, import/export) · DesignSystem · App target with NetworkExtension adapter in `Platform/macOS`. NetworkMonitoring folds into the platform adapter (NWPathMonitor) until it grows.
