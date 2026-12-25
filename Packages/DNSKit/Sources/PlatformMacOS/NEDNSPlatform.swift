import DNSCore
import Foundation
import NetworkExtension
import Security

/// Production adapter over NEDNSSettingsManager. Requires the
/// com.apple.developer.networking.networkextension = [dns-settings] entitlement in the app signature.
/// Cleartext behaviour through this API is UNVERIFIED on real systems until final-phase testing.
public final class NEDNSPlatform: DNSPlatform {
    public let isSimulated = false
    private let events: SystemEvents

    public init(events: SystemEvents = SystemEvents()) { self.events = events }

    /// True when this process was signed with the DNS Settings entitlement.
    public static var hasEntitlement: Bool {
        guard let task = SecTaskCreateFromSelf(nil),
              let value = SecTaskCopyValueForEntitlement(task, "com.apple.developer.networking.networkextension" as CFString, nil)
        else { return false }
        return (value as? [String])?.contains("dns-settings") ?? false
    }

    public func load() async throws -> InstalledConfiguration? {
        try requireEntitlement()
        let m = NEDNSSettingsManager.shared()
        do { try await m.loadFromPreferences() } catch { throw Self.map(error) }
        guard let s = m.dnsSettings else { return nil }
        let endpoint: ResolverEndpoint
        switch s {
        case let h as NEDNSOverHTTPSSettings:
            endpoint = ResolverEndpoint(transport: .https, addresses: s.servers, dohURL: h.serverURL?.absoluteString)
        case let t as NEDNSOverTLSSettings:
            endpoint = ResolverEndpoint(transport: .tls, addresses: s.servers, dotHostname: t.serverName)
        default:
            endpoint = ResolverEndpoint(transport: .cleartext, addresses: s.servers)
        }
        let normalized = (try? DNSValidator.validate(endpoint)) ?? endpoint
        return InstalledConfiguration(endpoint: normalized, isEnabled: m.isEnabled, name: m.localizedDescription ?? "")
    }

    public func save(_ endpoint: ResolverEndpoint, name: String) async throws {
        try requireEntitlement()
        let m = NEDNSSettingsManager.shared()
        do { try await m.loadFromPreferences() } catch { throw Self.map(error) }

        let settings: NEDNSSettings
        switch endpoint.transport {
        case .cleartext:
            throw DNSPlatformError.invalid(StrictPolicy.refusal(for: .cleartext) ?? "Plain DNS is not supported.")
        case .https:
            let s = NEDNSOverHTTPSSettings(servers: endpoint.addresses)
            guard let u = endpoint.dohURL, let url = URL(string: u) else { throw DNSPlatformError.invalid("missing DoH URL") }
            s.serverURL = url
            settings = s
        case .tls:
            let s = NEDNSOverTLSSettings(servers: endpoint.addresses)
            guard let host = endpoint.dotHostname else { throw DNSPlatformError.invalid("missing DoT hostname") }
            s.serverName = host
            settings = s
        case .doq, .doh3, .dnscrypt, .odoh:
            throw DNSPlatformError.invalid("\(endpoint.transport.longName) needs the DNS proxy engine; the system’s native DNS settings only support standard DNS, DoH and DoT.")
        }
        // Never fall back to plaintext silently.
        if #available(macOS 26.0, *) { settings.allowFailover = false }

        m.dnsSettings = settings
        m.localizedDescription = name
        do { try await m.saveToPreferences() } catch { throw Self.map(error) }
    }

    public func remove() async throws {
        try requireEntitlement()
        let m = NEDNSSettingsManager.shared()
        do {
            try await m.loadFromPreferences()
            guard m.dnsSettings != nil else { return }
            try await m.removeFromPreferences()
        } catch { throw Self.map(error) }
    }

    public func effectiveResolverAddresses() async -> [String] {
        SystemConfigurationReader.globalDNSServers()
    }

    public func dnsOverride() async -> DNSOverride? { SystemConfigurationReader.tunnelDNSOverride() }

    public func changeNotifications() -> AsyncStream<Void> { events.stream() }

    private func requireEntitlement() throws {
        guard AppIdentity.isProductionBuild else { throw DNSPlatformError.failed(AppIdentity.testBuildRefusal) }
        guard Self.hasEntitlement else { throw DNSPlatformError.entitlementMissing }
    }

    static func map(_ error: Error) -> DNSPlatformError {
        let ns = error as NSError
        if ns.domain == NEDNSSettingsErrorDomain {
            switch ns.code {
            case NEDNSSettingsManagerError.configurationDisabled.rawValue: return .approvalRequired
            case NEDNSSettingsManagerError.configurationStale.rawValue: return .configurationStale
            case NEDNSSettingsManagerError.configurationInvalid.rawValue: return .invalid(ns.localizedDescription)
            default: break
            }
        }
        return .failed(ns.localizedDescription)
    }
}
