import Foundation

/// What the operating system currently holds for this app.
public struct InstalledConfiguration: Equatable, Sendable {
    public var endpoint: ResolverEndpoint
    public var isEnabled: Bool
    public var name: String

    public init(endpoint: ResolverEndpoint, isEnabled: Bool, name: String) {
        self.endpoint = endpoint
        self.isEnabled = isEnabled
        self.name = name
    }
}

public enum DNSPlatformError: Error, Equatable, LocalizedError, Sendable {
    case entitlementMissing
    case approvalRequired
    case configurationStale
    case invalid(String)
    case failed(String)
    /// The DNS proxy is running but its control channel is unreachable, so the resolver cannot be changed without a restart.
    case controlUnreachable(String)

    public var errorDescription: String? {
        switch self {
        case .entitlementMissing:
            "This build is not signed with the DNS Settings entitlement, so macOS will not accept encrypted-DNS changes."
        case .approvalRequired: "Approve the DNS configuration in System Settings."
        case .configurationStale: "The system DNS configuration changed while saving. Try again."
        case .invalid(let s): "macOS rejected the configuration: \(s)"
        case .failed(let s): s
        case .controlUnreachable(let s): s
        }
    }
}

/// A tunnel (VPN) that is the primary network and supplies its own DNS servers.
public struct DNSOverride: Equatable, Sendable {
    public var interface: String
    public var servers: [String]
    public init(interface: String, servers: [String]) { self.interface = interface; self.servers = servers }
}

/// Boundary between app logic and the operating system. The production
/// implementation lives in PlatformMacOS; tests and development use `MockDNSPlatform`.
public protocol DNSPlatform: Sendable {
    /// True when changes only affect an in-memory simulation.
    var isSimulated: Bool { get }
    func load() async throws -> InstalledConfiguration?
    func save(_ endpoint: ResolverEndpoint, name: String) async throws
    func remove() async throws
    /// Read-only: resolver addresses the OS reports as in use right now.
    func effectiveResolverAddresses() async -> [String]
    /// Read-only: a VPN tunnel that owns the primary route and supplies its own DNS servers, if any.
    func dnsOverride() async -> DNSOverride?
    /// Fires when the DNS configuration, network path, or power state changed.
    func changeNotifications() -> AsyncStream<Void>
}

/// Persists which profile the app last applied (not a log of anything the user resolved).
public struct AppliedRecord: Codable, Equatable, Sendable {
    public var profileID: String
    public var endpoint: ResolverEndpoint
    public init(profileID: String, endpoint: ResolverEndpoint) {
        self.profileID = profileID
        self.endpoint = endpoint
    }
}

public protocol AppliedStateStore: Sendable {
    func load() -> AppliedRecord?
    func save(_ record: AppliedRecord?)
}

public extension DNSPlatform {
    func dnsOverride() async -> DNSOverride? { nil }
}

/// The DNS proxy engine as the coordinator sees it. The production implementation installs and drives the system extension.
public protocol DNSProxyPlatform: Sendable {
    /// Installs/approves the system extension if needed. Idempotent.
    func activate() async throws
    func enable(_ config: DNSProxyConfiguration) async throws
    func disable() async throws
    func isEnabled() async -> Bool
    /// Set when the last change is serving but the system would not save it for the next start (never makes the change fail).
    var persistenceIssue: String? { get }
}
public extension DNSProxyPlatform { var persistenceIssue: String? { nil } }

/// Remembers what the proxy engine was last given.
public protocol ProxyRecordStore: Sendable {
    func load() -> DNSProxyConfiguration?
    func save(_ config: DNSProxyConfiguration?)
}

/// Which mechanism carries DNS. Exactly one is active at a time.
public enum DNSEngine: String, Codable, Sendable, CaseIterable, Identifiable {
    case native, proxy
    public var id: String { rawValue }
    public var title: String { self == .native ? "Native" : "DNS proxy" }
}
