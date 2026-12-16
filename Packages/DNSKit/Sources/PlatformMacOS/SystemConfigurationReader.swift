import Foundation
import DNSCore
import SystemConfiguration

public struct NetworkServiceDNS: Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let servers: [String]
}

/// Read-only views of the effective system DNS. Nothing here writes configuration.
public enum SystemConfigurationReader {
    public static func globalDNSServers() -> [String] {
        guard let store = SCDynamicStoreCreate(nil, "DNSResolver" as CFString, nil, nil),
              let dict = SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS" as CFString) as? [String: Any]
        else { return [] }
        return dict["ServerAddresses"] as? [String] ?? []
    }

    public static func services() -> [NetworkServiceDNS] {
        guard let store = SCDynamicStoreCreate(nil, "DNSResolver" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/DNS" as CFString) as? [String]
        else { return [] }
        return keys.compactMap { key in
            let parts = key.split(separator: "/")
            guard parts.count == 5 else { return nil }
            let id = String(parts[3])
            let dns = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
            let setup = SCDynamicStoreCopyValue(store, "Setup:/Network/Service/\(id)" as CFString) as? [String: Any]
            let defined = setup?["UserDefinedName"] as? String
            // Services without a user-visible name (internal or virtual ones) are keyed by UUID; don't show that.
            let name = defined ?? (UUID(uuidString: id) != nil ? "Other network service" : id)
            return NetworkServiceDNS(id: id, name: name, servers: dns?["ServerAddresses"] as? [String] ?? [])
        }.sorted { $0.name < $1.name }
    }

    /// A tunnel interface (VPN) that holds the primary route and supplies DNS servers of its own.
    public static func tunnelDNSOverride() -> DNSOverride? {
        guard let store = SCDynamicStoreCreate(nil, "DNSResolver" as CFString, nil, nil),
              let global = SCDynamicStoreCopyValue(store, "State:/Network/Global/IPv4" as CFString) as? [String: Any],
              let iface = global["PrimaryInterface"] as? String,
              ["utun", "ppp", "ipsec", "tun", "tap"].contains(where: iface.hasPrefix),
              let service = global["PrimaryService"] as? String,
              let dns = SCDynamicStoreCopyValue(store, "State:/Network/Service/\(service)/DNS" as CFString) as? [String: Any],
              let servers = dns["ServerAddresses"] as? [String], !servers.isEmpty
        else { return nil }
        return DNSOverride(interface: iface, servers: servers)
    }
}
