import DNSCore
import DNSFilterCore
import Foundation

/// The user's last UI selection, restored at launch.
public struct SelectionState: Codable, Equatable, Sendable {
    public var providerID: String
    public var variantID: String
    public var transport: DNSTransport
    public var nextDNSID: String
    public var customProfileID: String?
    public var mode: ProtectionMode
    public var engine: DNSEngine
    public init(providerID: String = "cloudflare", variantID: String = "standard", transport: DNSTransport = .https, nextDNSID: String = "", customProfileID: String? = nil, mode: ProtectionMode = .encrypted, engine: DNSEngine = .proxy) {
        self.mode = mode; self.engine = engine
        self.providerID = providerID; self.variantID = variantID; self.transport = transport
        self.nextDNSID = nextDNSID; self.customProfileID = customProfileID
    }

    private enum CodingKeys: String, CodingKey { case providerID, variantID, transport, nextDNSID, customProfileID, mode, engine }

    /// Selections saved before modes existed have no `mode`; the app repairs it from the catalog.
    /// A new install starts on the DNS proxy engine (the init default). Selections saved before engines existed were
    /// carried by the Native engine, so a missing `engine` keeps them there: an update never moves a user's DNS.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        providerID = try c.decode(String.self, forKey: .providerID)
        variantID = try c.decode(String.self, forKey: .variantID)
        transport = try c.decode(DNSTransport.self, forKey: .transport)
        nextDNSID = try c.decodeIfPresent(String.self, forKey: .nextDNSID) ?? ""
        customProfileID = try c.decodeIfPresent(String.self, forKey: .customProfileID)
        mode = try c.decodeIfPresent(ProtectionMode.self, forKey: .mode) ?? .encrypted
        engine = try c.decodeIfPresent(DNSEngine.self, forKey: .engine) ?? .native
    }
}

public final class SelectionStore: @unchecked Sendable {
    private let defaults: UserDefaults
    private let key = "selection.v1"
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }
    public func load() -> SelectionState {
        guard let d = defaults.data(forKey: key), let s = try? JSONDecoder().decode(SelectionState.self, from: d) else { return SelectionState() }
        return s
    }
    public func save(_ s: SelectionState) {
        if let d = try? JSONEncoder().encode(s) { defaults.set(d, forKey: key) }
    }
}

public final class UserDefaultsProxyRecordStore: ProxyRecordStore, @unchecked Sendable {
    private let defaults: UserDefaults
    private let key = "proxy.applied.v1"
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }
    public func load() -> DNSProxyConfiguration? {
        defaults.data(forKey: key).flatMap { try? JSONDecoder().decode(DNSProxyConfiguration.self, from: $0) }
    }
    public func save(_ config: DNSProxyConfiguration?) {
        defaults.set(config.flatMap { try? JSONEncoder().encode($0) }, forKey: key)
    }
}

/// Local-filtering preferences. Independent of the selected resolver, so switching providers never resets them.
public final class FilterSettingsStore: @unchecked Sendable {
    private let defaults: UserDefaults
    private let key = "filter.settings.v1"
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }
    public func load() -> FilterSettings {
        guard let data = defaults.data(forKey: key) else { return FilterSettings() }
        if let s = try? JSONDecoder().decode(FilterSettings.self, from: data) { return s }
        defaults.set(data, forKey: key + ".unreadable-backup")      // keep the original before the next save replaces it
        return FilterSettings()
    }
    /// Unchanged settings are not written again (Phase 7 Batch 7D).
    public func save(_ s: FilterSettings) {
        if let d = try? JSONEncoder.sorted.encode(s), defaults.data(forKey: key) != d { defaults.set(d, forKey: key) }
    }
}

/// Preferences for the advanced DNS protocols (DoQ, DoH3, DNSCrypt, ODoH). Defaults are the strict, minimal choice.
public struct ProtocolSettings: Codable, Equatable, Sendable {
    /// Strict by default: if a resolver can’t be reached the lookup fails rather than silently using another one.
    /// When true, the same provider’s DoH or DoT endpoint is used as an encrypted second choice (never plain DNS).
    public var fallbackToEncrypted: Bool = false
    /// The Oblivious DoH relay (from `ODoHRelay.all`).
    public var odohRelayID: String = ""
    /// Anonymized DNSCrypt relay as `ip:port`; empty means DNSCrypt connects to the resolver directly.
    public var anonymizedRelay: String = ""

    public init() {}
    private enum CodingKeys: String, CodingKey { case fallbackToEncrypted, odohRelayID, anonymizedRelay }
    public init(from d: Decoder) throws {
        let c = try d.container(keyedBy: CodingKeys.self)
        fallbackToEncrypted = try c.decodeIfPresent(Bool.self, forKey: .fallbackToEncrypted) ?? false
        odohRelayID = try c.decodeIfPresent(String.self, forKey: .odohRelayID) ?? ""
        anonymizedRelay = try c.decodeIfPresent(String.self, forKey: .anonymizedRelay) ?? ""
    }
}

public final class ProtocolSettingsStore: @unchecked Sendable {
    private let defaults: UserDefaults
    private let key = "protocol.settings.v1"
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }
    public func load() -> ProtocolSettings {
        defaults.data(forKey: key).flatMap { try? JSONDecoder().decode(ProtocolSettings.self, from: $0) } ?? ProtocolSettings()
    }
    public func save(_ s: ProtocolSettings) {
        if let d = try? JSONEncoder().encode(s) { defaults.set(d, forKey: key) }
    }
}

// MARK: Selection follows what was applied (B53-01)

extension SelectionState {
    /// The selection that names `profileID` after that profile was applied from outside the window (the menu bar), so the window
    /// and the resolver in use never disagree. A custom profile is selected by id. A catalog id reads "provider.variant.transport";
    /// `catalogMode` returns the tier's mode when the catalog knows that provider and tier, nil otherwise. An id that cannot be
    /// mapped returns the selection unchanged. The engine and the configuration ID are never changed here.
    public func following(profileID: String, isCustom: Bool,
                          catalogMode: (_ providerID: String, _ variantID: String, _ transport: DNSTransport) -> ProtectionMode?) -> SelectionState {
        var s = self
        if isCustom { s.customProfileID = profileID; return s }
        let parts = profileID.split(separator: ".").map(String.init)
        guard parts.count == 3, let t = DNSTransport(rawValue: parts[2]), let m = catalogMode(parts[0], parts[1], t) else { return self }
        s.customProfileID = nil; s.providerID = parts[0]; s.variantID = parts[1]; s.transport = t; s.mode = m
        return s
    }
}

/// What turning the local filter on does (B53-01). The filter switch never changes the selected or the applied resolver.
public enum FilterSwitchPlan: Equatable, Sendable {
    /// No proxy engine on this Mac: only the setting is stored.
    case settingOnly
    /// The proxy already carries DNS: only the filter is published.
    case publishFilter
    /// The proxy is not carrying DNS, and the selection is the resolver already in use: it moves onto the proxy engine unchanged.
    case startProxyWithResolverInUse
    /// The proxy is not carrying DNS and the selection is another resolver (or none is in use): the proxy engine is chosen, and
    /// nothing starts until the user presses Use.
    case chooseProxyEngineOnly

    public static func turningOn(proxyAvailable: Bool, proxyCarriesDNS: Bool, selectionIsResolverInUse: Bool) -> FilterSwitchPlan {
        guard proxyAvailable else { return .settingOnly }
        if proxyCarriesDNS { return .publishFilter }
        return selectionIsResolverInUse ? .startProxyWithResolverInUse : .chooseProxyEngineOnly
    }
}
