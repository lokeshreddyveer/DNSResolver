import DNSCore
import Foundation

/// Replacement choices for a saved resolver the encrypted-only policy no longer allows. Nothing here selects or applies anything:
/// the app shows these and the user picks one.
public enum ResolverMigration {
    public struct Option: Identifiable, Equatable, Sendable {
        public var id: String { profile.id }
        public let profile: DNSProfile
        public let transport: DNSTransport
    }

    /// Same provider and tier as the legacy resolver, in every supported encrypted protocol. Empty when the provider is not in the
    /// catalog (for example a custom profile): the user then chooses a provider themselves.
    public static func options(for legacy: DNSProxyConfiguration, configurationID: String? = nil) -> [Option] {
        let parts = (legacy.profileID ?? "").split(separator: ".").map(String.init)
        guard parts.count >= 2, let provider = ProviderCatalog.provider(id: parts[0]),
              let variant = provider.variants.first(where: { $0.id == parts[1] }) else { return [] }
        return variant.supportedTransports.compactMap { t in
            ProviderCatalog.profile(provider: provider, variant: variant, transport: t, configurationID: configurationID)
                .map { Option(profile: $0, transport: t) }
        }
    }

    /// What the user is told before choosing.
    public static func explanation(for legacy: DNSProxyConfiguration) -> String {
        "The saved resolver \(legacy.displayName) uses \(legacy.displayProtocol), which this version does not use because it would need an unencrypted lookup. It has not been replaced; choose an encrypted resolver to continue."
    }
}
