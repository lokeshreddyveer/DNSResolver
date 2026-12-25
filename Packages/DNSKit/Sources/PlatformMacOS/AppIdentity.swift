import DNSCore
import Foundation
import ServiceManagement

/// Which copy of the app this is. Only the shipped build (the Production configuration) carries `com.dnsresolver.app`; Debug and
/// Release builds, which simulation runs and UI tests use, are `com.dnsresolver.test`. The identifier alone gives a test build its
/// own preferences, saved window state and Launch Services entry, so anything that addresses the installed app by identifier never
/// reaches a test build and a test build never reads or writes the installed app's settings.
///
/// A test build also never asks macOS for anything about the DNS proxy extension or the system's DNS settings: the requests
/// below refuse before they are made, a test build opens no control connection to the extension (`ProxyControlClient`), and it
/// never registers or removes a login item (`LoginItem`). The extension itself refuses a control connection from any app but the
/// signed `com.dnsresolver.app` (`ProxyRuntime.appRequirement`), so even a test build changed to try could not reconfigure it.
public enum AppIdentity {
    public static let productionBundleID = "com.dnsresolver.app"
    public static let testBundleID = "com.dnsresolver.test"

    public static func isProduction(bundleID: String?) -> Bool { bundleID == productionBundleID }

    /// True only in the shipped build. Missing or unexpected identifiers count as a test build.
    public static let isProductionBuild = isProduction(bundleID: Bundle.main.bundleIdentifier)

    static let testBuildRefusal = "This is a test build of DNS Resolver: it never changes the Mac's DNS settings or the DNS proxy extension."
}

/// Open at login, for the shipped app only. A test build never registers or removes a login item: it would add a second
/// "DNS Resolver" to the user's login items, and a later change to it could be mistaken for the installed app's setting.
public enum LoginItem {
    public static var isAvailable: Bool { AppIdentity.isProductionBuild }
    public static var isEnabled: Bool { isAvailable && SMAppService.mainApp.status == .enabled }
    public static func set(_ on: Bool) throws {
        guard isAvailable else { throw DNSPlatformError.failed(refusal) }
        if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
    }
    static let refusal = "This is a test build of DNS Resolver: it never opens at login."
}
