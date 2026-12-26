import DNSCore
import DNSProviders
import DNSProxyCore
import Foundation
import Testing
@testable import PlatformMacOS

/// Phase 7 (before Batch 7F): simulation and test builds have their own identity. Only Production ships as com.dnsresolver.app;
/// Debug and Release are com.dnsresolver.test, and a test build never sends macOS a request about the extension or the system's
/// DNS settings. The package test process is itself not the shipped app, so the refusals below run for real here.
@Suite struct Phase7TestIdentityTests {
    static let root = ExtensionVersionScriptTests.realRoot

    /// The app target's block of project.yml.
    static func appBlock() throws -> String {
        let yml = try String(contentsOf: root.appendingPathComponent("project.yml"), encoding: .utf8)
        let lines = yml.components(separatedBy: "\n")
        guard let start = lines.firstIndex(of: "  DNSResolver:") else { return "" }
        let rest = lines[(start + 1)...]
        let end = rest.firstIndex { $0.hasPrefix("  ") && !$0.hasPrefix("   ") } ?? lines.endIndex
        return lines[start..<end].joined(separator: "\n")
    }

    /// The lines of one configuration's settings under `configs:` (indented deeper than its name).
    static func config(_ name: String, in block: String) -> [String] {
        let lines = block.components(separatedBy: "\n")
        guard let start = lines.firstIndex(of: "        \(name):") else { return [] }
        return Array(lines[(start + 1)...].prefix { $0.hasPrefix("          ") || $0.trimmingCharacters(in: .whitespaces).hasPrefix("#") })
    }

    @Test func onlyProductionCarriesTheShippedIdentifier() throws {
        let block = try Self.appBlock()
        #expect(block.contains("        PRODUCT_BUNDLE_IDENTIFIER: com.dnsresolver.app\n"), "base identifier (used by Production)")
        for c in ["Debug", "Release"] {
            #expect(Self.config(c, in: block).contains("          PRODUCT_BUNDLE_IDENTIFIER: com.dnsresolver.test"), "\(c) is a test build")
        }
        let production = Self.config("Production", in: block)
        #expect(!production.isEmpty)
        #expect(!production.contains { $0.contains("PRODUCT_BUNDLE_IDENTIFIER") }, "Production keeps the shipped identifier")
        #expect(production.contains("          CODE_SIGN_ENTITLEMENTS: Configuration/Entitlements/Production.entitlements"))
    }

    @Test func generatedProjectMatches() throws {
        let pbx = try String(contentsOf: Self.root.appendingPathComponent("DNSResolver.xcodeproj/project.pbxproj"), encoding: .utf8)
        func count(_ id: String) -> Int { pbx.components(separatedBy: "PRODUCT_BUNDLE_IDENTIFIER = \(id);").count - 1 }
        #expect(count("com.dnsresolver.app") == 1, "the app's Production configuration only")
        #expect(count("com.dnsresolver.test") == 2, "the app's Debug and Release configurations")
        #expect(count("com.dnsresolver.app.dnsproxy") == 3, "the extension keeps its identifier in every configuration")
    }

    @Test func identityIsTheExactShippedIdentifier() {
        #expect(AppIdentity.isProduction(bundleID: "com.dnsresolver.app"))
        for other in ["com.dnsresolver.test", "com.dnsresolver.app.dnsproxy", "com.dnsresolver.app.uitests", "com.dnsresolver.App", "", nil] as [String?] {
            #expect(!AppIdentity.isProduction(bundleID: other), "\(other ?? "nil")")
        }
        #expect(!AppIdentity.isProductionBuild, "the test process is not the shipped app")
    }

    @Test func extensionAcceptsControlConnectionsOnlyFromTheShippedApp() {
        #expect(ProxyRuntime.appRequirement.contains("identifier \"com.dnsresolver.app\" and"))
        #expect(!ProxyRuntime.appRequirement.contains(AppIdentity.testBundleID))
    }

    @Test func testBuildsNeverAskMacOSToChangeTheExtensionOrDNSSettings() async throws {
        let refusal = DNSPlatformError.failed(AppIdentity.testBuildRefusal)
        let controller = DNSProxyController()
        await #expect(throws: refusal) { try await controller.activateExtension() }
        await #expect(throws: refusal) { try await controller.disable() }
        #expect(try await controller.minimizeSavedConfiguration() == false)
        #expect(await controller.isEnabled() == nil)
        let provider = try #require(ProviderCatalog.provider(id: "quad9"))
        let profile = try #require(ProviderCatalog.profile(provider: provider, variant: provider.variants[0], transport: .https, configurationID: ""))
        let config = try #require(DNSProxyConfiguration(profile: profile))
        #expect(config.isPermitted)
        await #expect(throws: refusal) { try await controller.enable(config) }
        let endpoint = profile.endpoint

        let settings = NEDNSPlatform()
        await #expect(throws: refusal) { try await settings.load() }
        await #expect(throws: refusal) { try await settings.save(endpoint, name: "synthetic") }
        await #expect(throws: refusal) { try await settings.remove() }
        #expect(await ExtensionPropertiesFetcher().fetch(identifier: DNSProxyController.extensionBundleID, timeout: 1) == nil)
    }

    /// 7F correction: a test build opens no control connection to the installed extension, even with a valid service name (Lookup,
    /// Query inspection and the filter screen's counters used one in test builds without fixtures). It reads as not registered.
    @Test func testBuildsOpenNoControlConnection() async {
        let client = ProxyControlClient(endpoint: .success(ControlEndpoint(serviceName: "com.dnsresolver.synthetic.control", extensionBuild: "80")))
        #expect(client.connect() == nil, "no connection object is even made")
        guard case .failure(.notRegistered) = await client.statusReport() else { Issue.record("must read as not registered"); return }
    }

    /// 7F correction: a test build never registers or removes a login item, so it cannot add a second "DNS Resolver" to the
    /// user's login items or change the shipped app's entry.
    @Test func testBuildsNeverChangeTheLoginItem() {
        let refusal = DNSPlatformError.failed(LoginItem.refusal)
        #expect(!LoginItem.isAvailable)
        #expect(!LoginItem.isEnabled)
        #expect(throws: refusal) { try LoginItem.set(true) }
        #expect(throws: refusal) { try LoginItem.set(false) }
    }

    /// Every system-wide request the app makes goes through a guarded entry point: no file outside PlatformMacOS's guarded types
    /// and the settings screen's guarded toggle calls the APIs that change login items, the extension or the DNS settings.
    @Test func systemWideRequestsOnlyThroughGuardedEntryPoints() throws {
        let allowed: [String: Set<String>] = [
            "SMAppService": ["AppIdentity.swift"],
            "OSSystemExtensionRequest": ["DNSProxyController.swift", "ExtensionReconciler.swift"],
            "NEDNSProxyManager": ["DNSProxyController.swift"],
            "NEDNSSettingsManager": ["NEDNSPlatform.swift"],
            "NSXPCConnection(machServiceName": ["ProxyEngine.swift"],
            "SPUStandardUpdaterController": ["AppUpdater.swift"],
        ]
        let dirs = ["Apps/macOS/Sources", "Packages/DNSKit/Sources"]
        var found: [String: Set<String>] = [:]
        for d in dirs {
            let base = Self.root.appendingPathComponent(d)
            for case let url as URL in FileManager.default.enumerator(at: base, includingPropertiesForKeys: nil)! where url.pathExtension == "swift" {
                let text = try String(contentsOf: url, encoding: .utf8)
                    .split(separator: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }.joined(separator: "\n")
                for api in allowed.keys where text.contains(api) {
                    found[api, default: []].insert(url.lastPathComponent)
                }
            }
        }
        for (api, files) in found { #expect(files.isSubset(of: allowed[api]!), "\(api) used in \(files.subtracting(allowed[api]!))") }
    }
}
