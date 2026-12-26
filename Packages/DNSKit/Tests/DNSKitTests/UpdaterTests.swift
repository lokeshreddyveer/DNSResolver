import Foundation
import Testing

// Build 86: Sparkle updates for the app. The extension must not be replaced because the app gained a package, the updater must
// stay strict about signatures, and a test build must never start it.

extension ExtensionVersionScriptTests {
    static let xcodePins = "DNSResolver.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"

    static func resolved(_ pins: [(String, String)]) -> String {
        let items = pins.map { """
            {
              "identity" : "\($0.0)",
              "kind" : "remoteSourceControl",
              "state" : {
                "revision" : "\($0.1)"
              }
            }
            """ }
        return "{\n  \"pins\" : [\n\(items.joined(separator: ",\n"))\n  ],\n  \"version\" : 3\n}\n"
    }

    @Test func anAppOnlyPackageDoesNotBumpTheExtension() throws {
        try scratch { repo in
            try repo.write("Packages/DNSKit/Package.resolved", Self.resolved([("swift-nio", "aaa"), ("swift-system", "bbb")]))
            _ = repo.run("--update")
            let (build, hash) = (repo.build, repo.hash)
            // The Xcode project pins the same revisions plus an app-only package.
            try repo.write(Self.xcodePins, Self.resolved([("sparkle", "ccc"), ("swift-nio", "aaa"), ("swift-system", "bbb")]))
            let (code, out) = repo.run("--update")
            #expect(code == 0 && out.contains("unchanged"), "\(out)")
            #expect(repo.run("--check").0 == 0)
            #expect(repo.build == build && repo.hash == hash)
        }
    }

    @Test func aDifferentPinForAnExtensionPackageIsRefused() throws {
        try scratch { repo in
            try repo.write("Packages/DNSKit/Package.resolved", Self.resolved([("swift-nio", "aaa")]))
            _ = repo.run("--update")
            let (build, hash) = (repo.build, repo.hash)
            for pins in [[("sparkle", "ccc"), ("swift-nio", "zzz")], [("sparkle", "ccc")]] {
                try repo.write(Self.xcodePins, Self.resolved(pins))
                let check = repo.run("--check"), update = repo.run("--update")
                #expect(check.0 != 0 && check.1.contains("pins the extension's packages differently"), "\(check.1)")
                #expect(update.0 != 0, "\(update.1)")
                #expect(repo.build == build && repo.hash == hash, "a refused update writes nothing")
            }
        }
    }
}

@Suite struct UpdaterConfigurationTests {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../..").standardized

    func text(_ path: String) throws -> String {
        try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8)
    }

    /// The project definition's block for one target, up to the next target.
    func block(_ target: String, in project: String) -> String {
        var lines: [Substring] = [], inside = false
        for line in project.split(separator: "\n", omittingEmptySubsequences: false) {
            if line.hasPrefix("  \(target):") { inside = true } else if inside, line.hasPrefix("  "), !line.hasPrefix("   ") { break }
            if inside { lines.append(line) }
        }
        return lines.joined(separator: "\n")
    }

    @Test func sparkleIsPinnedAndStrict() throws {
        let project = try text("project.yml")
        #expect(project.contains("url: https://github.com/sparkle-project/Sparkle\n    exactVersion: 2.11.1"))
        let app = block("DNSResolver", in: project)
        #expect(app.contains("- package: Sparkle"))
        #expect(app.contains("SUFeedURL: https://raw.githubusercontent.com/lokeshreddyveer/DNSResolver/main/appcast.xml"))
        #expect(app.contains("SUPublicEDKey: UxVsO/ThZPxbhAY1POtXTzz00mVD5S3lFfD/CuTQUVc="))
        for key in ["SUVerifyUpdateBeforeExtraction: true", "SURequireSignedFeed: true", "SURequireFeedBundleIdentifier: true", "SUEnableAutomaticChecks: true",
                    "SUScheduledCheckInterval: 86400"] {
            #expect(app.contains(key), "\(key)")
        }
        // Sparkle never reaches the extension.
        #expect(!block("DNSResolverProxy", in: project).contains("Sparkle"))
        // The generated project's Package.resolved exists only where the project was resolved (not in a fresh checkout).
        if let pins = try? text(ExtensionVersionScriptTests.xcodePins) {
            #expect(pins.contains("7653e0fd5fedeac1951de8059ca891396f8b808c"))
        }
    }

    @Test func aTestBuildNeverStartsTheUpdater() throws {
        let source = try text("Apps/macOS/Sources/AppUpdater.swift")
        #expect(source.contains("guard AppIdentity.isProductionBuild else { controller = nil; return }"))
        #expect(source.components(separatedBy: "SPUStandardUpdaterController(").count == 2, "one updater, created after the guard")
        let settings = try text("Apps/macOS/Sources/SettingsView.swift")
        for id in ["updates.autoCheck", "updates.autoInstall", "updates.checkNow"] { #expect(settings.contains(id), "\(id)") }
        let app = try text("Apps/macOS/Sources/DNSResolverApp.swift")
        #expect(app.contains("Button(\"Check for Updates…\")") && app.contains("CommandGroup(after: .appInfo)"))
    }

    @Test func sparkleIsSignedInsideOutWithoutDeep() throws {
        let script = try text("Scripts/sign-production.sh")
        #expect(script.contains("rm -rf \"$SPK/XPCServices\" \"$SPK/Versions/B/XPCServices\""))
        #expect(script.contains("for item in \"$SPK/Versions/B/Autoupdate\" \"$SPK/Versions/B/Updater.app\" \"$SPK\"; do"))
        let sparkle = script.range(of: "SPK=")!.lowerBound, app = script.range(of: "# App")!.lowerBound
        #expect(sparkle < app, "Sparkle is signed before the app that contains it")
        for line in script.split(separator: "\n") where line.contains("--sign") { #expect(!line.contains("--deep"), "\(line)") }
    }

    @Test func noticesAndHelpNameSparkle() throws {
        let notices = try text("THIRD_PARTY_NOTICES.md")
        for name in ["Sparkle (`sparkle-project/Sparkle`) | 2.11.1", "Colin Percival", "Yuta Mori", "Orson Peters", "Mark Hamlin"] {
            #expect(notices.contains(name), "\(name)")
        }
        #expect(try text("Apps/macOS/Sources/HelpView.swift").contains("**Sparkle** (MIT)"))
    }

    /// The published feed points only at signed DMGs on the GitHub release and carries its own signature.
    @Test func thePublishedAppcastIsSignedAndPointsAtGitHub() throws {
        guard FileManager.default.fileExists(atPath: root.appendingPathComponent("appcast.xml").path) else { return }
        let feed = try text("appcast.xml")
        let enclosures = feed.components(separatedBy: "<enclosure ").dropFirst()
        #expect(!enclosures.isEmpty)
        for e in enclosures {
            #expect(e.contains("url=\"https://github.com/lokeshreddyveer/DNSResolver/releases/download/build-"), "\(e.prefix(160))")
            #expect(e.contains("sparkle:edSignature=\""))
        }
        #expect(feed.contains("sparkle-signatures:"), "the feed is signed (SURequireSignedFeed)")
        #expect(feed.contains("<sparkle:bundleIdentifier>com.dnsresolver.app</sparkle:bundleIdentifier>"))
    }
}
