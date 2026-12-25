import Foundation
import Testing
@testable import DNSFilterCore

// Build 85 licensing: what has to ship inside the app, checked against the files that produce it.

@Suite struct LicensingTests {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../..").standardized

    func text(_ path: String) throws -> String {
        try String(contentsOf: root.appendingPathComponent(path), encoding: .utf8)
    }

    @Test func theAppCarriesTheUncompressedListItShips() throws {
        // MPL-2.0 §3.2: the source form of the modified list sits beside the compressed copy the code reads.
        let shipped = try #require(PublicSuffixList.bundledText())
        #expect(try text("Apps/macOS/Resources/public_suffix_list.dat") == shipped,
                "run Scripts/update-public-suffix-list.sh, which writes both copies")
    }

    @Test func licenceAndNoticesAreAppResources() throws {
        let project = try text("project.yml")
        #expect(project.contains("- path: LICENSE\n        buildPhase: resources"))
        #expect(project.contains("- path: THIRD_PARTY_NOTICES.md\n        buildPhase: resources"))
        #expect(project.contains("NSHumanReadableCopyright: \"Copyright © 2026 Reddy Apps. All rights reserved.\""))
        let licence = try text("LICENSE")
        #expect(licence.contains("All rights reserved."))
        #expect(!licence.contains("Licensed under the Apache License"))
        let notices = try text("THIRD_PARTY_NOTICES.md")
        for name in ["SwiftNIO", "swift-nio-http2", "swift-nio-transport-services", "llhttp", "Public Suffix List", "Apache License"] {
            #expect(notices.contains(name), "\(name)")
        }
    }

    @Test func helpNoLongerCallsTheAppApacheLicensed() throws {
        let help = try text("Apps/macOS/Sources/HelpView.swift")
        #expect(!help.contains("licensed under the Apache License 2.0"))
        #expect(help.contains("help.acknowledgements.notices"))
    }

    @Test func theIconIsDrawnWithoutSymbols() throws {
        // SF Symbols may not be used in app icons; the icon is paths drawn by the script.
        let script = try text("Scripts/make-icon.swift")
        #expect(!script.contains("systemSymbolName"))
    }
}
