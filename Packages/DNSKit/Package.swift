// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "DNSKit",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "DNSCore", targets: ["DNSCore"]),
        .library(name: "DNSProviders", targets: ["DNSProviders"]),
        .library(name: "DNSDiagnostics", targets: ["DNSDiagnostics"]),
        .library(name: "Persistence", targets: ["Persistence"]),
        .library(name: "DesignSystem", targets: ["DesignSystem"]),
        .library(name: "PlatformMacOS", targets: ["PlatformMacOS"]),
        .library(name: "DNSProxyCore", targets: ["DNSProxyCore"]),
        .library(name: "DNSFilterCore", targets: ["DNSFilterCore"]),
    ],
    dependencies: [
        // HTTP/2 for DoH and ODoH (RFC 9113, RFC 7541): Apple's maintained, fuzzed implementation over Network.framework TLS.
        // All Apache-2.0. See Documentation/Security/http2-evaluation.md for why these and not a custom codec or nghttp2.
        .package(url: "https://github.com/apple/swift-nio.git", .upToNextMinor(from: "2.106.0")),
        .package(url: "https://github.com/apple/swift-nio-http2.git", .upToNextMinor(from: "1.46.1")),
        .package(url: "https://github.com/apple/swift-nio-transport-services.git", .upToNextMinor(from: "1.28.0")),
    ],
    targets: [
        .target(name: "DNSCore"),
        .target(name: "DNSProviders", dependencies: ["DNSCore"]),
        .target(name: "DNSDiagnostics", dependencies: ["DNSCore", "DNSProxyCore", "DNSFilterCore"]),
        .target(name: "Persistence", dependencies: ["DNSCore", "DNSFilterCore"]),
        .target(name: "DesignSystem", dependencies: ["DNSCore"]),
        .target(name: "PlatformMacOS", dependencies: ["DNSCore", "DNSProxyCore", "DNSFilterCore", "Persistence"]),
        // Phase 4: domain routes name encrypted resolvers. The Public Suffix List (MPL-2.0 data, THIRD-PARTY-NOTICES.md) ships with it,
        // so the extension checks exceptions against it as well as the app.
        .target(name: "DNSFilterCore", dependencies: ["DNSCore"],
                resources: [.copy("Resources/public_suffix_list.dat.lzfse"), .copy("Resources/PublicSuffixList-MPL-2.0.txt")]),
        .target(name: "DNSProxyCore", dependencies: [
            "DNSCore", "DNSFilterCore",
            .product(name: "NIOCore", package: "swift-nio"),
            .product(name: "NIOTLS", package: "swift-nio"),
            .product(name: "NIOHTTP2", package: "swift-nio-http2"),
            .product(name: "NIOHPACK", package: "swift-nio-http2"),
            .product(name: "NIOTransportServices", package: "swift-nio-transport-services"),
        ]),
        .testTarget(
            name: "DNSKitTests",
            dependencies: ["DNSCore", "DNSProviders", "DNSDiagnostics", "Persistence", "PlatformMacOS", "DNSProxyCore", "DNSFilterCore",
                           .product(name: "NIOCore", package: "swift-nio"),
                           .product(name: "NIOHTTP2", package: "swift-nio-http2"),
                           .product(name: "NIOHPACK", package: "swift-nio-http2"),
                           .product(name: "NIOTransportServices", package: "swift-nio-transport-services")]
        ),
    ],
    swiftLanguageModes: [.v6]
)
