import Testing
@testable import DNSCore

@Suite struct ValidationTests {
    @Test(arguments: ["1.1.1.1", "8.8.4.4", "2606:4700:4700::1111", "::1", "192.168.1.1"])
    func acceptsValidAddresses(_ a: String) {
        #expect(DNSValidator.canonicalAddress(a) != nil)
    }

    @Test(arguments: ["", "1.1.1", "256.1.1.1", "1.1.1.1.1", "dns.google", "fe80::1%en0", "[::1]", "1.1.1.1/24", "01.1.1.1x", "0x1.1.1.1", "1.1.1", "010.1.1.1", "1.1.1.256"])
    func rejectsInvalidAddresses(_ a: String) {
        #expect(DNSValidator.canonicalAddress(a) == nil)
    }

    @Test func canonicalisesIPv6() {
        #expect(DNSValidator.canonicalAddress("2606:4700:4700:0:0:0:0:1111") == DNSValidator.canonicalAddress("2606:4700:4700::1111"))
    }

    @Test(arguments: ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"])
    func rejectsReserved(_ a: String) {
        #expect(throws: DNSValidationError.self) { try DNSValidator.validateAddresses([a], required: true) }
    }

    @Test func dedupesAndLimits() throws {
        #expect(try DNSValidator.validateAddresses(["1.1.1.1", "1.1.1.1"], required: true) == ["1.1.1.1"])
        let many = (1...9).map { "10.0.0.\($0)" }
        #expect(throws: DNSValidationError.tooManyAddresses) { try DNSValidator.validateAddresses(many, required: true) }
    }

    @Test(arguments: ["dns.google", "one.one.one.one", "DNS.Quad9.net.", "a-b.example.com", "abc123.dns.nextdns.io"])
    func validHostnames(_ h: String) { #expect(DNSValidator.canonicalHostname(h) != nil) }

    @Test(arguments: ["localhost", "", "-a.example.com", "a-.example.com", "a..b.com", "exa mple.com", "1.1.1.1", "under_score.example.com", "ünï.example.com"])
    func invalidHostnames(_ h: String) { #expect(DNSValidator.canonicalHostname(h) == nil) }

    @Test func hostnameLengthLimits() {
        let label64 = String(repeating: "a", count: 64)
        #expect(DNSValidator.canonicalHostname("\(label64).com") == nil)
        #expect(DNSValidator.canonicalHostname(String(repeating: "a.", count: 130) + "com") == nil)
    }

    @Test func acceptsProviderStyleDoHURLs() throws {
        #expect(try DNSValidator.validateDoHURL("https://cloudflare-dns.com/dns-query") == "https://cloudflare-dns.com/dns-query")
        #expect(try DNSValidator.validateDoHURL("https://doh.cleanbrowsing.org/doh/security-filter/").hasSuffix("/doh/security-filter/"))
        #expect(try DNSValidator.validateDoHURL("https://dns.nextdns.io/abc123").hasSuffix("/abc123"))
        #expect(try DNSValidator.validateDoHURL("https://freedns.controld.com/p0").hasSuffix("/p0"))
    }

    @Test(arguments: [
        "", "http://dns.google/dns-query", "https://", "https://dns.google", "https://dns.google/",
        "https://user:pw@dns.google/dns-query", "https://dns.google/dns-query#x", "https://dns.google:8443/dns-query",
        "dns.google/dns-query", "https://localhost/dns-query", "ftp://dns.google/dns-query",
    ])
    func rejectsBadDoHURLs(_ u: String) {
        #expect(throws: DNSValidationError.self) { try DNSValidator.validateDoHURL(u) }
    }

    @Test func endpointValidationRequirements() throws {
        #expect(throws: DNSValidationError.noAddresses) { try DNSValidator.validate(.dot("dns.test.example", bootstrap: [])) }
        #expect(throws: DNSValidationError.missingDoTHostname) { try DNSValidator.validate(ResolverEndpoint(transport: .tls, addresses: ["9.9.9.9"])) }
        #expect(throws: DNSValidationError.missingDoHURL) { try DNSValidator.validate(ResolverEndpoint(transport: .https, addresses: ["9.9.9.9"])) }
        let e = try DNSValidator.validate(.dot("DNS.Google", bootstrap: ["8.8.8.8", "2001:4860:4860:0::8888"]))
        #expect(e.dotHostname == "dns.google")
        #expect(e.addresses.count == 2)
        #expect(e.dohURL == nil)
    }

    @Test func profileNameRequired() {
        #expect(throws: DNSValidationError.emptyName) {
            try DNSValidator.validate(DNSProfile(name: "  ", endpoint: .dot("dns.test.example", bootstrap: ["1.1.1.1"])))
        }
    }
}
