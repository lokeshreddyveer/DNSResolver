import Testing

/// The TLS fixture must not be intermittent: identities are generated repeatedly and every one must import.
@Suite struct FixtureIdentityTests {
    @Test func everyGeneratedIdentityImports() throws {
        for _ in 0..<300 { _ = try H2Fixture.makeIdentity(name: "doh.test.local") }
    }
}
