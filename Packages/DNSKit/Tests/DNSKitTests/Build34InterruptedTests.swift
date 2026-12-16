import Foundation
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

/// A verification the proxy's own restart cut short is not a verdict on the resolver.
@Suite struct InterruptedVerificationTests {
    @Test func anInterruptedAcknowledgementIsNeitherAppliedNorAFailure() {
        let ack = UpstreamSwitchAck(requestGeneration: 3, outcome: .interrupted, detail: "stopped", current: nil)
        #expect(!ack.isApplied)
        #expect(MacOSDNSProxyPlatform.verifyResult(forError: ProxyInterrupted(detail: ack.detail)) == .interrupted)
    }

    @Test func otherErrorsStayFailuresWithTheirReason() {
        struct Boom: LocalizedError { var errorDescription: String? { "boom" } }
        #expect(MacOSDNSProxyPlatform.verifyResult(forError: Boom()) == .failed("boom"))
        #expect(MacOSDNSProxyPlatform.verifyResult(forError: nil) == .verified)
    }

    @Test func theOutcomeSurvivesTheWire() throws {
        let ack = UpstreamSwitchAck(requestGeneration: 9, outcome: .interrupted, detail: "d", current: nil)
        let back = try JSONDecoder().decode(UpstreamSwitchAck.self, from: JSONEncoder().encode(ack))
        #expect(back.outcome == .interrupted)
    }
}
