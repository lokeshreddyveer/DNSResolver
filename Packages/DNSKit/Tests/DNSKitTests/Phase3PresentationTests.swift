import Foundation
import Testing
import DNSCore
@testable import DNSProxyCore

/// The health and diagnostics text Phase 3 added, as the app shows it (the app calls these functions and adds nothing).
@Suite struct Phase3PresentationTests {
    typealias C = Phase3BatchCTests

    @Test func theRecoveryLineAppearsOnlyAfterARecoveredOutage() {
        var latch = HealthLatch()
        let outage = C.report(failed: 20, total: 40, answers: 0, failures: 3)
        _ = latch.update(outage)
        #expect(latch.recoveryNote(for: outage) == nil, "still failing: Degraded, no recovery line")
        let recovered = C.report(failed: 20, total: 40, answers: 12, failures: 0)
        _ = latch.update(recovered)
        #expect(latch.recoveryNote(for: recovered) == "Recovered. 20 of 40 lookups failed in the last minute; the resolver has answered the last 12 in a row.")
        let quiet = C.report(failed: 0, total: 40, answers: 12, failures: 0)
        _ = latch.update(quiet)
        #expect(latch.recoveryNote(for: quiet) == nil, "no recent failures: nothing to recover from")
        let older = C.report(failed: 20, total: 40, answers: nil, failures: 0)
        var fresh = HealthLatch(); _ = fresh.update(older)
        #expect(fresh.recoveryNote(for: older) == nil, "an older extension reports no streak: no recovery line, as before")
    }

    @Test func theRouteFamilyGuidanceNamesTheMissingFamily() {
        #expect(FailureCause.routeFamilyGuidance(FailureCause.noIPv6Route) == "This network has no IPv6 connectivity, and the resolver could not be reached over IPv4. If the profile lists only IPv6 addresses for it, add its IPv4 addresses, or choose a resolver that has them. Your previous resolver was not changed.")
        #expect(FailureCause.routeFamilyGuidance(FailureCause.noIPv4Route)?.hasPrefix("This network has no IPv4 connectivity, and the resolver could not be reached over IPv6.") == true)
        for other in [nil, "resolver timeout", "connection refused"] { #expect(FailureCause.routeFamilyGuidance(other) == nil) }
    }

    /// The Diagnostics transport line shows per-address results only when an address failed, by family and position, no address.
    @Test func theTransportLineShowsAddressResultsOnlyOnFailure() {
        var s = DNSProxyStats(); s.total = 1
        var o = QueryOutcomes(s)
        var t = TransportTelemetry.Snapshot()
        t.lastConnection = [AddressAttempt(family: "IPv6", position: 1, outcome: "connected", elapsedMs: 31)]
        o.transport = t
        #expect(o.transportSummary == nil, "all well: nothing to say")
        t.lastConnection = [AddressAttempt(family: "IPv6", position: 1, outcome: FailureCause.noIPv6Route, elapsedMs: 0),
                            AddressAttempt(family: "IPv4", position: 1, outcome: "connected", elapsedMs: 24),
                            AddressAttempt(family: "IPv6", position: 2, outcome: "not tried", elapsedMs: nil)]
        o.transport = t
        let line = o.transportSummary ?? ""
        #expect(line == "last connection: IPv6 #1 failed: no IPv6 route on this network after 0 ms, IPv4 #1 connected in 24 ms", "\(line)")
        #expect(!line.contains("2001:") && !line.contains("192."), "no addresses")
    }
}
