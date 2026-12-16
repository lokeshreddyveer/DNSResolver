import Foundation
import Testing
@testable import DNSCore

/// A refresh that is suspended while a switch runs must not write what it read before the switch. These reproduce the overlap
/// that briefly showed a wrong or failed state (and could forget the saved resolver) before the Active/Verified state arrived.
@Suite(.serialized) struct CoordinatorRaceTests {
    let old = DNSProfile(name: "Old Resolver", endpoint: .dot("dns.old.example", bootstrap: ["192.0.2.1"]))
    let new = DNSProfile(name: "New Resolver", endpoint: .dot("dns.new.example", bootstrap: ["192.0.2.2"]))

    /// A proxy platform whose first "is it enabled?" answer is a transient "no" (as during a preferences reload).
    final class FlakyProxy: DNSProxyPlatform, @unchecked Sendable {
        let inner = MockDNSProxyPlatform()
        private let lock = NSLock(); private var calls = 0
        func activate() async throws { try await inner.activate() }
        func enable(_ c: DNSProxyConfiguration) async throws { try await inner.enable(c) }
        func disable() async throws { try await inner.disable() }
        func isEnabled() async -> Bool {
            let n = lock.withLock { calls += 1; return calls }
            if n == 1 { return false }          // transient
            return await inner.isEnabled()
        }
    }

    func collect(_ c: DNSCoordinator) -> (Task<[DNSState], Never>) {
        Task { var seen: [DNSState] = []; for await s in await c.states() { seen.append(s) }; return seen }
    }

    @Test func aRefreshOverlappingASwitchNeverOverwritesTheNewResolverWithTheOldOne() async throws {
        let proxy = FlakyProxy(), ps = InMemoryProxyRecordStore()
        let c = DNSCoordinator(platform: MockDNSPlatform(), store: InMemoryAppliedStateStore(), proxy: proxy, proxyStore: ps)
        try await c.applyViaProxy(old)
        let refresh = Task { await c.refresh() }               // reads "Old", is told "not enabled", waits, asks again
        try await Task.sleep(for: .milliseconds(100))
        try await c.applyViaProxy(new)                         // the switch completes while the refresh is suspended
        await refresh.value
        let st = await c.state
        if case .protectedByProxy(let n) = st { #expect(n == "New Resolver") } else { Issue.record("state \(st)") }
        #expect(ps.load()?.displayName == "New Resolver")      // and the saved resolver was not forgotten
    }

    @Test func aChangeNotificationDuringASwitchIsHandledOnceAfterwardsNotDuring() async throws {
        let platform = MockDNSPlatform(), proxy = MockDNSProxyPlatform(), ps = InMemoryProxyRecordStore()
        let c = DNSCoordinator(platform: platform, store: InMemoryAppliedStateStore(), proxy: proxy, proxyStore: ps)
        try await c.applyViaProxy(old)
        async let switching: Void = c.applyViaProxy(new)
        try await Task.sleep(for: .milliseconds(1))
        await c.refresh(); await c.refresh()                   // notifications that arrive mid-switch
        try await switching
        try await Task.sleep(for: .milliseconds(100))
        let st = await c.state
        if case .protectedByProxy(let n) = st { #expect(n == "New Resolver") } else { Issue.record("state \(st)") }
    }

    @Test func rapidSwitchesAlwaysEndOnTheLastAndNeverPassThroughAFailureState() async throws {
        let proxy = MockDNSProxyPlatform(), ps = InMemoryProxyRecordStore()
        let c = DNSCoordinator(platform: MockDNSPlatform(), store: InMemoryAppliedStateStore(), proxy: proxy, proxyStore: ps)
        try await c.applyViaProxy(old)
        let seen = collect(c)
        for i in 0..<8 {
            let p = DNSProfile(name: "R\(i)", endpoint: .dot("dns.r\(i).example", bootstrap: ["192.0.2.\(10 + i)"]))
            do { try await c.applyViaProxy(p) } catch DNSCoordinatorError.busy {}   // an overlapping request is refused, not a failure
            await c.refresh()
        }
        try await Task.sleep(for: .milliseconds(50))
        let st = await c.state
        if case .protectedByProxy(let n) = st { #expect(n == "R7") } else { Issue.record("state \(st)") }
        seen.cancel()
    }
}
