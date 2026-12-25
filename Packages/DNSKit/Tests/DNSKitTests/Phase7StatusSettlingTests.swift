import Foundation
import Testing
@testable import PlatformMacOS

/// Phase 7 Batch 7B: the status report is read with no visible screen only while launch reconciliation or a waiting proxy needs it.
@Suite struct Phase7StatusSettlingTests {
    private func state(carries: Bool = true, simulated: Bool = false, answered: Bool = true, awaiting: Bool = false, chosen: Bool = true,
                       failingClosed: Bool = false, filter: Bool = true, routes: Bool = true) -> StatusSettling.State {
        .init(proxyCarriesDNS: carries, simulated: simulated, answered: answered, awaitingConfiguration: awaiting, resolverChosen: chosen,
              failingClosed: failingClosed, filterReconciled: filter, routesReconciled: routes)
    }

    @Test func settledProxyNeedsNothing() {
        #expect(!StatusSettling.pending(state()))
    }

    @Test func nothingWithoutTheProxyOrInSimulation() {
        #expect(!StatusSettling.pending(state(carries: false, answered: false, filter: false, routes: false)))
        #expect(!StatusSettling.pending(state(simulated: true, answered: false, filter: false, routes: false)))
    }

    @Test func launchReconciliationWaitsForAFirstAnswer() {
        #expect(StatusSettling.pending(state(answered: false, filter: false, routes: false)))
        // Once the filter reconciled in this launch, an extension that stops answering is not chased in the background.
        #expect(!StatusSettling.pending(state(answered: false, filter: true, routes: false)))
    }

    @Test func filterOrRoutesNotReconciledArePending() {
        #expect(StatusSettling.pending(state(filter: false)))
        #expect(StatusSettling.pending(state(routes: false)))
    }

    @Test func proxyAwaitingItsResolverIsPendingOnlyWhenOneIsChosen() {
        #expect(StatusSettling.pending(state(awaiting: true, chosen: true)))
        #expect(!StatusSettling.pending(state(awaiting: true, chosen: false)))
        // Awaiting configuration wins over failing closed: giving it the resolver is what ends both.
        #expect(StatusSettling.pending(state(awaiting: true, chosen: true, failingClosed: true)))
    }

    @Test func failingClosedIsNotRetriedInTheBackground() {
        #expect(!StatusSettling.pending(state(failingClosed: true, filter: false, routes: false)))
    }

    @Test func spacingDoublesOnlyWithoutAnAnswerAndIsCapped() {
        #expect(StatusSettling.spacing(after: .seconds(5), answered: true) == .seconds(5))
        #expect(StatusSettling.spacing(after: .seconds(5), answered: false) == .seconds(10))
        #expect(StatusSettling.spacing(after: .seconds(10), answered: false) == .seconds(15))
        #expect(StatusSettling.spacing(after: .seconds(15), answered: false) == .seconds(15))
        #expect(StatusSettling.spacing(after: .seconds(15), answered: true) == .seconds(5))
        #expect(StatusSettling.longestSpacing == .seconds(15))
    }

    @Test func waitCountsFromTheLatestRequestOfAnyOrigin() {
        let now = ContinuousClock.now
        #expect(StatusSettling.wait(lastRequest: nil, now: now, spacing: .seconds(5)) == .zero)
        #expect(StatusSettling.wait(lastRequest: now - .seconds(2), now: now, spacing: .seconds(5)) == .seconds(3))
        #expect(StatusSettling.wait(lastRequest: now - .seconds(5), now: now, spacing: .seconds(5)) == .zero)
        #expect(StatusSettling.wait(lastRequest: now - .seconds(9), now: now, spacing: .seconds(5)) == .zero)
    }

    @Test func oneWatchPerExtensionProcess() {
        let now = ContinuousClock.now
        func watch(_ watched: Int32?, opening: Bool = false, _ reported: Int32, failed: Int32? = nil, at: ContinuousClock.Instant? = nil) -> Bool {
            StatusSettling.shouldWatch(watched: watched, opening: opening, reported: reported, lastFailedProcess: failed, lastFailedAt: at, now: now)
        }
        #expect(watch(nil, 100))                                  // nothing watched yet
        #expect(!watch(100, 100))                                 // already watching this process
        #expect(watch(100, 200))                                  // another process answers: watch it instead
        #expect(!watch(nil, opening: true, 100))                  // one being opened: never a second
    }

    @Test func aFailedWatchIsNotRetriedSoonForTheSameProcess() {
        let now = ContinuousClock.now
        func watch(_ reported: Int32, failed: Int32, ago: Duration) -> Bool {
            StatusSettling.shouldWatch(watched: nil, opening: false, reported: reported, lastFailedProcess: failed, lastFailedAt: now - ago, now: now)
        }
        #expect(!watch(100, failed: 100, ago: .seconds(1)))
        #expect(!watch(100, failed: 100, ago: .seconds(14)))
        #expect(watch(100, failed: 100, ago: .seconds(15)))
        #expect(watch(200, failed: 100, ago: .seconds(1)))       // a new process is watched at once
    }
}
