import Foundation

/// Phase 7 Batch 7B: when the app reads the DNS proxy's status report with no screen asking for it.
///
/// Screens read the report only while someone can see them. A few things must still happen while no window is visible, and only
/// until they have happened:
/// - the once-per-launch reconciliation of the saved filter settings and routes with the extension (B58-02, Phase 4), which needs
///   one report from a proxy that is not failing closed;
/// - a DNS proxy that refuses every lookup until it is given the chosen resolver (P5-15).
/// A restarted extension process counts as a new launch for both: the app learns of the restart from an idle connection it holds to
/// the extension (`ExtensionWatch`), not by asking for reports on a timer.
/// A failing-closed proxy has nothing to reconcile against until it is fixed, and that needs the user, so it is not retried here.
public enum StatusSettling {
    public struct State: Equatable, Sendable {
        public var proxyCarriesDNS: Bool
        public var simulated: Bool
        /// The extension has answered with a report in this launch, and the latest request was answered.
        public var answered: Bool
        public var awaitingConfiguration: Bool
        public var resolverChosen: Bool
        public var failingClosed: Bool
        public var filterReconciled: Bool
        public var routesReconciled: Bool
        public init(proxyCarriesDNS: Bool, simulated: Bool, answered: Bool, awaitingConfiguration: Bool, resolverChosen: Bool,
                    failingClosed: Bool, filterReconciled: Bool, routesReconciled: Bool) {
            self.proxyCarriesDNS = proxyCarriesDNS; self.simulated = simulated; self.answered = answered
            self.awaitingConfiguration = awaitingConfiguration; self.resolverChosen = resolverChosen; self.failingClosed = failingClosed
            self.filterReconciled = filterReconciled; self.routesReconciled = routesReconciled
        }
    }

    /// True while something must still happen with no screen asking for the report.
    public static func pending(_ s: State) -> Bool {
        guard s.proxyCarriesDNS, !s.simulated else { return false }
        guard s.answered else { return !s.filterReconciled }            // not answered yet: the launch reconciliation still waits
        if s.awaitingConfiguration, s.resolverChosen { return true }
        guard !s.failingClosed else { return false }
        return !s.filterReconciled || !s.routesReconciled
    }

    /// The usual spacing between passes: the 5 s the Overview screen used in Build 79.
    public static let spacing: Duration = .seconds(5)
    /// The longest spacing while the extension does not answer at all. Kept short because recovery waits on it: an extension that
    /// is back is noticed at most this late (owner, 2026-12-21: 15 s, not 60 s).
    public static let longestSpacing: Duration = .seconds(15)

    /// The spacing after a pass: the usual one when the extension answered, otherwise double the last, up to `longestSpacing`.
    public static func spacing(after last: Duration, answered: Bool) -> Duration {
        answered ? spacing : min(last * 2, longestSpacing)
    }

    /// How long to wait before the next pass, measured from the latest verifying report request of any origin (a screen's own refresh
    /// counts, so the same report is never read twice in a row); zero means now.
    public static func wait(lastRequest: ContinuousClock.Instant?, now: ContinuousClock.Instant, spacing: Duration) -> Duration {
        guard let lastRequest else { return .zero }
        let elapsed = now - lastRequest
        return elapsed >= spacing ? .zero : spacing - elapsed
    }

    /// Whether to open the connection that tells the app when the extension process ends. At most one is open or being opened; it is
    /// opened after a report from a process not watched yet, and a failed attempt for the same process is not repeated within
    /// `longestSpacing`, so a refusing extension never causes a stream of reconnections.
    public static func shouldWatch(watched: Int32?, opening: Bool, reported: Int32, lastFailedProcess: Int32?,
                                   lastFailedAt: ContinuousClock.Instant?, now: ContinuousClock.Instant) -> Bool {
        guard !opening, watched != reported else { return false }
        if lastFailedProcess == reported, let at = lastFailedAt, now - at < longestSpacing { return false }
        return true
    }
}
