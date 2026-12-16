import Foundation

/// How the app changes the resolver of the DNS proxy. Kept as a pure decision so every combination can be tested.
public enum ProxyRecovery {
    public enum Plan: Equatable, Sendable {
        /// Proxy running and reachable: verify the new resolver, then swap it in. No restart, no gap.
        case switchInPlace
        /// Proxy not running: save the configuration and start it. Nothing was being proxied, so there is no gap to disclose.
        case startFresh
        /// Running, but the control channel is unreachable: what it is really serving is unknown (the saved resolver may not be the one in use), so never restart on our own.
        /// The user can choose Repair, which discloses the gap.
        case refuseNeedsRepair
    }

    /// What a start request does once the saved state is loaded. A proxy that is already enabled is restarted only when the
    /// user chose Repair; otherwise nothing is stopped (a stop lets macOS send DNS around the proxy) and the caller switches in place.
    public enum StartDecision: Equatable, Sendable { case start, restart, alreadyRunning }
    public static func startDecision(enabledNow: Bool, forceRestart: Bool) -> StartDecision {
        guard enabledNow else { return .start }
        return forceRestart ? .restart : .alreadyRunning
    }

    public static func plan(running: Bool, controlReachable: Bool, savedConfigurationUsable: Bool = true) -> Plan {
        guard running else { return .startFresh }
        if controlReachable { return .switchInPlace }
        return .refuseNeedsRepair
    }
}
