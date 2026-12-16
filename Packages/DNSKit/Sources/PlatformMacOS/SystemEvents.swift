import AppKit
import Foundation
import Network
import NetworkExtension

/// Event-driven change signals (no polling): DNS settings change, network path change, wake from sleep.
/// Each source buffers at most one pending event.
public final class SystemEvents: Sendable {
    public init() {}

    public func stream() -> AsyncStream<Void> {
        let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "dns.path", qos: .utility)
        monitor.pathUpdateHandler = { _ in continuation.yield() }
        monitor.start(queue: queue)

        let tokens = [
            NotificationCenter.default.addObserver(
                forName: .NEDNSSettingsConfigurationDidChange, object: nil, queue: nil
            ) { _ in continuation.yield() },
            NSWorkspace.shared.notificationCenter.addObserver(
                forName: NSWorkspace.didWakeNotification, object: nil, queue: nil
            ) { _ in continuation.yield() },
        ]
        nonisolated(unsafe) let captured = tokens
        continuation.onTermination = { _ in
            monitor.cancel()
            NotificationCenter.default.removeObserver(captured[0])
            NSWorkspace.shared.notificationCenter.removeObserver(captured[1])
        }
        return stream
    }
}

public struct PathSnapshot: Sendable, Equatable {
    public var supportsIPv4: Bool
    public var supportsIPv6: Bool
    public var isSatisfied: Bool
    public var isExpensive: Bool
}

public enum PathProbe {
    /// One-shot path read (starts and stops a monitor).
    public static func current() async -> PathSnapshot {
        await withCheckedContinuation { cont in
            let monitor = NWPathMonitor()
            let once = OnceBox()
            monitor.pathUpdateHandler = { path in
                guard once.take() else { return }
                monitor.cancel()
                cont.resume(returning: PathSnapshot(
                    supportsIPv4: path.supportsIPv4, supportsIPv6: path.supportsIPv6,
                    isSatisfied: path.status == .satisfied, isExpensive: path.isExpensive))
            }
            monitor.start(queue: DispatchQueue(label: "dns.pathprobe", qos: .utility))
        }
    }
}

final class OnceBox: @unchecked Sendable {
    private let lock = NSLock()
    private var used = false
    func take() -> Bool { lock.withLock { if used { return false }; used = true; return true } }
}
