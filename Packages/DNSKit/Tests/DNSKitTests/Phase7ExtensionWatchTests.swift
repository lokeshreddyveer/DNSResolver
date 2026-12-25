import DNSCore
import Foundation
import Testing
@testable import DNSProxyCore
@testable import PlatformMacOS

/// Phase 7 Batch 7B: the idle connection that tells the app the extension process ended. In-process listener (no root, no real
/// extension): an ended connection stands for an extension that exited, a second runtime with another process ID for its successor.
/// These are not evidence of recovery from a real extension restart; that is measured live.
@Suite(.serialized) struct Phase7ExtensionWatchTests {
    final class Extension: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
        let listener = NSXPCListener.anonymous()
        let runtime: ProxyRuntime
        private let lock = NSLock()
        private var accepted: [NSXPCConnection] = []
        var refuse = false
        init(processID: Int32, build: String = "test") {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("watch-\(UUID().uuidString)")
            runtime = ProxyRuntime(store: ProxyStore(directory: dir), extensionBuild: build, processID: processID)
            super.init()
            listener.delegate = self; listener.resume()
        }
        func listener(_ l: NSXPCListener, shouldAcceptNewConnection c: NSXPCConnection) -> Bool {
            lock.withLock { accepted.append(c) }
            if refuse { c.resume(); c.invalidate(); return true }
            return runtime.listener(l, shouldAcceptNewConnection: c)
        }
        var connectionsAccepted: Int { lock.withLock { accepted.count } }
        /// The process goes away: every connection it holds ends.
        func exit() { for c in lock.withLock({ accepted }) { c.invalidate() } }
        func client(expecting build: String? = nil) -> ProxyControlClient {
            let ep = listener.endpoint
            return ProxyControlClient(testConnection: { NSXPCConnection(listenerEndpoint: ep) }, expectedBuild: build)
        }
    }

    final class Ends: @unchecked Sendable {
        private let lock = NSLock()
        private var n = 0
        let stream: AsyncStream<Void>
        private let cont: AsyncStream<Void>.Continuation
        init() { (stream, cont) = AsyncStream<Void>.makeStream() }
        var count: Int { lock.withLock { n } }
        func ended() { lock.withLock { n += 1 }; cont.yield() }
        /// True when an end arrives within `limit`.
        func next(within limit: Duration = .seconds(2)) async -> Bool {
            await withTaskGroup(of: Bool.self) { g in
                g.addTask { [stream] in for await _ in stream { return true }; return false }
                g.addTask { try? await Task.sleep(for: limit); return false }
                let first = await g.next() ?? false
                g.cancelAll()
                return first
            }
        }
    }

    /// Waits until the extension side has dropped the connection (closing is asynchronous on its side).
    private func openConnections(_ e: Extension, settleTo want: Int) async -> Int {
        for _ in 0..<100 where e.runtime.inspectionOwners.openCount != want { try? await Task.sleep(for: .milliseconds(20)) }
        return e.runtime.inspectionOwners.openCount
    }

    @Test func watchesTheProcessThatAnsweredOnOneConnection() async {
        let e = Extension(processID: 4242)
        let ends = Ends()
        let w = await e.client(expecting: "test").extensionWatch(onEnded: { ends.ended() })
        #expect(w != nil)
        #expect(w?.processID == 4242)
        #expect(w?.isOpen == true)
        #expect(e.connectionsAccepted == 1)
        #expect(await openConnections(e, settleTo: 1) == 1)
        try? await Task.sleep(for: .milliseconds(300))           // idle: nothing more is opened, nothing ends
        #expect(e.connectionsAccepted == 1)
        #expect(ends.count == 0)
        w?.end()
    }

    @Test func theEndOfTheExtensionIsReportedOnce() async {
        let e = Extension(processID: 4242)
        let ends = Ends()
        let w = await e.client().extensionWatch(onEnded: { ends.ended() })
        #expect(w != nil)
        e.exit()
        #expect(await ends.next())
        try? await Task.sleep(for: .milliseconds(200))
        #expect(ends.count == 1)
        #expect(w?.isOpen == false)
        #expect(w?.processID == nil)
        w?.end()                                                 // ending a closed watch is harmless and reports nothing
        #expect(ends.count == 1)
    }

    @Test func endingItClosesTheConnectionWithoutReporting() async {
        let e = Extension(processID: 4242)
        let ends = Ends()
        let w = await e.client().extensionWatch(onEnded: { ends.ended() })
        #expect(await openConnections(e, settleTo: 1) == 1)
        w?.end()
        #expect(await openConnections(e, settleTo: 0) == 0)       // the extension forgets it: nothing retained on its side
        try? await Task.sleep(for: .milliseconds(200))
        #expect(ends.count == 0)
    }

    @Test func noWatchWhenTheExtensionRefusesOrIsAnotherBuild() async {
        let refusing = Extension(processID: 1)
        refusing.refuse = true
        let ends = Ends()
        #expect(await refusing.client().extensionWatch(timeout: 1, onEnded: { ends.ended() }) == nil)
        let stale = Extension(processID: 2, build: "76")
        #expect(await stale.client(expecting: "77").extensionWatch(timeout: 1, onEnded: { ends.ended() }) == nil)
        #expect(await openConnections(stale, settleTo: 0) == 0)
        try? await Task.sleep(for: .milliseconds(200))
        #expect(ends.count == 0)                                 // a watch never opened never reports an end
    }

    @Test func repeatedRestartsEachReportedOnceAndNothingLeftOpen() async {
        let ends = Ends()
        var previous: [Extension] = []
        for i in 0..<5 {
            let e = Extension(processID: Int32(1000 + i))         // each restart is a new process
            let w = await e.client().extensionWatch(onEnded: { ends.ended() })
            #expect(w?.processID == Int32(1000 + i))
            e.exit()
            #expect(await ends.next())
            #expect(await openConnections(e, settleTo: 0) == 0)
            previous.append(e)
        }
        try? await Task.sleep(for: .milliseconds(200))
        #expect(ends.count == 5)
        #expect(previous.allSatisfy { $0.connectionsAccepted == 1 })   // one connection per process: no reconnection storm
    }
}
