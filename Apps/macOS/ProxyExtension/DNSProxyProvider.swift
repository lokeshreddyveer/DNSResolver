import DNSCore
import DNSProxyCore
import Foundation
import NetworkExtension
import os

/// Forwards the Mac's DNS through `ProxyRuntime`: optional local filtering, a bounded cache, then the chosen upstream
/// (DoT, DoH or plain). No query names are logged or stored. If the upstream fails, clients get SERVFAIL and retry.
final class DNSProxyProvider: NEDNSProxyProvider, @unchecked Sendable {
    private let log = Logger(subsystem: "com.dnsresolver.app.dnsproxy", category: "proxy")
    private let runtime = ProxyRuntime.shared

    private static var machServiceName: String? {
        (Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any])?["NEMachServiceName"] as? String
    }

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        log.notice("startProxy called, option keys: \((options ?? [:]).keys.sorted().joined(separator: ","), privacy: .public)")
        // The resolver is chosen first: the saved one if the encrypted-only policy allows it, otherwise a fail-closed proxy that
        // answers SERVFAIL until the app switches to a resolver the user chose. The start itself never fails over a configuration.
        let outcome = runtime.start(options: options)
        // Then the control channel, always: an app that cannot reach it cannot repair anything. It opens only after the start has
        // loaded the saved policy and resolver (B57-01): a request that arrived earlier (the app's verification of the resolver, a
        // new policy) was overwritten by the start's own configuration, so a verified resolver showed as unverified and a newer
        // policy could be replaced in memory by the older saved one.
        if let name = Self.machServiceName {
            // The name is unique per extension build (D37-01). Checked against this process's signed app group and build; a
            // mismatch is logged loudly (it would mean the app cannot find this proxy), and the declared name is still served.
            let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
            switch ControlServiceName.validate(name, appGroups: ControlServiceName.signedAppGroups(), extensionBuild: build) {
            case .success: log.notice("control service \(name, privacy: .public) (build \(build, privacy: .public))")
            case .failure(let issue): log.error("control service name rejected: \(issue.description, privacy: .public) [\(name, privacy: .public)]")
            }
            runtime.startListener(machServiceName: name, clientRequirement: ProxyRuntime.appRequirement)
        } else {
            log.error("no NEMachServiceName: the control channel is unavailable")
        }
        switch outcome {
        case .resolver(let config):
            log.notice("proxy started via \(config.protocolName, privacy: .public), configuration \(config.logIdentity, privacy: .public)")
        case .failClosed(let rejected, let reason):
            log.error("proxy started FAIL-CLOSED (no supported resolver): \(reason, privacy: .public)\(rejected.map { " saved: \($0.protocolName)" } ?? "", privacy: .public)")
        }
        completionHandler(nil)
        ProxyLifecycle.post(ProxyLifecycle.started)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        runtime.stop()
        log.notice("proxy stopped")
        completionHandler()
        ProxyLifecycle.post(ProxyLifecycle.stopped)
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let udp = flow as? NEAppProxyUDPFlow { serve(udp); return true }
        if let tcp = flow as? NEAppProxyTCPFlow { serve(tcp); return true }
        return false
    }

    // MARK: UDP

    private func serve(_ flow: NEAppProxyUDPFlow) {
        let box = FlowBox(flow)
        let pipeline = runtime.pipeline
        flow.open(withLocalFlowEndpoint: nil) { error in
            if let error { flow.closeReadWithError(error); flow.closeWriteWithError(error); return }
            Self.pump(box, pipeline)
        }
    }

    /// At most this many UDP queries are held at once, across every flow.
    private static let ingress = IngressLimiter(limit: 512)

    private static func pump(_ box: FlowBox<NEAppProxyUDPFlow>, _ pipeline: DNSFilterPipeline) {
        box.flow.readDatagrams { items, error in
            guard error == nil, let items, !items.isEmpty else {
                box.flow.closeReadWithError(error); box.flow.closeWriteWithError(error); return
            }
            let pairs = ItemsBox(items)
            for i in 0..<pairs.items.count {
                guard Self.ingress.tryEnter() else { continue }       // beyond the bound the datagram is dropped; the client retries
                Task {
                    defer { Self.ingress.leave() }
                    let (query, endpoint) = pairs.items[i]
                    if let reply = await pipeline.resolve(query) {
                        let fitted = Data(DNSWire.fitUDP([UInt8](reply), limit: DNSWire.udpLimit(query: [UInt8](query))))
                        if !fitted.isEmpty { try? await box.flow.writeDatagrams([(fitted, endpoint)]) }    // empty: nothing sendable (P1-A01)
                    }
                }
            }
            pump(box, pipeline)
        }
    }

    // MARK: TCP

    private func serve(_ flow: NEAppProxyTCPFlow) {
        let box = FlowBox(flow)
        let pipeline = runtime.pipeline
        flow.open(withLocalFlowEndpoint: nil) { error in
            if let error { flow.closeReadWithError(error); flow.closeWriteWithError(error); return }
            Self.pump(box, pipeline, FramerBox())
        }
    }

    private static func pump(_ box: FlowBox<NEAppProxyTCPFlow>, _ pipeline: DNSFilterPipeline, _ framer: FramerBox) {
        box.flow.readData { data, error in
            guard error == nil, let data, !data.isEmpty else {
                box.flow.closeReadWithError(error); box.flow.closeWriteWithError(error); return
            }
            let messages = framer.append(data)
            Task {
                for q in messages {
                    // A reply too long for the 2-byte length is never written: the client gets SERVFAIL instead (P1-A01).
                    if let reply = await pipeline.resolve(q),
                       let framed = TCPFramer.frame(reply) ?? DNSWire.servfail(query: [UInt8](q)).flatMap({ TCPFramer.frame(Data($0)) }) {
                        try? await box.flow.write(framed)
                    }
                }
                pump(box, pipeline, framer)
            }
        }
    }
}

/// NetworkExtension flows are not Sendable; each is only touched from its own read/write chain.
private final class FlowBox<F: AnyObject>: @unchecked Sendable {
    let flow: F
    init(_ f: F) { flow = f }
}

private final class ItemsBox: @unchecked Sendable {
    let items: [(Data, NWEndpoint)]
    init(_ i: [(Data, NWEndpoint)]) { items = i }
}

private final class FramerBox: @unchecked Sendable {
    private var framer = TCPFramer()
    func append(_ d: Data) -> [Data] { framer.append(d) }
}

