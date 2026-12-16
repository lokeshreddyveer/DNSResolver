import DNSCore
import DNSProxyCore
import Foundation
import Network

public enum ProbeError: Error, Equatable, LocalizedError, Sendable {
    case timeout
    case noTarget
    case connection(String)
    case http(Int)
    case response(String)

    public var errorDescription: String? {
        switch self {
        case .timeout: "Timed out"
        case .noTarget: "No address or hostname to query"
        case .connection(let s): s
        case .http(let c): "HTTP \(c)"
        case .response(let s): s
        }
    }
}

/// One DNS exchange over the endpoint's transport, measured. It queries the resolver directly,
/// so success shows the resolver is reachable, NOT that system traffic uses it.
public struct ResolverProbe: Sendable {
    public var timeout: Duration
    /// Every probe goes through the same encrypted clients the proxy uses, to the resolver's IP addresses. No URLSession and no
    /// system name lookup is involved, so a probe cannot send DNS (or anything about the resolver's name) in the clear.
    public init(timeout: Duration = .seconds(3)) { self.timeout = timeout }

    /// Returns elapsed milliseconds.
    public func measure(_ endpoint: ResolverEndpoint, name: String = "example.com") async throws -> Double {
        let query = ProbeWire.makeQuery(name: name)
        let clock = ContinuousClock()
        let start = clock.now
        let response = try await withThrowingTaskGroup(of: Data.self) { group in
            group.addTask { try await self.exchange(endpoint, query: query) }
            group.addTask {
                try await Task.sleep(for: self.timeout)
                throw ProbeError.timeout
            }
            defer { group.cancelAll() }
            guard let first = try await group.next() else { throw ProbeError.timeout }
            return first
        }
        do { try ProbeWire.validateResponse(response, query: query) } catch {
            throw ProbeError.response("Invalid DNS response")
        }
        let d = clock.now - start
        return Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15
    }

    /// Handshake-inclusive first query and a second query on the same connection, in milliseconds.
    /// Only for the transports the DNS proxy carries (DoQ, DoH3, DNSCrypt, ODoH).
    public func measureWarm(_ endpoint: ResolverEndpoint) async throws -> (cold: Double, warm: Double) {
        guard endpoint.needsProxy, let cfg = DNSProxyConfiguration(profile: DNSProfile(name: "probe", endpoint: endpoint)) else { throw ProbeError.noTarget }
        let up = UpstreamFactory.make(cfg)
        let clock = ContinuousClock()
        func ms(_ d: Duration) -> Double { Double(d.components.seconds) * 1000 + Double(d.components.attoseconds) / 1e15 }
        do {
            let t0 = clock.now
            let q1 = ProbeWire.makeQuery(name: "example.com")
            try ProbeWire.validateResponse(try await up.query(q1), query: q1)
            let cold = ms(clock.now - t0)
            let t1 = clock.now
            let q2 = ProbeWire.makeQuery(name: "example.org")
            try ProbeWire.validateResponse(try await up.query(q2), query: q2)
            let warm = ms(clock.now - t1)
            await up.close()
            return (cold, warm)
        } catch { await up.close(); throw error }
    }

    private func exchange(_ endpoint: ResolverEndpoint, query: Data) async throws -> Data {
        switch endpoint.transport {
        case .doq, .doh3, .dnscrypt, .odoh:
            guard let cfg = DNSProxyConfiguration(profile: DNSProfile(name: "probe", endpoint: endpoint)) else { throw ProbeError.noTarget }
            let up = UpstreamFactory.make(cfg)
            do { let r = try await up.query(query); await up.close(); return r } catch { await up.close(); throw error }
        case .cleartext:
            throw ProbeError.noTarget      // the app never sends plain DNS, not even to test a resolver
        case .tls, .https:
            // Connect to the resolver's own IP addresses and verify its TLS name. Nothing is looked up by hostname.
            guard let cfg = DNSProxyConfiguration(profile: DNSProfile(name: "probe", endpoint: endpoint)) else { throw ProbeError.noTarget }
            let up = UpstreamFactory.make(cfg)
            do { let r = try await up.query(query); await up.close(); return r } catch { await up.close(); throw error }
        }
    }

    static func host(_ address: String) -> NWEndpoint.Host? {
        if let v4 = IPv4Address(address) { return .ipv4(v4) }
        if let v6 = IPv6Address(address) { return .ipv6(v6) }
        return nil
    }
}

/// Single request/response over an NWConnection with cancellation support.
final class NWExchange: @unchecked Sendable {
    private let connection: NWConnection
    private let queue = DispatchQueue(label: "dns.probe", qos: .userInitiated)
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, Error>?
    private var pending: Result<Data, Error>?
    private var finished = false

    init(_ connection: NWConnection) { self.connection = connection }

    func run(send payload: Data, framed: Bool) async throws -> Data {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Error>) in
                lock.lock()
                if let pending {
                    lock.unlock()
                    cont.resume(with: pending)
                    return
                }
                continuation = cont
                lock.unlock()
                connection.stateUpdateHandler = { [weak self] state in
                    switch state {
                    case .ready: self?.sendReceive(payload, framed: framed)
                    case .failed(let e): self?.finish(.failure(ProbeError.connection(e.localizedDescription)))
                    case .waiting(let e):
                        if case .tls = e { self?.finish(.failure(ProbeError.connection("TLS error: \(e.localizedDescription)"))) }
                    case .cancelled: self?.finish(.failure(CancellationError()))
                    default: break
                    }
                }
                connection.start(queue: queue)
            }
        } onCancel: {
            self.finish(.failure(CancellationError()))
        }
    }

    private func sendReceive(_ payload: Data, framed: Bool) {
        var out = Data()
        if framed { out.append(contentsOf: [UInt8(payload.count >> 8), UInt8(payload.count & 0xff)]) }
        out.append(payload)
        connection.send(content: out, completion: .contentProcessed { [weak self] err in
            if let err { self?.finish(.failure(ProbeError.connection(err.localizedDescription))); return }
            self?.receive(framed: framed)
        })
    }

    private func receive(framed: Bool) {
        if framed {
            connection.receive(minimumIncompleteLength: 2, maximumLength: 2) { [weak self] data, _, _, err in
                guard let self else { return }
                if let err { self.finish(.failure(ProbeError.connection(err.localizedDescription))); return }
                guard let data, data.count == 2 else { self.finish(.failure(ProbeError.response("Short read"))); return }
                let n = Int(data[data.startIndex]) << 8 | Int(data[data.startIndex + 1])
                self.connection.receive(minimumIncompleteLength: n, maximumLength: n) { body, _, _, err in
                    if let err { self.finish(.failure(ProbeError.connection(err.localizedDescription))); return }
                    self.finish(.success(body ?? Data()))
                }
            }
        } else {
            connection.receiveMessage { [weak self] data, _, _, err in
                if let err { self?.finish(.failure(ProbeError.connection(err.localizedDescription))); return }
                self?.finish(.success(data ?? Data()))
            }
        }
    }

    private func finish(_ result: Result<Data, Error>) {
        lock.lock()
        if finished { lock.unlock(); return }
        finished = true
        let c = continuation
        continuation = nil
        if c == nil { pending = result }
        lock.unlock()
        connection.stateUpdateHandler = nil
        connection.cancel()
        c?.resume(with: result)
    }
}
