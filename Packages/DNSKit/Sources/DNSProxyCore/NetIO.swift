import DNSCore
import Foundation
import Network

/// One-shot datagram / framed-stream exchanges for transports whose payload is not a bare DNS message (DNSCrypt).
enum NetIO {
    static func endpointHost(_ address: String) -> NWEndpoint.Host {
        if let v4 = IPv4Address(address) { return .ipv4(v4) }
        if let v6 = IPv6Address(address) { return .ipv6(v6) }
        return NWEndpoint.Host(address)
    }

    /// Sends one datagram and returns the first reply datagram. The caller validates the payload.
    static func udp(_ address: String, _ port: UInt16, _ payload: Data, timeout: Duration) async throws -> Data {
        try await withTimeout(timeout) {
            let conn = NWConnection(host: endpointHost(address), port: NWEndpoint.Port(rawValue: port) ?? 443, using: .udp)
            return try await withTaskCancellationHandler {
                defer { conn.cancel() }
                try await NWReady.ready(conn)
                try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                    let once = Once(c)
                    conn.send(content: payload, completion: .contentProcessed { e in if let e { once.fail(e) } else { once.resume(()) } })
                }
                return try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
                    let once = Once(c)
                    conn.receiveMessage { data, _, _, e in
                        if let e { once.fail(e) } else if let data { once.resume(data) } else { once.fail(DNSProxyError.closed) }
                    }
                }
            } onCancel: { conn.cancel() }
        }
    }

    /// Sends one 2-byte-length-prefixed message over a fresh TCP connection and returns the unframed reply.
    static func tcp(_ address: String, _ port: UInt16, _ payload: Data, timeout: Duration) async throws -> Data {
        guard payload.count <= 65_535 else { throw DNSProxyError.badResponse }
        return try await withTimeout(timeout) {
            let conn = NWConnection(host: endpointHost(address), port: NWEndpoint.Port(rawValue: port) ?? 443, using: .tcp)
            return try await withTaskCancellationHandler {
                defer { conn.cancel() }
                try await NWReady.ready(conn)
                try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
                    let once = Once(c)
                    conn.send(content: TCPFramer.frame(payload) ?? Data(), completion: .contentProcessed { e in if let e { once.fail(e) } else { once.resume(()) } })
                }
                func read(_ n: Int) async throws -> Data {
                    try await withCheckedThrowingContinuation { (c: CheckedContinuation<Data, Error>) in
                        let once = Once(c)
                        conn.receive(minimumIncompleteLength: n, maximumLength: n) { d, _, _, e in
                            if let e { once.fail(e) } else if let d, d.count == n { once.resume(d) } else { once.fail(DNSProxyError.closed) }
                        }
                    }
                }
                let head = try await read(2)
                let n = Int(head[head.startIndex]) << 8 | Int(head[head.startIndex + 1])
                guard n > 0 else { throw DNSProxyError.badResponse }
                return try await read(n)
            } onCancel: { conn.cancel() }
        }
    }
}
