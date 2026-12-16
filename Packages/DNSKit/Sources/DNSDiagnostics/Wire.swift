import DNSProxyCore
import Foundation

/// Minimal DNS wire-format helpers for on-demand probes (RFC 1035). One question, type A, class IN.
public enum ProbeWire {
    public static func makeQuery(name: String, id: UInt16 = UInt16.random(in: 1...UInt16.max)) -> Data {
        var d = Data()
        d.append(contentsOf: [UInt8(id >> 8), UInt8(id & 0xff)])
        d.append(contentsOf: [0x01, 0x00])       // RD
        d.append(contentsOf: [0x00, 0x01])       // QDCOUNT
        d.append(contentsOf: [0, 0, 0, 0, 0, 0]) // AN, NS, AR
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8.prefix(63))
            d.append(UInt8(bytes.count))
            d.append(contentsOf: bytes)
        }
        d.append(0)
        d.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // A, IN
        return d
    }

    public enum ResponseError: Error, Equatable, Sendable {
        case truncated, idMismatch, notAResponse, serverFailure(rcode: Int), malformed
    }

    /// Accepts NOERROR and NXDOMAIN (both prove the resolver answered) by the same rules the proxy uses everywhere.
    public static func validateResponse(_ data: Data, query: Data) throws {
        let r = [UInt8](data)
        guard r.count >= 12 else { throw ResponseError.truncated }
        guard let qp = DNSWire.parse([UInt8](query)) else { throw ResponseError.malformed }
        switch DNSWire.verify(query: qp, reply: r) {
        case .answer: return
        case .resolverError(let rc, _): throw ResponseError.serverFailure(rcode: rc)
        case .invalid:
            if r[0] != query[query.startIndex] || r[1] != query[query.startIndex + 1] { throw ResponseError.idMismatch }
            if r[2] & 0x80 == 0 { throw ResponseError.notAResponse }
            throw ResponseError.malformed
        }
    }

    public static func queryID(_ query: Data) -> UInt16 { UInt16(query[0]) << 8 | UInt16(query[1]) }
}

public enum Stats {
    public static func median(_ values: [Double]) -> Double? {
        guard !values.isEmpty else { return nil }
        let s = values.sorted()
        let m = s.count / 2
        return s.count % 2 == 1 ? s[m] : (s[m - 1] + s[m]) / 2
    }

    /// Nearest-rank percentile, p in 0...100.
    public static func percentile(_ values: [Double], _ p: Double) -> Double? {
        guard !values.isEmpty else { return nil }
        let s = values.sorted()
        let rank = Int((p / 100 * Double(s.count)).rounded(.up))
        return s[min(max(rank, 1), s.count) - 1]
    }
}
