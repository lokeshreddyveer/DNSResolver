import Foundation

public enum DNSMessage {
    /// Index just past the first question (name, type, class), or nil if the message is malformed.
    static func questionEnd(_ m: Data) -> Int? {
        guard m.count >= 12 else { return nil }
        var i = m.startIndex + 12
        while i < m.endIndex {
            let len = Int(m[i])
            if len == 0 { i += 1; break }
            if len & 0xC0 != 0 { return nil }  // compression pointers are not valid in a question name here
            i += 1 + len
        }
        let end = i + 4
        return end <= m.endIndex ? end - m.startIndex : nil
    }

    /// A SERVFAIL reply for `query`, so a failed upstream makes the client retry rather than hang.
    public static func servfail(for query: Data) -> Data? {
        guard let end = questionEnd(query) else { return nil }
        var r = Data(query.prefix(end))
        let b = r.startIndex
        r[b + 2] = 0x80 | (query[query.startIndex + 2] & 0x01)  // QR=1, keep RD
        r[b + 3] = 0x80 | 0x02                                  // RA=1, RCODE=SERVFAIL
        r[b + 4] = 0; r[b + 5] = 1                              // QDCOUNT=1
        for k in 6...11 { r[b + k] = 0 }                        // AN/NS/AR = 0
        return r
    }

    public static func id(_ m: Data) -> UInt16? {
        m.count >= 2 ? UInt16(m[m.startIndex]) << 8 | UInt16(m[m.startIndex + 1]) : nil
    }
}

/// Splits a DNS-over-TCP byte stream (2-byte length prefix) into messages.
public struct TCPFramer: Sendable {
    private var buffer = Data()
    public init() {}

    /// The complete messages `chunk` finishes, in order; an incomplete one stays buffered (at most one, so at most 65,537 bytes).
    /// Phase 5 (P5-04): the remainder is copied once per call, not once per message, so a chunk of many small pipelined messages costs
    /// time in proportion to its length.
    public mutating func append(_ chunk: Data) -> [Data] {
        buffer.append(chunk)
        var out: [Data] = []
        var i = buffer.startIndex
        while buffer.endIndex - i >= 2 {
            let n = Int(buffer[i]) << 8 | Int(buffer[i + 1])
            guard buffer.endIndex - i >= 2 + n else { break }
            out.append(Data(buffer[(i + 2)..<(i + 2 + n)]))
            i += 2 + n
        }
        if i != buffer.startIndex { buffer = Data(buffer[i...]) }
        return out
    }
    /// Bytes received that do not yet form a complete message.
    public var buffered: Int { buffer.count }

    /// The message with its 2-byte length (RFC 1035 §4.2.2, RFC 7766 §8), or nil when it is longer than the field can say: the
    /// length is never wrapped, so a stream can never be desynchronised by one oversized message (P1-A01).
    public static func frame(_ m: Data) -> Data? {
        guard m.count <= 65_535 else { return nil }
        var d = Data([UInt8(m.count >> 8 & 0xFF), UInt8(m.count & 0xFF)])
        d.append(m)
        return d
    }
}
