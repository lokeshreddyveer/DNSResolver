import Foundation
import Network

extension H3 {
    /// The server's unidirectional streams on an HTTP/3 connection (RFC 9114 §6.2): the control stream and the two QPACK streams
    /// are critical, and the first frame on the control stream must be SETTINGS. A violation is a connection error, so the
    /// client stops using that connection rather than carry on with a peer that is out of protocol.
    struct PeerStream {
        enum Kind: Equatable { case undecided, control, qpackEncoder, qpackDecoder, other }
        enum Fault: Error, Equatable {
            case missingSettings      // H3_MISSING_SETTINGS: the control stream did not begin with SETTINGS
            case frameUnexpected      // H3_FRAME_UNEXPECTED: a frame that is not allowed on a control stream, or SETTINGS twice
            case closedCritical       // H3_CLOSED_CRITICAL_STREAM: a control or QPACK stream ended
            case pushNotAllowed       // H3_ID_ERROR: a push stream, though this client never allows server push
            case malformed            // H3_FRAME_ERROR / H3_SETTINGS_ERROR
        }
        enum Event: Equatable { case settings, goaway }

        private(set) var kind: Kind = .undecided
        private var buf: [UInt8] = []
        private var sawSettings = false
        private static let maxFramePayload = 16_384

        /// Feeds bytes read from the stream; returns what they meant, or throws the protocol fault they amount to.
        mutating func feed(_ data: [UInt8]) throws -> [Event] {
            buf += data
            if kind == .undecided {
                var i = 0
                guard let t = H3.readVarint(buf, &i) else { return [] }
                buf.removeFirst(i)
                switch t {
                case 0x00: kind = .control
                case 0x02: kind = .qpackEncoder
                case 0x03: kind = .qpackDecoder
                case 0x01: throw Fault.pushNotAllowed
                default: kind = .other
                }
            }
            switch kind {
            case .control: return try parseControl()
            case .other, .qpackEncoder, .qpackDecoder: buf.removeAll(keepingCapacity: false); return []     // instructions are ignored: no dynamic table is ever used
            case .undecided: return []
            }
        }

        /// The stream ended (FIN, reset or an error). For a critical stream that is a connection error.
        func ended() throws {
            switch kind {
            case .control, .qpackEncoder, .qpackDecoder: throw Fault.closedCritical
            case .undecided, .other: break
            }
        }

        private mutating func parseControl() throws -> [Event] {
            var events: [Event] = []
            while true {
                var i = 0
                guard let type = H3.readVarint(buf, &i), let len = H3.readVarint(buf, &i) else {
                    if !sawSettings, buf.count >= 1, buf[0] != 0x04, buf[0] < 0x40 { throw Fault.missingSettings }
                    return events
                }
                if !sawSettings && type != 0x04 { throw Fault.missingSettings }
                switch type {
                case 0x00, 0x01, 0x05, 0x02, 0x06, 0x08, 0x09, 0x0d, 0x03: throw Fault.frameUnexpected      // DATA, HEADERS, PUSH_PROMISE, HTTP/2 types, MAX_PUSH_ID, CANCEL_PUSH
                default: break
                }
                guard len <= Self.maxFramePayload else { throw Fault.malformed }
                guard buf.count - i >= len else { return events }
                let payload = Array(buf[i..<i + len])
                buf.removeFirst(i + len)
                switch type {
                case 0x04:
                    guard !sawSettings else { throw Fault.frameUnexpected }
                    try Self.checkSettings(payload)
                    sawSettings = true
                    events.append(.settings)
                case 0x07:
                    var j = 0
                    guard H3.readVarint(payload, &j) != nil, j == payload.count else { throw Fault.malformed }
                    events.append(.goaway)
                default: break      // unknown and reserved ("grease") frame types are ignored (RFC 9114 §9)
                }
            }
        }

        /// RFC 9114 §7.2.4: identifier/value pairs; a repeated identifier, or one that HTTP/2 used and HTTP/3 does not, is an error.
        private static func checkSettings(_ p: [UInt8]) throws {
            var i = 0
            var seen = Set<Int>()
            while i < p.count {
                guard let id = H3.readVarint(p, &i), H3.readVarint(p, &i) != nil else { throw Fault.malformed }
                if [0x00, 0x02, 0x03, 0x04, 0x05].contains(id) { throw Fault.malformed }
                guard seen.insert(id).inserted else { throw Fault.malformed }
            }
        }
    }

    /// Reads one peer-initiated stream to its end, reporting events and the first fault. Used for every server stream on an HTTP/3
    /// connection (the stream's own bytes are never trusted or acted on beyond these checks).
    static func monitor(_ c: NWConnection, onGoaway: @escaping @Sendable () -> Void, onFault: @escaping @Sendable (PeerStream.Fault) -> Void) {
        typealias Fault = PeerStream.Fault
        let state = MonitorState()
        @Sendable func step() {
            c.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, complete, error in
                var fault: Fault?
                do {
                    if let data, !data.isEmpty {
                        for e in try state.feed([UInt8](data)) where e == .goaway { onGoaway() }
                    }
                    if error != nil || complete { try state.ended() }
                } catch let f as Fault { fault = f } catch { fault = .malformed }
                if let fault { onFault(fault); c.cancel(); return }
                if error != nil || complete { c.cancel(); return }
                step()
            }
        }
        step()
    }

    private final class MonitorState: @unchecked Sendable {
        private let lock = NSLock()
        private var s = PeerStream()
        func feed(_ d: [UInt8]) throws -> [PeerStream.Event] { try lock.withLock { try s.feed(d) } }
        func ended() throws { try lock.withLock { try s.ended() } }
    }
}
