import Foundation
import Testing
@testable import DNSProxyCore

/// Build-30 follow-up gate 4: HTTP/3 request-stream states and peer control streams (RFC 9114 §4.1, §6.2, §7.2.8) and the DoQ rule
/// that a response counts only when the stream ends cleanly (RFC 9250 §4.2, §4.3.3). Independent fixtures, not a rewrite.
@Suite struct H3ResponseStateTests {
    let dns: [UInt8] = [UInt8](makeResponse(for: makeQuery("example.com")))
    let ok: [UInt8] = [0x00, 0x00, 0xD9, 0xEC]
    let interim: [UInt8] = [0x00, 0x00, 0xD8]             // :status 103 (QPACK static 24)

    @Test func interimThenFinalThenDataThenTrailersIsValid() throws {
        let wire = H3.frame(0x01, interim) + H3.frame(0x01, ok) + H3.frame(0x00, dns) + H3.frame(0x01, [0x00, 0x00])
        #expect([UInt8](try H3.parseResponse(wire)) == dns)
    }
    @Test func controlOnlyFramesOnARequestStreamAreRejected() {
        for t in [0x03, 0x04, 0x05, 0x07, 0x0d] {       // CANCEL_PUSH, SETTINGS, PUSH_PROMISE, GOAWAY, MAX_PUSH_ID
            #expect(throws: (any Error).self, "frame \(t)") { try H3.parseResponse(H3.frame(0x01, ok) + H3.frame(t, [0]) + H3.frame(0x00, dns)) }
        }
    }
    @Test func nothingMayFollowTheTrailers() {
        let wire = H3.frame(0x01, ok) + H3.frame(0x00, dns) + H3.frame(0x01, [0x00, 0x00]) + H3.frame(0x00, [1])
        #expect(throws: (any Error).self) { try H3.parseResponse(wire) }
        let twice = H3.frame(0x01, ok) + H3.frame(0x00, dns) + H3.frame(0x01, [0x00, 0x00]) + H3.frame(0x01, [0x00, 0x00])
        #expect(throws: (any Error).self) { try H3.parseResponse(twice) }
    }
    @Test func aResponseWithOnlyInterimHeadersIsIncomplete() {
        #expect(throws: (any Error).self) { try H3.parseResponse(H3.frame(0x01, interim)) }
    }
    @Test func unknownFrameTypesAreStillIgnored() throws {
        let wire = H3.frame(0x01, ok) + H3.frame(0x21, [1, 2, 3]) + H3.frame(0x00, dns)
        #expect([UInt8](try H3.parseResponse(wire)) == dns)
    }
}

@Suite struct H3PeerStreamTests {
    func control(_ frames: [UInt8]) -> [UInt8] { H3.varint(0x00) + frames }
    @Test func aControlStreamMustStartWithSettings() throws {
        var s = H3.PeerStream()
        let events = try s.feed(control(H3.frame(0x04, [])))
        #expect(events == [.settings])
        var bad = H3.PeerStream()
        #expect(throws: H3.PeerStream.Fault.missingSettings) { _ = try bad.feed(control(H3.frame(0x07, [0]))) }
    }
    @Test func dataHeadersAndPushPromiseOnTheControlStreamAreErrors() {
        for t in [0x00, 0x01, 0x05] {
            var s = H3.PeerStream()
            #expect(throws: H3.PeerStream.Fault.frameUnexpected) { _ = try s.feed(control(H3.frame(0x04, []) + H3.frame(t, [1]))) }
        }
    }
    @Test func aSecondSettingsAndRepeatedSettingIdsAreErrors() {
        var s = H3.PeerStream()
        #expect(throws: H3.PeerStream.Fault.frameUnexpected) { _ = try s.feed(control(H3.frame(0x04, []) + H3.frame(0x04, []))) }
        var d = H3.PeerStream()
        #expect(throws: H3.PeerStream.Fault.malformed) { _ = try d.feed(control(H3.frame(0x04, [0x06, 0x01, 0x06, 0x02]))) }
        var r = H3.PeerStream()
        #expect(throws: H3.PeerStream.Fault.malformed) { _ = try r.feed(control(H3.frame(0x04, [0x02, 0x01]))) }   // an HTTP/2 setting id
    }
    @Test func goawayIsReported() throws {
        var s = H3.PeerStream()
        let e = try s.feed(control(H3.frame(0x04, []) + H3.frame(0x07, [0x04])))
        #expect(e == [.settings, .goaway])
    }
    @Test func framesSplitAcrossReadsAreReassembled() throws {
        var s = H3.PeerStream()
        let all = control(H3.frame(0x04, [0x06, 0x40, 0x64]) + H3.frame(0x07, [0x08]))
        var events: [H3.PeerStream.Event] = []
        for byte in all { events += try s.feed([byte]) }
        #expect(events == [.settings, .goaway])
    }
    @Test func closingACriticalStreamIsAConnectionError() throws {
        var c = H3.PeerStream(); _ = try c.feed(control(H3.frame(0x04, [])))
        #expect(throws: H3.PeerStream.Fault.closedCritical) { try c.ended() }
        var q = H3.PeerStream(); _ = try q.feed([0x02, 0x01])
        #expect(throws: H3.PeerStream.Fault.closedCritical) { try q.ended() }
        var other = H3.PeerStream(); _ = try other.feed([0x21, 1, 2])           // an unknown stream type may end freely
        #expect(throws: Never.self) { try other.ended() }
    }
    @Test func aServerPushStreamIsRefused() {
        var s = H3.PeerStream()
        #expect(throws: H3.PeerStream.Fault.pushNotAllowed) { _ = try s.feed([0x01, 0x00]) }
    }
}

@Suite struct DoQResponseReaderTests {
    let id = Data([0xAB, 0xCD])
    func framed(_ q: String) -> Data {
        var m = makeResponse(for: makeQuery(q)); m[m.startIndex] = 0; m[m.startIndex + 1] = 0
        return Data([UInt8(m.count >> 8), UInt8(m.count & 0xff)]) + m
    }
    @Test func aResponseCountsOnlyAtTheFIN() throws {
        var r = DoQClient.ResponseReader(originalID: id)
        let w = framed("a.example.org")
        #expect(try r.receive(w, finished: false) == nil, "complete bytes but no FIN yet: wait")
        let reply = try r.receive(Data(), finished: true)
        #expect(reply != nil && reply![reply!.startIndex] == 0xAB)
    }
    @Test func aSecondResponseOrExtraBytesAfterTheFirstIsAProtocolError() throws {
        var r = DoQClient.ResponseReader(originalID: id)
        _ = try r.receive(framed("a.example.org"), finished: false)
        #expect(throws: DNSProxyError.badResponse) { _ = try r.receive(Data([1]), finished: false) }
    }
    @Test func aStreamThatEndsBeforeACompleteResponseIsAnError() {
        var r = DoQClient.ResponseReader(originalID: id)
        #expect(throws: DNSProxyError.badResponse) { _ = try r.receive(framed("a.example.org").prefix(10), finished: true) }
    }
}

@Suite(.serialized) struct QUICCloseTests {
    @Test func closeDuringAHandshakeDoesNotTryTheNextAddress() async throws {
        let s = QUICSession(alpn: "doq", addresses: ["127.0.0.1", "127.0.0.2", "127.0.0.3"], port: 9, serverName: "quic.fixture.test")
        let t = Task { try await s.connection() }
        try await Task.sleep(for: .milliseconds(150))
        await s.close()
        _ = try? await t.value
        #expect(await s.groupsCreated == 1, "a closed session must not start a handshake to each remaining address")
    }
}
