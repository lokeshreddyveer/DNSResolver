import Darwin
import Foundation
import Testing
@testable import DNSFilterCore

/// Phase 7 Batch 7E: a large file read must not stay alive after the caller is done with it. FileHandle returns its bytes
/// autoreleased; the extension reads the saved policy (about 11 MB) at start on a queue whose pool drained only when the app next
/// connected, so with the app closed the extension sat about 10 MB above its settled size. `BoundedFile` now reads inside a pool of
/// its own. Both tests run inside an outer pool that is not drained until they finish, standing in for that queue.
@Suite(.serialized) struct Phase7ReadHoldTests {
    static let size = 24 << 20

    static func heapInUse() -> Int { var s = malloc_statistics_t(); malloc_zone_statistics(nil, &s); return Int(s.size_in_use) }

    static func withFile(_ body: (URL) throws -> Void) throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("read-hold-\(UUID().uuidString).bin")
        try Data(repeating: 0x5A, count: size).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        try body(url)
    }

    @Test func aPlainFileHandleReadIsHeldUntilThePoolDrains() throws {
        try Self.withFile { url in
            var held = 0
            autoreleasepool {
                let before = Self.heapInUse()
                do {
                    let h = try? FileHandle(forReadingFrom: url)
                    let n = (try? h?.read(upToCount: Self.size + 1))??.count
                    try? h?.close()
                    #expect(n == Self.size)
                }
                held = Self.heapInUse() - before
            }
            // The control: without a pool of its own the bytes outlive the read, so the measurement below can see a hold.
            #expect(held >= Self.size * 3 / 4, "held \(held) bytes")
        }
    }

    @Test func boundedReadsLeaveNothingForThePool() throws {
        try Self.withFile { url in
            var held = 0
            autoreleasepool {
                let before = Self.heapInUse()
                for _ in 0..<3 {
                    #expect(BoundedFile.read(url, limit: Self.size)?.count == Self.size)
                    if case .data(let d) = BoundedFile.readOutcome(url, limit: Self.size) { #expect(d.count == Self.size) } else { Issue.record("not read") }
                }
                held = Self.heapInUse() - before
            }
            // Six reads held until the pool drained would be 144 MB; the bound is half of one read, leaving room for other tests running at the same time.
            #expect(held < Self.size / 2, "held \(held) bytes after six reads")
        }
    }
}
