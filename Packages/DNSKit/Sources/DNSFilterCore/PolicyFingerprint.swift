import CryptoKit
import DNSCore
import Foundation

/// R4 (2026-12-13): an unchanged effective policy is not compiled or sent again.
///
/// The fingerprint covers everything the compiled filter is made of: the compiler and blob schema, the limits that decide what is
/// admitted, the enabled lists in precedence order (id and address), the exact bytes of each list's saved copy (or its absence), and
/// the owner's own rules. Settings that are not compiled into the filter (`FilterSettings.Runtime`) are compared separately, because
/// they travel without the filter.
///
/// Unchanged downloaded content is not the same as an applied policy: a record of the applied policy is written only after the
/// extension acknowledged a full publication of it, it is removed before any other full publication is sent, and it is reused only
/// while the extension reports a policy version at or after that publication and no later than any version this app has issued.
public enum PolicyFingerprint {
    /// Raise when the compiler, the parser or the blob format changes what the same input compiles to.
    /// v2 (Phase 1): patterns, address rules, record rewrites, blob 5. v3 (Phase 2, batch C): covered exact and subdomain entries are
    /// left out, so the same lists compile to a smaller filter. v4 (Phase 2 stabilization): a `$badfilter` of the main filter also
    /// applies in segments (P2-A03), and the main filter and segments share one pattern budget (P2-A07).
    public static let schema = "dnsresolver.policy.v4"

    /// Accumulates the fingerprint in a fixed order. Every field is length-prefixed so no two different inputs hash the same bytes.
    public struct Builder {
        private var h = SHA256()
        public init(userRules: String) {
            field(Self.schemaHeader)
            field(Array(userRules.utf8))
        }
        static var schemaHeader: [UInt8] {
            Array("\(PolicyFingerprint.schema)|blob\(FilterBlob.version)|rules\(FilterAssembler.maxTotalRules)|bytes\(FilterAssembler.maxTotalBytes)|user\(FilterAssembler.maxUserRuleBytes)".utf8)
        }
        private mutating func field(_ b: [UInt8]) {
            var n = UInt64(b.count).bigEndian
            withUnsafeBytes(of: &n) { h.update(bufferPointer: $0) }
            h.update(data: b)
        }
        /// One enabled list, in precedence order, with the SHA-256 of its saved bytes (nil: no readable saved copy).
        public mutating func add(source: FilterListSource, contentDigest: [UInt8]?) {
            field(Array(source.id.utf8)); field(Array(source.url.utf8))
            field(contentDigest.map { [1] + $0 } ?? [0])
        }
        /// Batch E: one segment (a rule group or a scheduled list), after every list. Added only for a policy that has segments, so
        /// the fingerprint of every other policy is unchanged.
        public mutating func add(segment: FilterAssembler.SegmentInput) {
            field(Array("segment".utf8)); field(Array(segment.id.utf8))
            field(Array(segment.listIDs.joined(separator: "\n").utf8)); field(Array(segment.rules.utf8))
        }
        public func finalize() -> String { h.finalize().map { String(format: "%02x", $0) }.joined() }
    }

    public static func digest(_ d: Data) -> [UInt8] { Array(SHA256.hash(data: d)) }
    /// SHA-256 (lowercase hex) of an encoded filter blob: the identity of the exact filter the app published and the extension holds.
    public static func blobDigest(_ blob: Data) -> String { SHA256.hash(data: blob).map { String(format: "%02x", $0) }.joined() }

    /// SHA-256 of a file read in 1 MiB chunks, never holding the file in memory. nil when it cannot be read or holds more than `limit`.
    public static func streamedDigest(_ url: URL, limit: Int) -> [UInt8]? {
        guard let fh = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? fh.close() }
        var h = SHA256(), total = 0
        while true {
            let chunk: Data
            do { chunk = try autoreleasepool { try fh.read(upToCount: 1 << 20) ?? Data() } } catch { return nil }
            if chunk.isEmpty { break }
            total += chunk.count
            if total > limit { return nil }
            h.update(data: chunk)
        }
        return Array(h.finalize())
    }

    /// The fingerprint of what is saved on disk now, for deciding whether a compile can be skipped. nil (never reuse) when a list
    /// cannot be read in full within its bound.
    public static func ofSavedLists(_ sources: [FilterListSource], userRules: String, segments: [FilterAssembler.SegmentInput] = [], directory: URL,
                                    limit: Int = ListFetcher.sizeLimit) -> String? {
        ofSavedListsWithDigests(sources, userRules: userRules, segments: segments, directory: directory, limit: limit)?.fingerprint
    }

    /// The same, with the SHA-256 of each saved copy it hashed (by list id; a list without a copy is absent).
    public static func ofSavedListsWithDigests(_ sources: [FilterListSource], userRules: String, segments: [FilterAssembler.SegmentInput] = [], directory: URL,
                                               limit: Int = ListFetcher.sizeLimit) -> (fingerprint: String, digests: [String: [UInt8]])? {
        var b = Builder(userRules: userRules)
        var digests: [String: [UInt8]] = [:]
        for s in sources {
            let file = directory.appendingPathComponent("\(s.id).txt")
            if FileManager.default.fileExists(atPath: file.path) {
                guard let d = streamedDigest(file, limit: limit) else { return nil }
                b.add(source: s, contentDigest: d); digests[s.id] = d
            } else {
                b.add(source: s, contentDigest: nil)
            }
        }
        for seg in segments { b.add(segment: seg) }
        return (b.finalize(), digests)
    }
}

/// The policy the extension acknowledged most recently as a full publication from this app: what it was built from and what it held.
public struct AppliedPolicyRecord: Codable, Equatable, Sendable {
    public var fingerprint: String
    /// The version of the full publication that carried this filter.
    public var filterVersion: UInt64
    public var rules: Int
    public var rulesPerList: [String: Int]
    public var unsupported: Int
    /// The settings last acknowledged together with or after this filter.
    public var runtime: FilterSettings.Runtime
    /// `PolicyFingerprint.blobDigest` of the exact blob that publication carried (nil in a record from an older build, which is then
    /// never reused). A45-03.
    public var filterDigest: String?
    public init(fingerprint: String, filterVersion: UInt64, rules: Int, rulesPerList: [String: Int], unsupported: Int, runtime: FilterSettings.Runtime,
                filterDigest: String?) {
        self.fingerprint = fingerprint; self.filterVersion = filterVersion; self.rules = rules; self.rulesPerList = rulesPerList
        self.unsupported = unsupported; self.runtime = runtime; self.filterDigest = filterDigest
    }

    static let fileName = "applied-policy.json"
    public static func load(from dir: URL) -> AppliedPolicyRecord? {
        guard let d = BoundedFile.read(dir.appendingPathComponent(fileName), limit: 1_000_000) else { return nil }
        return try? JSONDecoder().decode(AppliedPolicyRecord.self, from: d)
    }
    public func save(to dir: URL) throws { try PrivateFiles.write(JSONEncoder().encode(self), to: dir.appendingPathComponent(Self.fileName)) }
    /// Removed before any full publication is sent: if that one is applied but its acknowledgement is lost, no stale record survives.
    public static func clear(in dir: URL) { try? FileManager.default.removeItem(at: dir.appendingPathComponent(fileName)) }

    /// Phase 7 Batch 7D: whether publishing `runtime` would change the settings the extension acknowledged last. Settings that name no
    /// routes (`routing` nil: this launch has not compared routes with the extension yet) keep the routes in force there, so the
    /// routes alone are no difference; anything else that differs is.
    public func settingsDiffer(from runtime: FilterSettings.Runtime) -> Bool {
        guard runtime.routing == nil else { return runtime != self.runtime }
        var held = self.runtime
        held.routing = nil
        return held != runtime
    }

    /// True only when the saved lists still compile to exactly this filter AND the extension provably still holds it: it reports a
    /// version at or after this filter's publication and not past anything this app has issued (a reinstalled or reset extension
    /// reports nil, 0 or an older version; an unknown newer one is not ours to vouch for), and it reports filtering with exactly
    /// this filter's number of rules (a version alone is not enough: a damaged saved policy could leave a version without its filter).
    /// A45-03: and it reports holding exactly this filter's blob (its digest), so a different filter with the same rule count is
    /// never mistaken for it; an extension that does not report a digest is never vouched for.
    public func stillApplied(fingerprint now: String?, extensionVersion: UInt64?, extensionRules: Int?, extensionDigest: String?, lastIssued: UInt64) -> Bool {
        guard let now, now == fingerprint, let v = extensionVersion, filterVersion > 0, extensionRules == rules,
              let filterDigest, extensionDigest == filterDigest else { return false }
        return v >= filterVersion && v <= lastIssued
    }
}

/// Saved list copies.
public enum SavedList {
    /// Replaces the saved copy atomically only when `bytes` differ from it. Identical content is not written again; only its
    /// modification date is set to now, because that date is when the list was last confirmed current (it decides staleness).
    /// Returns true when the content was written.
    @discardableResult
    public static func store(_ bytes: Data, at url: URL, limit: Int) throws -> Bool {
        if case .data(let current) = BoundedFile.readOutcome(url, limit: limit), current == bytes {
            try? FileManager.default.setAttributes([.modificationDate: Date()], ofItemAtPath: url.path)
            return false
        }
        try PrivateFiles.write(bytes, to: url)
        return true
    }
}
