import DNSCore
import Foundation

/// Applied-state record in UserDefaults. Holds only the profile id and endpoint (no query history).
public final class UserDefaultsAppliedStateStore: AppliedStateStore, @unchecked Sendable {
    private let defaults: UserDefaults
    private let key = "applied.record.v1"
    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    public func load() -> AppliedRecord? {
        guard let data = defaults.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(AppliedRecord.self, from: data)
    }

    public func save(_ record: AppliedRecord?) {
        if let record, let data = try? JSONEncoder().encode(record) {
            defaults.set(data, forKey: key)
        } else {
            defaults.removeObject(forKey: key)
        }
    }
}

public enum ProfileArchiveError: Error, Equatable, LocalizedError, Sendable {
    case tooLarge
    case unsupportedVersion(Int)
    case malformed
    case tooManyProfiles
    case invalidProfile(name: String, reason: String)

    public var errorDescription: String? {
        switch self {
        case .tooLarge: "The file is too large to be a profile export."
        case .unsupportedVersion(let v): "This export uses an unsupported format version (\(v))."
        case .malformed: "The file is not a valid profile export."
        case .tooManyProfiles: "The file contains too many profiles."
        case .invalidProfile(let n, let r): "Profile “\(n)” is invalid: \(r)"
        }
    }
}

/// Versioned import/export format. Import validates every field and never fetches anything.
public enum ProfileArchive {
    public static let currentVersion = 1
    public static let maxBytes = 256 * 1024
    public static let maxProfiles = 200

    struct Envelope: Codable { var version: Int; var profiles: [DNSProfile] }

    public static func export(_ profiles: [DNSProfile]) throws -> Data {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try enc.encode(Envelope(version: currentVersion, profiles: profiles))
    }

    public static func importProfiles(from data: Data) throws -> [DNSProfile] {
        guard data.count <= maxBytes else { throw ProfileArchiveError.tooLarge }
        struct Probe: Decodable { var version: Int }
        guard let probe = try? JSONDecoder().decode(Probe.self, from: data) else { throw ProfileArchiveError.malformed }
        guard probe.version == currentVersion else { throw ProfileArchiveError.unsupportedVersion(probe.version) }
        guard let env = try? JSONDecoder().decode(Envelope.self, from: data) else { throw ProfileArchiveError.malformed }
        guard env.profiles.count <= maxProfiles else { throw ProfileArchiveError.tooManyProfiles }
        return try env.profiles.map { p in
            do {
                var v = try DNSValidator.validate(p)
                v.id = UUID().uuidString   // never trust imported ids
                v.providerID = nil
                return v
            } catch {
                throw ProfileArchiveError.invalidProfile(name: String(p.name.prefix(40)), reason: error.localizedDescription)
            }
        }
    }
}

/// Custom profiles and the user's selection. Small Codable values in UserDefaults.
public final class ProfileStore: @unchecked Sendable {
    private let defaults: UserDefaults
    private let key = "profiles.custom"

    struct Stored: Codable { var version: Int; var profiles: [DNSProfile] }
    /// Decodes each profile on its own, so one entry this build cannot read never hides the others.
    private struct Lossy: Decodable {
        var profiles: [DNSProfile]
        enum K: String, CodingKey { case profiles }
        struct Slot: Decodable { let value: DNSProfile?; init(from d: Decoder) throws { value = try? DNSProfile(from: d) } }
        init(from d: Decoder) throws {
            profiles = try d.container(keyedBy: K.self).decode([Slot].self, forKey: .profiles).compactMap(\.value)
        }
    }

    public init(defaults: UserDefaults = .standard) { self.defaults = defaults }

    public func load() -> [DNSProfile] {
        guard let data = defaults.data(forKey: key) else { return [] }
        let dec = JSONDecoder()
        if let s = try? dec.decode(Stored.self, from: data) { return s.profiles }
        if let s = try? dec.decode(Lossy.self, from: data) {
            defaults.set(data, forKey: key + ".unreadable-backup")   // keep the original before the next save rewrites it
            return s.profiles
        }
        // Version 0 stored a bare array; migrate it.
        if let legacy = try? dec.decode([DNSProfile].self, from: data) {
            save(legacy)
            return legacy
        }
        defaults.set(data, forKey: key + ".unreadable-backup")      // nothing could be read: keep the bytes before a save replaces them
        return []
    }

    public func save(_ profiles: [DNSProfile]) {
        guard let data = try? JSONEncoder().encode(Stored(version: 1, profiles: profiles)) else { return }
        defaults.set(data, forKey: key)
    }
}
