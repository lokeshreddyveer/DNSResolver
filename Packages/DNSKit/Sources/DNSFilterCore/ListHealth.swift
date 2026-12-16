import Foundation

/// Phase 2 (batch D): the health of one list as the Lists screen shows it, from facts the app already holds. One status line (what
/// the list is and when it was checked) and, when something needs attention, one problem line.
public enum ListHealth {
    public enum State: String, Sendable, Equatable {
        /// Turned off: not part of the filter.
        case off
        /// No saved copy yet.
        case notDownloaded
        /// A saved copy exists but could not be read: the filter in use was kept.
        case damaged
        /// The last update failed; the saved copy is still used.
        case usingSavedCopy
        /// The last download was held back (it lost most of its entries); the saved copy is still used.
        case held
        /// Saved and current; the policy in force holds this copy, or that is not known.
        case ok
        /// The saved copy is newer than the one in the policy in force (it is applied with the next publication).
        case waiting
    }

    public struct Facts: Sendable {
        public var on: Bool
        /// Rules the last build read from the saved copy.
        public var rules: Int
        /// The saved copy's date (nil: there is none).
        public var savedAt: Date?
        /// The last build could read the saved copy.
        public var readable: Bool
        /// This list's update record, only if it belongs to the list's current address.
        public var record: ListRecord?
        /// SHA-256 (hex) of the saved bytes the last build compiled.
        public var savedDigest: String?
        /// What the extension holds for this list: nil when that is not known (the proxy is not running, or the record predates Phase 2);
        /// `.some(nil)` when the policy in force has no copy of it; otherwise the digest of the copy it holds.
        public var appliedDigest: String??
        /// Of this list, the entries no other list in use covers (when measured).
        public var unique: Int?
        public init(on: Bool, rules: Int = 0, savedAt: Date? = nil, readable: Bool = true, record: ListRecord? = nil, savedDigest: String? = nil,
                    appliedDigest: String?? = nil, unique: Int? = nil) {
            self.on = on; self.rules = rules; self.savedAt = savedAt; self.readable = readable; self.record = record; self.savedDigest = savedDigest
            self.appliedDigest = appliedDigest; self.unique = unique
        }
    }

    public struct Summary: Sendable, Equatable {
        public var state: State
        public var status: String
        public var problem: String?
    }

    static func ago(_ d: Date, _ now: Date) -> String { d.formatted(.relative(presentation: .named, unitsStyle: .wide)) }

    public static func summarize(_ f: Facts, now: Date = Date()) -> Summary {
        guard f.on else { return Summary(state: .off, status: "Off · not part of the filter", problem: nil) }
        let r = f.record
        guard let saved = f.savedAt else {
            let tried = r?.lastAttempt.map { " · tried \(ago($0, now))" } ?? ""
            return Summary(state: .notDownloaded, status: "Not downloaded yet" + tried, problem: r?.outcome == .failedNoCopy ? (r?.error ?? "The download failed.") : nil)
        }
        if !f.readable {
            return Summary(state: .damaged, status: "Saved copy from \(ago(saved, now))",
                           problem: "The saved copy could not be read, so the filter in use was kept. Update the list to download it again.")
        }
        var parts = ["\(f.rules.formatted()) rules"]
        let checked = r?.lastSuccess ?? saved
        parts.append("checked \(ago(checked, now))")
        if let changed = r?.lastChange, checked.timeIntervalSince(changed) > 60 { parts.append("changed \(ago(changed, now))") }
        var state = State.ok
        var problem: String? = nil
        if let r, let attempt = r.lastAttempt, attempt.timeIntervalSince(r.lastSuccess ?? .distantPast) > 1 {
            switch r.outcome {
            case .failedUsingCopy, .failedNoCopy:
                state = .usingSavedCopy
                parts.append("last try \(ago(attempt, now)) failed")
                problem = (r.error ?? "The update failed.") + " The copy saved \(ago(saved, now)) is still used."
            case .held:
                state = .held
                parts.append("update held back")
            default: break
            }
        }
        if state == .ok, let applied = f.appliedDigest {
            if applied == nil || applied != f.savedDigest {
                state = .waiting
                parts.append("not in use yet")
            } else {
                parts.append("in use")
            }
        }
        if let u = f.unique { parts.append("\(u.formatted()) only in this list") }
        return Summary(state: state, status: parts.joined(separator: " · "), problem: problem)
    }
}
