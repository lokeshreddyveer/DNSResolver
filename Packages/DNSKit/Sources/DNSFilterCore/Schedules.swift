import Foundation

/// Phase 2, batch E: weekly schedules for named rule groups and lists.
///
/// A schedule never recompiles anything. Each rule group and each scheduled list is compiled once into its own segment of the
/// policy; the runtime settings say when each segment applies (`SegmentActivation`), and `SegmentClock` works out in the extension
/// which segments apply now. Local wall-clock time is used, so a window means the same hours after a time-zone or daylight-saving
/// change.

/// One weekly window in local time. `days` are the Calendar weekdays (1 Sunday … 7 Saturday) on which the window starts; `start`
/// and `end` are minutes after local midnight. `end > start`: the window ends the same day. `end < start`: it runs past midnight
/// and ends on the next day. A whole day is `0`–`1440`; `end == start` is not a window.
public struct ScheduleWindow: Codable, Hashable, Sendable {
    public var days: Set<Int>
    public var start: Int
    public var end: Int
    public init(days: Set<Int>, start: Int, end: Int) { self.days = days; self.start = start; self.end = end }
    public var isValid: Bool {
        !days.isEmpty && days.allSatisfy { (1...7).contains($0) } && (0..<1440).contains(start) && (1...1440).contains(end) && end != start
    }
    public var overnight: Bool { end < start }
}

/// A named weekly schedule the owner can apply to rule groups and lists.
public struct WeeklySchedule: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var windows: [ScheduleWindow]
    public init(id: String = UUID().uuidString, name: String, windows: [ScheduleWindow]) { self.id = id; self.name = name; self.windows = windows }
    public static let maxWindows = 14
    public var isValid: Bool { !windows.isEmpty && windows.count <= Self.maxWindows && windows.allSatisfy(\.isValid) }
}

/// When one segment of the policy applies. A segment with no activation does not apply.
public enum SegmentActivation: Codable, Hashable, Sendable {
    case on
    case until(date: Date)
    case windows(list: [ScheduleWindow])
}

public enum ScheduleMath {
    /// True when one of `windows` covers `date` in `calendar`'s time zone.
    public static func isActive(_ windows: [ScheduleWindow], at date: Date, calendar: Calendar) -> Bool {
        let c = calendar.dateComponents([.weekday, .hour, .minute], from: date)
        guard let wd = c.weekday, let h = c.hour, let m = c.minute else { return false }
        let minute = h * 60 + m
        let yesterday = wd == 1 ? 7 : wd - 1
        return windows.contains { w in
            guard w.isValid else { return false }
            if w.end > w.start { return w.days.contains(wd) && minute >= w.start && minute < w.end }
            return (w.days.contains(wd) && minute >= w.start) || (w.days.contains(yesterday) && minute < w.end)
        }
    }

    /// The first moment after `date` at which `isActive` may change: the next start or end of a window in local time. Both
    /// occurrences of a wall time repeated when the clocks go back are candidates, and a wall time skipped when they go forward
    /// becomes the next one that exists. nil when there is no valid window.
    public static func nextChange(_ windows: [ScheduleWindow], after date: Date, calendar: Calendar) -> Date? {
        var best: Date?
        let today = calendar.startOfDay(for: date)
        for offset in -1...8 {
            guard let day = calendar.date(byAdding: .day, value: offset, to: today) else { continue }
            let wd = calendar.component(.weekday, from: day)
            for w in windows where w.isValid && w.days.contains(wd) {
                for (minute, shift) in [(w.start, 0), (w.end, w.overnight ? 1 : 0)] {
                    guard let base = calendar.date(byAdding: .day, value: shift, to: day) else { continue }
                    for t in wallTimes(minute, on: base, calendar) where t > date {
                        if best.map({ t < $0 }) ?? true { best = t }
                    }
                }
            }
        }
        return best
    }

    /// The moments at which local time on `day` reads `minute` (one, or two in a repeated hour).
    static func wallTimes(_ minute: Int, on day: Date, _ cal: Calendar) -> [Date] {
        let midnight = cal.startOfDay(for: day)
        if minute >= 1440 { return cal.date(byAdding: .day, value: 1, to: midnight).map { [$0] } ?? [] }
        let h = minute / 60, m = minute % 60
        let first = cal.date(bySettingHour: h, minute: m, second: 0, of: midnight, matchingPolicy: .nextTime, repeatedTimePolicy: .first, direction: .forward)
        let last = cal.date(bySettingHour: h, minute: m, second: 0, of: midnight, matchingPolicy: .nextTime, repeatedTimePolicy: .last, direction: .forward)
        return Array(Set([first, last].compactMap { $0 }))
    }
}

/// Which segments of a policy apply now. Built once per policy or settings change; asked by every query that has segments to
/// consider. The answer is cached until the next moment it can change, so a query normally costs one lock and one comparison.
/// It is worked out again when:
/// - wall time reaches the next window start or end, an "until" time, or a daylight-saving change (this also covers waking from sleep);
/// - wall time moved back by 2 s or more (the clock was set back);
/// - the system time zone changed (looked at no more than once a minute, and only while queries arrive).
/// No timer runs and nothing polls: a Mac with no DNS traffic does no work for schedules.
public final class SegmentClock: @unchecked Sendable {
    private let entries: [(index: Int, activation: SegmentActivation)]
    private let zoneProvider: @Sendable () -> TimeZone
    private let lock = NSLock()
    private var current = ActiveSegments()
    private var validUntil = Date.distantPast
    private var computedAt = Date.distantPast
    private var zone: TimeZone
    private var zoneCheckedAt = Date.distantPast
    private var recomputations = 0
    /// Times the active set was worked out (for tests and diagnostics).
    public var recomputationCount: Int { lock.withLock { recomputations } }

    /// `ids`: the policy's segments in order; `activation`: by segment id. Segments without an activation never apply.
    public init(ids: [String], activation: [String: SegmentActivation], zone: @escaping @Sendable () -> TimeZone = SegmentClock.systemZone) {
        entries = ids.enumerated().compactMap { i, id in activation[id].map { (i, $0) } }
        zoneProvider = zone
        self.zone = entries.isEmpty ? TimeZone(secondsFromGMT: 0)! : zone()
    }

    public static let none = SegmentClock(ids: [], activation: [:])
    /// True when no segment can ever apply under these settings.
    public var isInert: Bool { entries.isEmpty }

    /// The system time zone as it is now (Foundation caches it per process; the cache is dropped first).
    @Sendable public static func systemZone() -> TimeZone {
        NSTimeZone.resetSystemTimeZone()
        return TimeZone.current
    }

    /// Indexes of the segments that apply at `now`, in policy order.
    public func active(at now: Date) -> ActiveSegments {
        if entries.isEmpty { return [] }
        lock.lock(); defer { lock.unlock() }
        var stale = now >= validUntil || now < computedAt.addingTimeInterval(-2)
        if now.timeIntervalSince(zoneCheckedAt) >= 60 || now < zoneCheckedAt {
            zoneCheckedAt = now
            let z = zoneProvider()
            if z.identifier != zone.identifier { zone = z; stale = true }
        }
        if stale { recompute(now) }
        return current
    }

    private func recompute(_ now: Date) {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = zone
        var next = now.addingTimeInterval(86_400)          // at least once a day, whatever the windows say
        // P2-A04: a daylight-saving change moves wall time without passing a window's start or end (when the clocks go back, 01:59
        // is followed by 01:00, which may be outside a window that 01:59 was in), so the time zone's next transition also ends the
        // cached answer. One date per recomputation; nothing polls.
        if let t = zone.nextDaylightSavingTimeTransition(after: now) { next = min(next, t) }
        current = ActiveSegments(entries.compactMap { e in
            switch e.activation {
            case .on: return e.index
            case .until(let d):
                guard d > now else { return nil }
                next = min(next, d); return e.index
            case .windows(let w):
                if let n = ScheduleMath.nextChange(w, after: now, calendar: cal) { next = min(next, n) }
                return ScheduleMath.isActive(w, at: now, calendar: cal) ? e.index : nil
            }
        })
        validUntil = next; computedAt = now; recomputations += 1
    }
}

/// One named group of the owner's own rules. The rules use the same syntax as "Your rules"; `state` says when they apply.
public struct RuleGroup: Codable, Hashable, Sendable, Identifiable {
    public enum State: Codable, Hashable, Sendable {
        case off
        case on
        /// On until a moment, then off (a temporary group, such as "allow these sites for an hour").
        case until(date: Date)
        /// On during a weekly schedule (by `WeeklySchedule.id`).
        case scheduled(id: String)
    }
    public var id: String
    public var name: String
    public var rules: String
    public var state: State
    public init(id: String = UUID().uuidString, name: String, rules: String = "", state: State = .off) {
        self.id = id; self.name = name; self.rules = rules; self.state = state
    }
    public static let maxGroups = 32
    public static let maxNameLength = 60
}
