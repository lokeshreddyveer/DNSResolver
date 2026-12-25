import DNSFilterCore
import Foundation

/// The end shown for each exception in the list, and whether it is the end the DNS proxy enforces.
///
/// The DNS proxy decides when an exception ends; the list only shows it. Its status report (`ExceptionTermsReport`) gives the ends it
/// enforces, and those are shown whenever the report covers an exception. Without one:
/// - an exception made in this boot is shown by the continuous clock's count, which is exactly what the DNS proxy keeps;
/// - one made before the Mac restarted is shown by the wall clock, which is only an estimate: after the restart the DNS proxy takes
///   its time left from the latest clock time it had seen, and ends it at once when its saved end times could not be read. Until the
///   report covers it, the list says so (Phase 7 Batch 7G).
public enum ExceptionEnds {
    public struct Shown: Equatable, Sendable {
        /// nil: ended or not in force; `.distantFuture`: until removed.
        public var end: Date?
        /// False while the end is the app's estimate for an exception made before the Mac restarted.
        public var confirmed: Bool
        public init(end: Date?, confirmed: Bool) { self.end = end; self.confirmed = confirmed }
    }

    public static func shown(_ list: [DomainException], terms: ExceptionTermsReport?, at reading: ExceptionClock) -> [String: Shown] {
        var out: [String: Shown] = [:]
        out.reserveCapacity(list.count)
        for x in list where out[x.id] == nil {
            guard let e = x.expiry else { out[x.id] = Shown(end: .distantFuture, confirmed: true); continue }
            if let enforced = terms?.end(of: x.id, at: reading) { out[x.id] = Shown(end: enforced, confirmed: true); continue }
            let thisBoot = e.bootSession != nil && e.bootSession == reading.bootSession
            out[x.id] = Shown(end: x.shownEnd(at: reading), confirmed: thisBoot)
        }
        return out
    }
}
