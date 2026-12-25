import Foundation

/// The Public Suffix List (https://publicsuffix.org), bundled as a pinned copy (owner decision D8): the names under which anyone can
/// register their own domain, such as `com`, `co.uk` or `github.io`. Used to refuse an exception that would cover a whole public
/// suffix (every independent site under it): by the app when one is added or loaded, and by the DNS proxy extension when exceptions are
/// committed or restored (`BroadDomainCheck`). Never per DNS query, never for a route, never downloaded or updated at run time
/// (`Scripts/update-public-suffix-list.sh`, at release time). It is read and parsed only for a check, and released after it.
///
/// The data is the official list, unchanged except for removed comments (its licence header, section markers and a provenance line
/// are kept), compressed with LZFSE. It is licensed under the Mozilla Public License 2.0; see THIRD-PARTY-NOTICES.md.
public final class PublicSuffixList: Sendable {
    public enum Section: String, Sendable { case icann, privateDomains }
    /// What the list says about one name.
    public struct Suffix: Sendable, Equatable {
        /// The public suffix of the name (canonical, A-labels).
        public let suffix: String
        /// The rule's section; nil when no rule matched and the default rule (`*`, the top-level label) applied.
        public let section: Section?
    }

    private let rules: [String: Section]
    private let wildcards: [String: Section]        // `*.ck` is stored as `ck`
    private let exceptions: Set<String>              // `!www.ck` is stored as `www.ck`
    public var ruleCount: Int { rules.count + wildcards.count + exceptions.count }

    /// The bundled list, read and parsed now (about 12 ms and 2 MB while it is held). Callers keep it only for one check and drop it;
    /// nothing holds it between checks. nil if the resource is missing or unreadable: callers then refuse what they cannot check.
    public static func load() -> PublicSuffixList? { bundledText().flatMap(PublicSuffixList.init(text:)) }
    /// The bundled file, decompressed.
    static func bundledText() -> String? {
        guard let url = resource("public_suffix_list.dat", "lzfse"), let packed = BoundedFile.read(url, limit: 1 << 20),
              let text = try? (packed as NSData).decompressed(using: .lzfse) as Data else { return nil }
        return String(decoding: text, as: UTF8.self)
    }

    /// The Mozilla Public License 2.0 text shipped with the list (shown from Help → Acknowledgements).
    public static var licenceURL: URL? { resource("PublicSuffixList-MPL-2.0", "txt") }

    /// The resource bundle SwiftPM makes for this target, wherever the product that links it keeps it: the app's or the system
    /// extension's Resources, next to the executable, or next to the test bundle. Never `Bundle.module`, which stops the process
    /// when its bundle is missing; here a missing bundle is only a list that cannot be checked.
    static func resource(_ name: String, _ ext: String) -> URL? {
        let bundleName = "DNSKit_DNSFilterCore.bundle"
        let code = Bundle(for: PublicSuffixList.self)
        let places = [Bundle.main.resourceURL, Bundle.main.bundleURL, code.resourceURL, code.bundleURL, code.bundleURL.deletingLastPathComponent(),
                      Bundle.main.executableURL?.deletingLastPathComponent()]
        for place in places.compactMap({ $0 }) {
            if let b = Bundle(url: place.appendingPathComponent(bundleName)), let url = b.url(forResource: name, withExtension: ext) { return url }
        }
        return nil
    }

    /// Parses the list's text format: one rule per line, `//` comments, the ICANN and PRIVATE sections marked by comments.
    public init?(text: String) {
        var rules: [String: Section] = [:], wildcards: [String: Section] = [:], exceptions = Set<String>()
        var section: Section? = nil
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("//") {
                if line.contains("===BEGIN ICANN DOMAINS===") { section = .icann }
                else if line.contains("===BEGIN PRIVATE DOMAINS===") { section = .privateDomains }
                else if line.contains("===END ICANN DOMAINS===") || line.contains("===END PRIVATE DOMAINS===") { section = nil }
                continue
            }
            // A rule is the first whitespace-free part of the line; anything outside a section is not a rule.
            guard let section, let token = line.split(whereSeparator: \.isWhitespace).first.map(String.init), !token.isEmpty else { continue }
            if token.hasPrefix("!") {
                if let n = Self.canonical(String(token.dropFirst())) { exceptions.insert(n) }
            } else if token.hasPrefix("*.") {
                if let n = Self.canonical(String(token.dropFirst(2))) { wildcards[n] = section }
            } else if !token.contains("*"), let n = Self.canonical(token) {
                rules[n] = section
            }
        }
        guard !rules.isEmpty else { return nil }
        self.rules = rules; self.wildcards = wildcards; self.exceptions = exceptions
    }

    /// The public suffix of `name` (the list's algorithm: an exception rule wins, then the rule with the most labels, wildcards
    /// included, else the top-level label). nil when `name` is not a domain name.
    public func suffix(of name: String) -> Suffix? {
        guard let n = Self.canonical(name) else { return nil }
        let labels = n.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard !labels.contains(where: \.isEmpty) else { return nil }
        // Walk from the longest candidate to the shortest; the first match is the longest one.
        for i in labels.indices {
            let candidate = labels[i...].joined(separator: ".")
            if exceptions.contains(candidate) {
                // An exception rule's public suffix is the rule without its leftmost label.
                let s = labels[(i + 1)...].joined(separator: ".")
                // Its section is the one of the wildcard it is an exception to (`!www.ck` to `*.ck`).
                return Suffix(suffix: s, section: wildcards[s] ?? rules[s] ?? .icann)
            }
            if let section = rules[candidate] { return Suffix(suffix: candidate, section: section) }
            if i + 1 < labels.count, let section = wildcards[labels[(i + 1)...].joined(separator: ".")] {
                // `*.ck` matches `anything.ck`; an exception below it (`!www.ck`) was found first, because it is longer.
                return Suffix(suffix: candidate, section: section)
            }
        }
        return Suffix(suffix: labels.last!, section: nil)
    }

    /// True when `name` itself is a public suffix (listed, matched by a wildcard, or a top-level label).
    public func isPublicSuffix(_ name: String) -> Bool {
        guard let n = Self.canonical(name), let s = suffix(of: n) else { return false }
        return s.suffix == n
    }

    /// Canonical form of a rule or a name: lower case, A-labels, no trailing dot.
    static func canonical(_ s: String) -> String? { DomainHash.normalize(s).map { String(decoding: $0, as: UTF8.self) } }
}

/// Batch B and D8: whether an exception is too broad to accept. Routes are not checked: a public route for a whole suffix (all of
/// `cn` to a regional resolver) is a legitimate choice, and a private network's names are the owner's own, whatever the list says.
///
/// Exact names (owner review, revision 3): an exact exception for a name on the list's private section (`github.io`, a site of its
/// own) is allowed; one for an ICANN suffix or a top-level label (`co.uk`, `com`) is refused, because no site lives at such a name and
/// an exception there could only affect the registry's own records.
public enum BroadDomainCheck {
    /// Why `domain` with `match` is too broad, or nil when it is not. `list` nil (the bundled list could not be read): refused, because
    /// it cannot be checked.
    public static func issue(domain: String, match: DomainRoute.Match, list: PublicSuffixList?) -> String? {
        guard let list else { return "\(domain) could not be checked against the public suffix list, so no exception can be added for it." }
        guard let n = PublicSuffixList.canonical(domain), let s = list.suffix(of: n), s.suffix == n else { return nil }
        switch (match, s.section) {
        case (.exact, .privateDomains?):
            return nil
        case (.exact, _):
            return "\(domain) is a public suffix, not a site: an exception for that name is not allowed. Add the site’s own domain."
        case (_, .privateDomains?):
            return "\(domain) is shared by many independent sites (it is on the public suffix list), so it cannot be covered as a whole. Add the site’s own domain, or an exact name."
        default:
            return "\(domain) is a public suffix: anyone can register a domain under it, so it cannot be covered as a whole. Add the site’s own domain."
        }
    }

    /// The same, with the bundled list: loaded only when some answer is not already known, and released at once. Answers are kept
    /// (at most `memoLimit`; the list is fixed for the life of the build), so repeated commits of the same exceptions never re-read it.
    public static func issue(domain: String, match: DomainRoute.Match) -> String? { issues([(domain, match)])[0] }
    public static func issues(_ items: [(domain: String, match: DomainRoute.Match)]) -> [String?] {
        func key(_ i: (domain: String, match: DomainRoute.Match)) -> String { "\(i.match.rawValue)|\(i.domain)" }
        var out = memoLock.withLock { items.map { memo[key($0)] } }
        guard out.contains(where: { $0 == nil }) else { return out.map { $0! } }
        let list = PublicSuffixList.load()
        var learned: [String: String?] = [:]
        for (k, i) in items.enumerated() where out[k] == nil {
            let answer = issue(domain: i.domain, match: i.match, list: list)
            out[k] = .some(answer)
            if list != nil { learned[key(i)] = .some(answer) }       // an unreadable list is tried again next time
        }
        memoLock.withLock {
            if memo.count + learned.count > memoLimit { memo.removeAll(keepingCapacity: false) }
            memo.merge(learned) { a, _ in a }
        }
        return out.map { $0! }
    }
    static let memoLimit = 1024
    private static let memoLock = NSLock()
    nonisolated(unsafe) private static var memo: [String: String?] = [:]
    /// Tests: forget every answer.
    static func forget() { memoLock.withLock { memo.removeAll() } }
}
