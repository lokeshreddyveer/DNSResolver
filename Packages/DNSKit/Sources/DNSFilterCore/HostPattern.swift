import Foundation

/// A host-name pattern (an AdGuard-style wildcard, a keyword, or a regular expression) compiled to a deterministic automaton.
///
/// Matching never backtracks: the name is read once, one table lookup per byte, so its cost is linear in the length of the name
/// whatever the pattern is (no catastrophic backtracking). The regular-expression dialect is the subset whose matching can be
/// decided this way; anything that needs backtracking (back-references, look-around, word boundaries) is refused when the rule is
/// read, with the reason, never half-applied.
///
/// Semantics are "search", like every DNS filter that accepts regular expressions: the pattern may match anywhere in the name
/// unless it is anchored with `^` / `$`. Names are matched in their canonical form (lower case, punycode, no trailing dot), and the
/// pattern is case-insensitive.
///
/// Bounds (all checked at compile time): at most `maxPositions` symbol positions (after `{m,n}` expansion) and at most
/// `maxStates` automaton states per pattern. A pattern over a bound is refused as too complex.
public struct HostPattern: Sendable, Equatable {
    public enum Syntax: UInt8, Sendable { case regex = 0, wildcard = 1 }
    /// How the pattern was written, and its source (a wildcard in lower case; a regular expression as written, since `\d` and
    /// `\D` differ). Equality is on these two only.
    public let syntax: Syntax
    public let source: String
    /// Bytes every matching name must contain (empty when there is no such literal), used to skip the automaton cheaply.
    public let literal: [UInt8]
    let table: [UInt16]          // state * symbolCount + symbol -> state
    let accepting: [Bool]
    let start: UInt16
    public var stateCount: Int { accepting.count }

    public static func == (a: HostPattern, b: HostPattern) -> Bool { a.syntax == b.syntax && a.source == b.source }

    public static let maxPositions = 127
    public static let maxStates = 256
    public static let maxSourceLength = 512

    // MARK: Alphabet

    /// a-z (0-25), 0-9 (26-35), '-' (36), '.' (37), '_' (38), any other byte (39), start of name (40), end of name (41).
    static let symbolCount = 42
    static let other = 39, begin = 40, end = 41
    static let anyHostByte: UInt64 = (1 << 40) - 1             // every symbol except the two anchors
    static let byteClass: [UInt8] = {
        var t = [UInt8](repeating: UInt8(other), count: 256)
        for c in UInt8(ascii: "a")...UInt8(ascii: "z") { t[Int(c)] = c - UInt8(ascii: "a"); t[Int(c - 0x20)] = c - UInt8(ascii: "a") }
        for c in UInt8(ascii: "0")...UInt8(ascii: "9") { t[Int(c)] = 26 + c - UInt8(ascii: "0") }
        t[Int(UInt8(ascii: "-"))] = 36; t[Int(UInt8(ascii: "."))] = 37; t[Int(UInt8(ascii: "_"))] = 38
        return t
    }()
    /// The byte a literal symbol stands for (symbols 0-38 only).
    static func byte(ofSymbol s: Int) -> UInt8? {
        switch s {
        case 0...25: UInt8(ascii: "a") + UInt8(s)
        case 26...35: UInt8(ascii: "0") + UInt8(s - 26)
        case 36: UInt8(ascii: "-")
        case 37: UInt8(ascii: ".")
        case 38: UInt8(ascii: "_")
        default: nil
        }
    }

    // MARK: Matching

    /// True when the pattern matches `name` (canonical form). Linear in `name.count`; no allocation.
    @inline(__always) public func matches(_ name: [UInt8]) -> Bool {
        if !literal.isEmpty, !Self.contains(name, literal) { return false }
        return table.withUnsafeBufferPointer { t in
            accepting.withUnsafeBufferPointer { acc in
                var s = Int(t[Int(start) * Self.symbolCount + Self.begin])
                if acc[s] { return true }
                for b in name {
                    s = Int(t[s * Self.symbolCount + Int(Self.byteClass[Int(b)])])
                    if acc[s] { return true }
                }
                s = Int(t[s * Self.symbolCount + Self.end])
                return acc[s]
            }
        }
    }

    @inline(__always) static func contains(_ hay: [UInt8], _ needle: [UInt8]) -> Bool {
        let n = hay.count, m = needle.count
        guard m <= n else { return false }
        if m == 0 { return true }
        let first = needle[0]
        var i = 0
        while i <= n - m {
            if hay[i] == first {
                var k = 1
                while k < m, hay[i + k] == needle[k] { k += 1 }
                if k == m { return true }
            }
            i += 1
        }
        return false
    }

    // MARK: Compiling

    public struct CompileError: Error, Equatable, Sendable, CustomStringConvertible {
        public var description: String
        init(_ d: String) { description = d }
    }

    /// A regular expression (the text between the slashes of `/…/`).
    public static func regex(_ source: String) throws -> HostPattern {
        guard source.utf8.count <= maxSourceLength else { throw CompileError("regular expression longer than \(maxSourceLength) characters") }
        guard !source.isEmpty else { throw CompileError("empty regular expression") }
        guard !source.utf8.contains(where: { $0 >= 0x80 }) else { throw CompileError("non-ASCII characters; write internationalized names in punycode (xn--…)") }
        var p = RegexParser(Array(source.utf8))
        let node = try p.parse()
        return try build(node, syntax: .regex, source: source)      // kept as written: \d and \D differ
    }

    /// An AdGuard-style host mask: `||` (start of a label), `|` (start or end of the name), `^` (end of the name), `*` (any
    /// characters, dots included). Everything else must be a host-name character.
    public static func wildcard(_ mask: String) throws -> HostPattern {
        guard mask.utf8.count <= maxSourceLength else { throw CompileError("pattern longer than \(maxSourceLength) characters") }
        guard !mask.utf8.contains(where: { $0 >= 0x80 }) else { throw CompileError("non-ASCII characters; write internationalized names in punycode (xn--…)") }
        var b = Array(mask.lowercased().utf8)[...]
        var parts: [Node] = []
        if b.starts(with: Array("||".utf8)) { parts.append(.alt([.set(1 << UInt64(begin)), .set(1 << 37)])); b = b.dropFirst(2) }
        else if b.first == UInt8(ascii: "|") { parts.append(.set(1 << UInt64(begin))); b = b.dropFirst() }
        var tail: Node? = nil
        if b.last == UInt8(ascii: "^") || b.last == UInt8(ascii: "|") { tail = .set(1 << UInt64(end)); b = b.dropLast() }
        guard !b.isEmpty || !parts.isEmpty || tail != nil else { throw CompileError("empty pattern") }
        for c in b {
            if c == UInt8(ascii: "*") { parts.append(.star(.set(anyHostByte))); continue }
            let cls = Int(byteClass[Int(c)])
            guard cls != other else { throw CompileError("“\(Character(UnicodeScalar(c)))” cannot appear in a host name") }
            parts.append(.set(1 << UInt64(cls)))
        }
        if let tail { parts.append(tail) }
        return try build(.cat(parts), syntax: .wildcard, source: String(decoding: mask.lowercased().utf8, as: UTF8.self))
    }

    /// The rule text this pattern came from, in the form the parser accepts.
    public var ruleText: String { syntax == .regex ? "/\(source)/" : source }

    // MARK: Automaton (Glushkov positions, then subset construction)

    indirect enum Node {
        case empty
        case set(UInt64)                 // one position matching any symbol in the mask
        case cat([Node])
        case alt([Node])
        case star(Node)
        case plus(Node)
        case opt(Node)
        case rep(Node, Int, Int?)        // {m,n}; n nil = unbounded
    }

    /// 128-bit position set.
    struct Bits: Hashable { var a: UInt64 = 0, b: UInt64 = 0
        static func | (x: Bits, y: Bits) -> Bits { Bits(a: x.a | y.a, b: x.b | y.b) }
        static func & (x: Bits, y: Bits) -> Bits { Bits(a: x.a & y.a, b: x.b & y.b) }
        var isEmpty: Bool { a == 0 && b == 0 }
        mutating func insert(_ i: Int) { if i < 64 { a |= 1 << UInt64(i) } else { b |= 1 << UInt64(i - 64) } }
        func forEach(_ body: (Int) -> Void) {
            var x = a; while x != 0 { let t = x.trailingZeroBitCount; body(t); x &= x - 1 }
            var y = b; while y != 0 { let t = y.trailingZeroBitCount; body(64 + t); y &= y - 1 }
        }
    }

    struct Glushkov {
        var symbols: [UInt64] = []       // per position
        var follow: [Bits] = []
        mutating func newPosition(_ mask: UInt64) throws -> Int {
            guard symbols.count < HostPattern.maxPositions else { throw CompileError("pattern too long or too complex (more than \(HostPattern.maxPositions) positions)") }
            symbols.append(mask); follow.append(Bits()); return symbols.count - 1
        }
        /// (nullable, first, last) of `n`, adding its follow pairs.
        mutating func walk(_ n: Node) throws -> (Bool, Bits, Bits) {
            switch n {
            case .empty: return (true, Bits(), Bits())
            case .set(let m):
                let p = try newPosition(m); var s = Bits(); s.insert(p); return (false, s, s)
            case .cat(let parts):
                var nullable = true, first = Bits(), last = Bits()
                for part in parts {
                    let (pn, pf, pl) = try walk(part)
                    last.forEach { follow[$0] = follow[$0] | pf }
                    if nullable { first = first | pf }
                    last = pn ? (last | pl) : pl
                    nullable = nullable && pn
                }
                return (nullable, first, last)
            case .alt(let opts):
                var nullable = false, first = Bits(), last = Bits()
                for o in opts { let (on, of, ol) = try walk(o); nullable = nullable || on; first = first | of; last = last | ol }
                return (nullable, first, last)
            case .star(let e):
                let (_, f, l) = try walk(e); l.forEach { follow[$0] = follow[$0] | f }; return (true, f, l)
            case .plus(let e):
                let (en, f, l) = try walk(e); l.forEach { follow[$0] = follow[$0] | f }; return (en, f, l)
            case .opt(let e):
                let (_, f, l) = try walk(e); return (true, f, l)
            case .rep(let e, let lo, let hi):
                var parts: [Node] = Array(repeating: e, count: lo)
                if let hi { parts += Array(repeating: .opt(e), count: hi - lo) } else { parts.append(.star(e)) }
                return try walk(.cat(parts))
            }
        }
    }

    static func build(_ root: Node, syntax: Syntax, source: String) throws -> HostPattern {
        var g = Glushkov()
        let (nullable, first, last) = try g.walk(root)
        // Bytes every match must contain: the longest run of single literal symbols at the top level of the pattern.
        let literal = requiredLiteral(root)
        if nullable {
            // Matches the empty string, so every name: one accepting state.
            return HostPattern(syntax: syntax, source: source, literal: [], table: [UInt16](repeating: 0, count: symbolCount), accepting: [true], start: 0)
        }
        var masks = [Bits](repeating: Bits(), count: symbolCount)
        for (p, m) in g.symbols.enumerated() { for s in 0..<symbolCount where m & (1 << UInt64(s)) != 0 { masks[s].insert(p) } }
        // State = the positions just matched. Every step may also start a new match (search semantics), so `first` is always added.
        var ids: [Bits: UInt16] = [Bits(): 0]
        var states: [Bits] = [Bits()]
        var table: [UInt16] = []
        var accepting: [Bool] = [false]
        var i = 0
        while i < states.count {
            var reach = first
            states[i].forEach { reach = reach | g.follow[$0] }
            for s in 0..<symbolCount {
                let next = reach & masks[s]
                if let id = ids[next] { table.append(id); continue }
                guard states.count < maxStates else { throw CompileError("pattern too complex (more than \(maxStates) states)") }
                let id = UInt16(states.count)
                ids[next] = id; states.append(next); accepting.append(!(next & last).isEmpty)
                table.append(id)
            }
            i += 1
        }
        return HostPattern(syntax: syntax, source: source, literal: literal, table: table, accepting: accepting, start: 0)
    }

    static func requiredLiteral(_ root: Node) -> [UInt8] {
        guard case .cat(let parts) = root else {
            if case .set(let m) = root, m.nonzeroBitCount == 1, let b = byte(ofSymbol: m.trailingZeroBitCount) { return [b] }
            return []
        }
        var best: [UInt8] = [], run: [UInt8] = []
        for p in parts {
            if case .set(let m) = p, m.nonzeroBitCount == 1, let b = byte(ofSymbol: m.trailingZeroBitCount) { run.append(b) }
            else { if run.count > best.count { best = run }; run = [] }
        }
        return run.count > best.count ? run : best
    }

    private init(syntax: Syntax, source: String, literal: [UInt8], table: [UInt16], accepting: [Bool], start: UInt16) {
        self.syntax = syntax; self.source = source; self.literal = literal; self.table = table; self.accepting = accepting; self.start = start
    }
}

// MARK: Regular-expression subset

/// Accepted: literals, `.`, classes `[…]` / `[^…]` with ranges, `\d \w \s \D \W \S`, escaped punctuation, `^` and `$`,
/// groups `(…)` and `(?:…)`, alternation `|`, quantifiers `* + ? {n} {n,} {n,m}` (lazy forms are the same for a yes/no match),
/// and a leading `(?i)` (matching is case-insensitive anyway). Refused: back-references, look-around, `\b`, named or other
/// special groups, possessive quantifiers, repetition counts over 32.
struct RegexParser {
    typealias Node = HostPattern.Node
    typealias E = HostPattern.CompileError
    let s: [UInt8]
    var i = 0
    init(_ s: [UInt8]) { self.s = s }

    var atEnd: Bool { i >= s.count }
    func peek() -> UInt8? { i < s.count ? s[i] : nil }

    mutating func parse() throws -> Node {
        if s.starts(with: Array("(?i)".utf8)) { i = 4 }
        let n = try alternation()
        guard atEnd else { throw E("unbalanced “)” in regular expression") }
        return n
    }

    mutating func alternation() throws -> Node {
        var opts = [try concatenation()]
        while peek() == UInt8(ascii: "|") { i += 1; opts.append(try concatenation()) }
        return opts.count == 1 ? opts[0] : .alt(opts)
    }

    mutating func concatenation() throws -> Node {
        var parts: [Node] = []
        while let c = peek(), c != UInt8(ascii: "|"), c != UInt8(ascii: ")") {
            var atom = try self.atom()
            atom = try quantified(atom)
            parts.append(atom)
        }
        return parts.isEmpty ? .empty : (parts.count == 1 ? parts[0] : .cat(parts))
    }

    mutating func quantified(_ a: Node) throws -> Node {
        var node = a
        while let c = peek() {
            switch c {
            case UInt8(ascii: "*"): i += 1; node = .star(node)
            case UInt8(ascii: "+"): i += 1; node = .plus(node)
            case UInt8(ascii: "?"): i += 1; node = .opt(node)
            case UInt8(ascii: "{"):
                guard let (lo, hi) = try counts() else { return node }      // a literal "{" that is not a count
                node = .rep(node, lo, hi)
            default: return node
            }
            if peek() == UInt8(ascii: "?") { i += 1 }                                    // lazy: same yes/no answer
            else if peek() == UInt8(ascii: "+") { throw E("possessive quantifiers are not supported") }
        }
        return node
    }

    /// `{n}`, `{n,}`, `{n,m}`; nil (and nothing consumed) when the brace does not start a count.
    mutating func counts() throws -> (Int, Int?)? {
        var j = i + 1
        func number() -> Int? {
            var v = 0, any = false
            while j < s.count, s[j] >= 0x30, s[j] <= 0x39 { v = v * 10 + Int(s[j] - 0x30); j += 1; any = true; if v > 1000 { return 1001 } }
            return any ? v : nil
        }
        guard let lo = number() else { return nil }
        var hi: Int? = lo
        if j < s.count, s[j] == UInt8(ascii: ",") { j += 1; hi = number() }
        guard j < s.count, s[j] == UInt8(ascii: "}") else { return nil }
        i = j + 1
        guard lo <= 32, (hi ?? 0) <= 32 else { throw E("repetition counts above 32 are not supported") }
        if let h = hi, h < lo { throw E("repetition {\(lo),\(h)} is reversed") }
        return (lo, hi)
    }

    mutating func atom() throws -> Node {
        let c = s[i]
        switch c {
        case UInt8(ascii: "("):
            i += 1
            if peek() == UInt8(ascii: "?") {
                guard i + 1 < s.count, s[i + 1] == UInt8(ascii: ":") else { throw E("look-around and special groups are not supported") }
                i += 2
            }
            let inner = try alternation()
            guard peek() == UInt8(ascii: ")") else { throw E("unbalanced “(” in regular expression") }
            i += 1
            return inner
        case UInt8(ascii: "["): return .set(try bracket())
        case UInt8(ascii: "."): i += 1; return .set(HostPattern.anyHostByte)
        case UInt8(ascii: "^"): i += 1; return .set(1 << UInt64(HostPattern.begin))
        case UInt8(ascii: "$"): i += 1; return .set(1 << UInt64(HostPattern.end))
        case UInt8(ascii: "\\"): return .set(try escape(inClass: false))
        case UInt8(ascii: "*"), UInt8(ascii: "+"), UInt8(ascii: "?"): throw E("a quantifier has nothing to repeat")
        default: i += 1; return .set(1 << UInt64(HostPattern.byteClass[Int(c)]))
        }
    }

    mutating func escape(inClass: Bool) throws -> UInt64 {
        i += 1
        guard let c = peek() else { throw E("the regular expression ends with “\\”") }
        i += 1
        let digits: UInt64 = (0..<10).reduce(0) { $0 | 1 << UInt64(26 + $1) }
        let word: UInt64 = (0..<26).reduce(digits) { $0 | 1 << UInt64($1) } | 1 << 38
        switch c {
        case UInt8(ascii: "d"): return digits
        case UInt8(ascii: "D"): return HostPattern.anyHostByte & ~digits
        case UInt8(ascii: "w"): return word
        case UInt8(ascii: "W"): return HostPattern.anyHostByte & ~word
        case UInt8(ascii: "s"): return 1 << UInt64(HostPattern.other)        // never in a canonical host name
        case UInt8(ascii: "S"): return HostPattern.anyHostByte
        case UInt8(ascii: "b"), UInt8(ascii: "B"): throw E("word boundaries (\\b) are not supported; use (^|\\.) or ($|\\.)")
        case UInt8(ascii: "1")...UInt8(ascii: "9"): throw E("back-references are not supported")
        case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "0"):
            throw E("the escape “\\\(Character(UnicodeScalar(c)))” is not supported")
        default: return 1 << UInt64(HostPattern.byteClass[Int(c)])          // escaped punctuation is literal
        }
    }

    mutating func bracket() throws -> UInt64 {
        i += 1
        var negate = false
        if peek() == UInt8(ascii: "^") { negate = true; i += 1 }
        var mask: UInt64 = 0
        var firstItem = true
        while true {
            guard let c = peek() else { throw E("unbalanced “[” in regular expression") }
            if c == UInt8(ascii: "]") && !firstItem { i += 1; break }
            firstItem = false
            var lo: UInt8
            if c == UInt8(ascii: "\\") {
                let m = try escape(inClass: true)
                // A class escape (\d, \w, …) cannot start a range.
                if m.nonzeroBitCount != 1 || HostPattern.byte(ofSymbol: m.trailingZeroBitCount) == nil { mask |= m; continue }
                lo = HostPattern.byte(ofSymbol: m.trailingZeroBitCount)!
            } else { lo = c; i += 1 }
            if peek() == UInt8(ascii: "-"), i + 1 < s.count, s[i + 1] != UInt8(ascii: "]") {
                i += 1
                var hi = s[i]
                if hi == UInt8(ascii: "\\") {
                    let m = try escape(inClass: true)
                    guard m.nonzeroBitCount == 1, let b = HostPattern.byte(ofSymbol: m.trailingZeroBitCount) else { throw E("invalid range in a character class") }
                    hi = b
                } else { i += 1 }
                guard lo <= hi else { throw E("reversed range in a character class") }
                for b in lo...hi { mask |= 1 << UInt64(HostPattern.byteClass[Int(b)]) }
            } else {
                mask |= 1 << UInt64(HostPattern.byteClass[Int(lo)])
            }
        }
        // Upper-case letters were folded to lower case by the byte classes; a negated class never matches the anchors.
        return negate ? (HostPattern.anyHostByte & ~mask) : (mask & HostPattern.anyHostByte)
    }
}

// MARK: Index

/// Finds the pattern rules that can match a name without running every automaton: each pattern with a literal of three or more
/// bytes is filed under one trigram of that literal (the one with the fewest patterns so far); the rest are always tried, and
/// their number is bounded.
public struct PatternIndex: Sendable {
    var buckets: [UInt32: [Int32]] = [:]
    var always: [Int32] = []
    public static let maxAlways = 512
    public static let maxBucket = 1024
    public static let maxPatterns = 20_000

    public init() {}

    @inline(__always) static func key(_ a: UInt8, _ b: UInt8, _ c: UInt8) -> UInt32 { UInt32(a) << 16 | UInt32(b) << 8 | UInt32(c) }

    /// Files pattern `id`; false (and nothing filed) when a bound would be exceeded.
    public mutating func add(_ p: HostPattern, id: Int) -> Bool {
        let l = p.literal
        guard l.count >= 3 else {
            guard always.count < Self.maxAlways else { return false }
            always.append(Int32(id)); return true
        }
        var best: UInt32 = 0, bestCount = Int.max
        for k in 0...(l.count - 3) {
            let key = Self.key(l[k], l[k + 1], l[k + 2])
            let n = buckets[key]?.count ?? 0
            if n < bestCount { best = key; bestCount = n; if n == 0 { break } }
        }
        guard bestCount < Self.maxBucket else { return false }
        buckets[best, default: []].append(Int32(id))
        return true
    }

    /// Calls `body` with each candidate pattern id for `name` (a pattern may be offered more than once).
    @inline(__always) func forEachCandidate(_ name: [UInt8], _ body: (Int) -> Void) {
        for id in always { body(Int(id)) }
        guard !buckets.isEmpty, name.count >= 3 else { return }
        for k in 0...(name.count - 3) {
            if let ids = buckets[Self.key(name[k], name[k + 1], name[k + 2])] { for id in ids { body(Int(id)) } }
        }
    }
    public var isEmpty: Bool { buckets.isEmpty && always.isEmpty }
}
