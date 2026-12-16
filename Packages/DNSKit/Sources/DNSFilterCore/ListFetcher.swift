import Foundation

public enum ListFetchError: LocalizedError, Equatable, Sendable {
    case insecure, status(Int), tooLarge, notAList, redirectRefused, notProtected
    /// The list host could not be resolved through the encrypted resolver (the reason is a short, name-free description).
    case resolution(String)
    case unreachable, certificate, badResponse, timedOut
    /// 429 or 503: the server is busy. `retryAfter`: the seconds it asked to wait (Retry-After), when it said.
    case busy(Int, retryAfter: Int?)
    public var errorDescription: String? {
        switch self {
        case .insecure: "Only https:// lists are allowed."
        case .status(let c): "The server answered \(c)."
        case .tooLarge: "The list is larger than the limit."
        case .notAList: "The file is not a filter list."
        case .redirectRefused: "The server redirected to an address that is not allowed (https only, at most 5 redirects)."
        case .notProtected: "Lists are downloaded only through an encrypted resolver."
        case .resolution(let why): "The list server's name could not be resolved over encrypted DNS (\(why))."
        case .unreachable: "The list server could not be reached."
        case .certificate: "The list server's certificate was not accepted."
        case .badResponse: "The list server's reply was not valid."
        case .timedOut: "The download took too long."
        case .busy(let c, _): "The list server is busy (\(c)); it will be tried again later."
        }
    }
}

/// How bytes of a list are fetched. The one production implementation resolves the host through the encrypted resolver, connects to
/// the returned address and verifies the server's certificate for the host name; nothing ever asks the system resolver.
public protocol ListTransport: Sendable {
    /// The body of a 200 response to GET `url`, following at most `ListFetcher.maxRedirects` https redirects, never holding more than
    /// `limit` bytes. `permit` is asked before every request and redirect and while the body arrives.
    func get(_ url: URL, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> Data
    /// A conditional GET (Phase 2): with `validators`, a 304 is `.notModified`; without them it behaves as `get`.
    func get(_ url: URL, validators: ListValidators?, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> ListFetchResult
}

extension ListTransport {
    /// A transport that does not support conditional requests downloads in full every time.
    public func get(_ url: URL, validators: ListValidators?, limit: Int, permit: @escaping ListFetcher.Permit) async throws -> ListFetchResult {
        .body(try await get(url, limit: limit, permit: permit), ListValidators())
    }
}

/// Downloads filter lists over https only. The host name is resolved through the encrypted resolver the owner chose (never the
/// system resolver), the connection goes to the returned address with the host name for SNI and certificate validation, and the
/// session keeps no cookies, credentials or cache.
public enum ListFetcher {
    public static let sizeLimit = 64 * 1024 * 1024
    public static let maxRedirects = 5

    /// The single rule for whether the network may be used for a list at all: it was asked for, an encrypted resolver is configured
    /// to resolve the host, and this is not the simulated app.
    public static func mayDownload(requested: Bool, resolverAvailable: Bool, simulated: Bool) -> Bool {
        requested && resolverAvailable && !simulated
    }

    /// Asked before every request and redirect and while the body arrives: may this download go on (the resolver it was started with
    /// is still the chosen one, and nothing is being switched)? Evaluated each time, never captured once.
    public typealias Permit = @Sendable () async -> Bool

    public static func download(_ url: URL, transport: any ListTransport, limit: Int = sizeLimit, permit: @escaping Permit = { true }) async throws -> Data {
        guard url.scheme == "https" else { throw ListFetchError.insecure }
        guard await permit() else { throw ListFetchError.notProtected }
        let data = try await transport.get(url, limit: limit, permit: permit)
        guard data.count <= limit else { throw ListFetchError.tooLarge }
        guard await permit() else { throw ListFetchError.notProtected }          // also at the end: a short transfer never reached a mid-body check
        return data
    }

    /// A conditional download: with validators, an unchanged list costs a 304 and no body.
    public static func download(_ url: URL, validators: ListValidators?, transport: any ListTransport, limit: Int = sizeLimit,
                                permit: @escaping Permit = { true }) async throws -> ListFetchResult {
        guard url.scheme == "https" else { throw ListFetchError.insecure }
        guard await permit() else { throw ListFetchError.notProtected }
        let result = try await transport.get(url, validators: validators, limit: limit, permit: permit)
        if case .body(let data, _) = result { guard data.count <= limit else { throw ListFetchError.tooLarge } }
        if case .notModified = result, validators?.isEmpty ?? true { throw ListFetchError.badResponse }    // a 304 to an unconditional request
        guard await permit() else { throw ListFetchError.notProtected }
        return result
    }

    /// Validates a downloaded list (the same checks as `validate`) and measures its rule lines (`ListContent`): the text, or why it
    /// is not a list.
    public static func validateAndAnalyze(_ data: Data, limit: Int = sizeLimit) throws -> (String, ListContent) {
        let text = try validate(data, limit: limit)
        return (text, ListContent.analyze(text))
    }

    /// Size, encoding, binary content and HTML: the checks that need no parsing.
    static func screen(_ data: Data, limit: Int) throws -> String {
        guard data.count <= limit else { throw ListFetchError.tooLarge }
        // A list is text: a NUL byte in its first 64 KB means a binary file (an archive, an image), not a list.
        guard !data.prefix(65_536).contains(0) else { throw ListFetchError.notAList }
        guard let text = FilterTextDecoder.decode(data) else { throw ListFetchError.notAList }
        let head = text.prefix(512).lowercased()
        if head.contains("<html") || head.contains("<!doctype") { throw ListFetchError.notAList }
        return text
    }

    /// Text of a downloaded list, or why it is not one.
    public static func validate(_ data: Data, limit: Int = sizeLimit) throws -> String {
        let text = try screen(data, limit: limit)
        var probe: [FilterRule] = []; var rep = ParseReport()
        RuleParser.parse(String(text.prefix(2_000_000)), into: &probe, report: &rep)
        guard !RuleParser.blocklistOnly(probe).isEmpty else { throw ListFetchError.notAList }     // P2-A02: a rule a list may carry
        return text
    }
}
