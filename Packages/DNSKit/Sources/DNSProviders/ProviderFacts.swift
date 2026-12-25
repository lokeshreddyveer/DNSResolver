import DNSCore
import Foundation

/// What the app states about a provider, recorded by hand from the operator's own pages and checked against live answers on the
/// date in `checked`. It is static data shipped with the app: nothing here is fetched, refreshed or inferred at run time.
///
/// The operator's country (whose law the operator answers to) and the resolver's location (where the servers that answer run) are
/// kept apart on purpose: a German operator can run a resolver in India, and an EU project can answer from fourteen countries.
public struct ProviderFacts: Hashable, Sendable {
    /// Global: one address set answers from many countries (anycast or DNS steering). Regional: the resolver runs in the place
    /// named by `resolverLocation`, and the addresses reach only that place.
    public enum Reach: String, Hashable, Sendable { case global, regional }

    /// What the operator says it keeps. The app cannot check either case from the outside; it reports what was declared.
    public enum Retention: Hashable, Sendable {
        /// The operator declares that it keeps no query logs.
        case noLogsDeclared
        /// The operator keeps some data; the text says what and for how long, in the operator's terms.
        case limited(String)
        /// No retention statement from the operator could be read when the facts were recorded; nothing is claimed either way.
        case statementNotFound
    }

    /// Established: a stable, documented public service. Experimental: run in testing or alpha, or with an announced reduction of
    /// service, so it may change or stop without notice.
    public enum Maturity: String, Hashable, Sendable { case established, experimental }

    /// What the resolver tells authoritative servers about the client's network (EDNS Client Subnet, RFC 7871).
    public enum ClientSubnet: String, Hashable, Sendable {
        /// Not sent: stated by the operator and seen in this app's live check.
        case notSent
    }

    public var operatorName: String
    /// The operator's country of registration (jurisdiction), in English.
    public var operatorCountry: String
    /// Where the resolvers that answer are located, as the operator documents it.
    public var resolverLocation: String
    public var reach: Reach
    public var retention: Retention
    /// True when the operator states DNSSEC validation and the live check saw signed answers authenticated and a broken
    /// signature refused.
    public var dnssecValidated: Bool
    public var clientSubnet: ClientSubnet
    public var maturity: Maturity
    /// Limits the operator sets on who may use the service or how, in one sentence; nil when none was found.
    public var usage: String?
    /// Something the user should know that fits none of the fields above, in one sentence.
    public var note: String?
    public var website: URL
    public var privacyPolicy: URL
    /// ISO date the facts and endpoints were last checked against the operator's pages and live answers.
    public var checked: String
    /// Transports the operator documents that this app does not offer for this provider, with the reason (for example a live
    /// check that failed). Shown so a missing protocol is explained rather than silently absent.
    public var notOffered: [NotOffered] = []

    public struct NotOffered: Hashable, Sendable {
        public var transport: DNSTransport
        public var reason: String
        public init(_ transport: DNSTransport, _ reason: String) { self.transport = transport; self.reason = reason }
    }

    /// One short line for the provider card: reach and location, without the operator's country unless they differ.
    public var placeLine: String {
        switch reach {
        case .global: "Global"
        case .regional: resolverLocation
        }
    }

    public var retentionLine: String {
        switch retention {
        case .noLogsDeclared: "No query logs (operator’s statement)"
        case .limited(let what): "Keeps some data: \(what)"
        case .statementNotFound: "No statement from the operator could be checked"
        }
    }

    public var clientSubnetLine: String {
        switch clientSubnet {
        case .notSent: "Not sent"
        }
    }
}

extension ProviderFacts {
    public struct DetailRow: Hashable, Sendable {
        public var key: String
        public var value: String
        public init(_ key: String, _ value: String) { self.key = key; self.value = value }
    }

    /// The card's place label: the chosen location when the choice is a location, else the provider's reach.
    public func place(for v: ProviderVariant) -> String { v.location ?? placeLine }

    /// Spoken after the provider's name and summary on its card.
    public func accessibilitySummary(for v: ProviderVariant) -> String {
        var s = "Resolver location: \(place(for: v))."
        if maturity == .experimental { s += " Experimental." }
        return s
    }

    /// Rows for the resolver details, in reading order. Operator country and resolver location are separate rows on purpose.
    public func detailRows(for v: ProviderVariant) -> [DetailRow] {
        var r: [DetailRow] = [DetailRow("Operator", "\(operatorName) · \(operatorCountry)")]
        let location = v.location ?? resolverLocation
        r.append(DetailRow("Resolver location", reach == .global ? "\(location) · one address set, many places" : location))
        r.append(DetailRow("Query logs", retentionLine))
        if dnssecValidated { r.append(DetailRow("DNSSEC", "Validated by the resolver")) }
        r.append(DetailRow("Client subnet", clientSubnetLine))
        if maturity == .experimental { r.append(DetailRow("Status", "Experimental: may change or stop without notice")) }
        if let usage { r.append(DetailRow("Usage", usage)) }
        if let verified = v.verifiedTransports, !verified.isEmpty {
            r.append(DetailRow("Checked", verified.map(\.shortName).joined(separator: ", ") + " on every published address, \(checked)"))
        }
        for n in notOffered { r.append(DetailRow("\(n.transport.shortName) not offered", n.reason)) }
        if let note { r.append(DetailRow("Note", note)) }
        return r
    }
}
