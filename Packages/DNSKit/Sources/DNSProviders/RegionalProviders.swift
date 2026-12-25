import DNSCore
import Foundation

// Batch E providers (European and Swiss scope, owner decisions 2026-12-17: the four first approved, then DNS.SB from the revised table). Every address below is printed on the operator's own page (sources in the Phase 4 crosswalk §19 and the
// provider verification matrix); none was taken from a lookup. Facts are the operator's statements plus this app's live check on
// `facts.checked`, and they are static: nothing is fetched at run time. A transport is listed only when it answered correctly on
// every published address in that check; documented transports that failed are explained in `facts.notOffered`.

extension ProviderCatalog {
    static let dns4euFacts = ProviderFacts(
        operatorName: "Whalebone (DNS4EU consortium)", operatorCountry: "Czech Republic",
        resolverLocation: "European Union", reach: .regional,
        retention: .limited("anonymised query data up to 6 months, shared with the project’s threat-intelligence partners"),
        dnssecValidated: true, clientSubnet: .notSent, maturity: .established,
        usage: "Offered by the operator to individuals in Europe for personal use, set up by the person; not for organisations or connectivity providers. Court-ordered blocks apply on every option.",
        note: "Blocked adult sites lead to the operator’s block page; blocked ads get an empty address.",
        website: URL(string: "https://www.joindns4.eu/for-public")!,
        privacyPolicy: URL(string: "https://legal-documents-dns4eu.s3.fr-par.scw.cloud/DNS4EU-Public-DNS-Resolver-policy-2025.pdf")!,
        checked: "2026-12-17")

    static func dns4euVariant(_ id: String, _ name: String, _ summary: String, _ a: String, _ b: String, _ filters: [FilterCategory]) -> ProviderVariant {
        ProviderVariant(
            id: id, name: name, summary: summary,
            ipv4: ["86.54.11.\(a)", "86.54.11.\(b)"], ipv6: ["2a13:1001::86:54:11:\(a)", "2a13:1001::86:54:11:\(b)"],
            dohURL: "https://\(id).joindns4.eu/dns-query", dotHostname: "\(id).joindns4.eu", filters: filters,
            verifiedTransports: [.https, .tls])
    }

    static let dns4eu = DNSProvider(
        id: "dns4eu", name: "DNS4EU", tagline: "EU public resolver run by a European consortium", symbol: "globe.europe.africa",
        docsURL: URL(string: "https://www.joindns4.eu/for-public")!, verifiedOn: "2026-12-17", requiresConfigurationID: false,
        variants: [
            dns4euVariant("protective", "Protective", "Blocks malware and phishing", "1", "201", [.malware]),
            dns4euVariant("child", "Child protection", "Blocks malware, phishing and content unsuitable for children", "12", "212", [.malware, .adult]),
            dns4euVariant("noads", "Ad blocking", "Blocks malware, phishing and ads", "13", "213", [.malware, .ads]),
            dns4euVariant("child-noads", "Child protection and ad blocking", "Blocks malware, phishing, adult content and ads", "11", "211",
                          [.malware, .adult, .ads]),
            dns4euVariant("unfiltered", "Unfiltered", "No threat filtering; court-ordered blocks still apply", "100", "200", []),
        ],
        facts: dns4euFacts)

    static let digitaleGesellschaft = DNSProvider(
        id: "digitale-gesellschaft", name: "Digitale Gesellschaft", tagline: "Swiss civil-society resolver, no filtering",
        symbol: "building.columns",
        docsURL: URL(string: "https://www.digitale-gesellschaft.ch/dns/")!, verifiedOn: "2026-12-17", requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "standard", name: "Digitale Gesellschaft", summary: "No upstream filtering",
            ipv4: ["185.95.218.42", "185.95.218.43"], ipv6: ["2a05:fc84::42", "2a05:fc84::43"],
            dohURL: "https://dns.digitale-gesellschaft.ch/dns-query", dotHostname: "dns.digitale-gesellschaft.ch",
            doqHostname: "dns.digitale-gesellschaft.ch", doh3: true,
            verifiedTransports: [.https, .tls, .doq, .doh3])],
        facts: ProviderFacts(
            operatorName: "Digitale Gesellschaft (association)", operatorCountry: "Switzerland",
            resolverLocation: "Zurich, Switzerland", reach: .regional,
            retention: .noLogsDeclared, dnssecValidated: true, clientSubnet: .notSent, maturity: .established,
            usage: "Run by volunteers on two servers; organisations are asked to run their own resolver.",
            note: "Keeps aggregate statistics of query volume, not per-user data.",
            website: URL(string: "https://www.digitale-gesellschaft.ch/dns/")!,
            privacyPolicy: URL(string: "https://dns.digitale-gesellschaft.ch/")!,
            checked: "2026-12-17"))

    static let ffmuc = DNSProvider(
        id: "ffmuc", name: "Freifunk München", tagline: "Community resolver from Munich and Vienna", symbol: "antenna.radiowaves.left.and.right",
        docsURL: URL(string: "https://ffmuc.net/wiki/doku.php?id=knb:dns")!, verifiedOn: "2026-12-17", requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "standard", name: "Freifunk München", summary: "No upstream filtering",
            ipv4: ["5.1.66.255", "185.150.99.255"], ipv6: ["2001:678:e68:f000::", "2001:678:ed0:f000::"],
            dohURL: "https://doh.ffmuc.net/dns-query", dotHostname: "dot.ffmuc.net", doqHostname: "doq.ffmuc.net", doh3: true,
            verifiedTransports: [.https, .tls, .doq, .doh3])],   // DoH3: documented 2025-09-08 (ffmuc.net news), enabled 2026-12-17
        facts: ProviderFacts(
            operatorName: "Freie Netze München e.V.", operatorCountry: "Germany",
            resolverLocation: "Munich, Germany and Vienna, Austria", reach: .regional,
            retention: .limited("web access logs of the DoH front end, addresses shortened to /24 and /64, deleted within 14 days; short-lived rate-limit counters"),
            dnssecValidated: true, clientSubnet: .notSent, maturity: .established,
            usage: nil, note: nil,
            website: URL(string: "https://ffmuc.net/wiki/doku.php?id=knb:dns")!,
            privacyPolicy: URL(string: "https://ffmuc.net/dns-privacy/")!,
            checked: "2026-12-17"))

    static let uncensoredDNS = DNSProvider(
        id: "uncensoreddns", name: "UncensoredDNS", tagline: "Danish volunteer resolver, encrypted only", symbol: "lock.open.display",
        docsURL: URL(string: "https://blog.uncensoreddns.org/dns-servers/")!, verifiedOn: "2026-12-17", requiresConfigurationID: false,
        variants: [
            ProviderVariant(
                id: "unicast", name: "Copenhagen", summary: "One server in Copenhagen, Denmark",
                ipv4: ["89.233.43.71"], ipv6: ["2a01:3a0:53:53::"],
                dohURL: "https://unicast.uncensoreddns.org/dns-query", dotHostname: "unicast.uncensoreddns.org",
                location: "Copenhagen, Denmark",
                verifiedTransports: [.https, .tls]),
            ProviderVariant(
                id: "anycast", name: "Anycast", summary: "Nearest of several sites (Denmark and the United States)",
                ipv4: ["91.239.100.100"], ipv6: ["2001:67c:28a4::"],
                dohURL: "https://anycast.uncensoreddns.org/dns-query", dotHostname: "anycast.uncensoreddns.org",
                location: "Anycast: Denmark and United States",
                verifiedTransports: [.https, .tls]),
        ],
        facts: ProviderFacts(
            operatorName: "UncensoredDNS (volunteer-run)", operatorCountry: "Denmark",
            resolverLocation: "Denmark; anycast also answers from the United States", reach: .regional,
            retention: .noLogsDeclared, dnssecValidated: true, clientSubnet: .notSent, maturity: .established,
            usage: nil, note: "The operator’s FAQ says nothing is logged about users or usage; only total query counts are kept, for capacity planning.",
            website: URL(string: "https://blog.uncensoreddns.org/")!,
            privacyPolicy: URL(string: "https://blog.uncensoreddns.org/faq/")!,
            checked: "2026-12-17",
            notOffered: [
                .init(.doq, "Answered, but each query took about 5 s in the live check because every query needed a new connection"),
                .init(.doh3, "HTTP/3 did not connect in the live check, with this app or with macOS’s own HTTP client"),
            ]))

    /// DNS.SB (added from the owner's revised table, 2026-12-17). DoT only: its DoH front end (doh.sb, HTTP/2 and HTTP/3) answers a
    /// failed DNSSEC check with HTTP 503 instead of a DNS answer in a 200 response (RFC 8484 §4.2.1), which this app's DoH clients
    /// rightly read as an overloaded resolver and slow every lookup for. DoT passed on all four addresses.
    static let dnssb = DNSProvider(
        id: "dnssb", name: "DNS.SB", tagline: "German operator, global anycast, no filtering", symbol: "globe.europe.africa",
        docsURL: URL(string: "https://dns.sb/dot/")!, verifiedOn: "2026-12-17", requiresConfigurationID: false,
        variants: [ProviderVariant(
            id: "standard", name: "DNS.SB", summary: "No upstream filtering",
            ipv4: ["185.222.222.222", "45.11.45.11"], ipv6: ["2a09::", "2a11::"],
            dohURL: nil, dotHostname: "dot.sb", location: "Global anycast",
            verifiedTransports: [.tls])],
        facts: ProviderFacts(
            operatorName: "xTom GmbH", operatorCountry: "Germany",
            resolverLocation: "Global anycast", reach: .global,
            retention: .noLogsDeclared, dnssecValidated: true, clientSubnet: .notSent, maturity: .established,
            usage: "Free for personal and non-commercial use; building it into software or hardware sold to customers needs the operator’s permission.",
            note: nil,
            website: URL(string: "https://dns.sb/")!,
            privacyPolicy: URL(string: "https://dns.sb/privacy/")!,
            checked: "2026-12-17",
            notOffered: [
                .init(.https, "Its DoH service answers a failed DNSSEC check with an HTTP error (503) instead of a DNS answer, which this app treats as an overloaded resolver"),
                .init(.doh3, "Same DoH service as above, over HTTP/3"),
            ]))
}
