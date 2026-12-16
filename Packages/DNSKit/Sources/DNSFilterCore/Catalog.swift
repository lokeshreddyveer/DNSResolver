import Foundation

public enum FilterListCategory: String, Codable, CaseIterable, Sendable, Identifiable {
    /// `fingerprinting` is the stored identifier of the CNAME-cloaked tracker category (kept so saved settings still load). It blocks
    /// tracker domains hidden behind first-party CNAMEs; it is not browser-fingerprinting protection.
    /// `allInOne` (Phase 2): lists that cover ads, trackers and threats together (HaGeZi Multi). Older builds skip the unknown name.
    case allInOne, ads, trackers, malware, telemetry, adult, fingerprinting
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .allInOne: "All-in-one"
        case .ads: "Ads"
        case .trackers: "Trackers & analytics"
        case .malware: "Malware & phishing"
        case .telemetry: "Telemetry"
        case .adult: "Adult content"
        case .fingerprinting: "CNAME-cloaked trackers"
        }
    }
    public var shortTitle: String {
        switch self {
        case .allInOne: "All-in-one"
        case .ads: "Ads"
        case .trackers: "Trackers"
        case .malware: "Malware"
        case .telemetry: "Telemetry"
        case .adult: "Adult"
        case .fingerprinting: "CNAME trackers"
        }
    }
    public var symbol: String {
        switch self {
        case .allInOne: "square.stack.3d.up"
        case .ads: "rectangle.slash"
        case .trackers: "eye.slash"
        case .malware: "exclamationmark.shield"
        case .telemetry: "waveform.path.ecg"
        case .adult: "person.crop.circle.badge.exclamationmark"
        case .fingerprinting: "link.badge.plus"
        }
    }
    /// The categories on by default in Build 61 (used only to read settings saved before per-list selection).
    public var defaultOn: Bool { self == .ads || self == .trackers || self == .malware }
}

public struct FilterListSource: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var url: String
    public var category: FilterListCategory?   // nil for user lists
    public init(id: String, name: String, url: String, category: FilterListCategory?) {
        self.id = id; self.name = name; self.url = url; self.category = category
    }
}

/// What the catalog says about a built-in list (Phase 2).
public struct CatalogInfo: Sendable, Equatable {
    public enum Breakage: String, Sendable { case minimal, low, moderate, high
        public var title: String {
            switch self { case .minimal: "Minimal breakage"; case .low: "Low breakage"; case .moderate: "May block some legitimate sites"; case .high: "Often blocks legitimate sites" }
        }
    }
    public let summary: String
    /// Entries at the time it was added to the catalog (2026-12-14), for comparing sizes only.
    public let approxEntries: Int
    public let homepage: String
    public let licence: String
    public let breakage: Breakage
    /// Lists in one group are alternatives (tiers or sizes of the same list): at most one of them is selected.
    public let group: String?
}

/// Built-in public blocklists. Only HTTPS sources; each is fetched by the app at runtime (none is shipped with it), validated and
/// compiled locally. The order is the precedence order of enabled lists; the nine lists of Build 61 keep their places.
public enum FilterCatalog {
    public static let all: [FilterListSource] = [
        .init(id: "adguard-dns", name: "AdGuard DNS filter", url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", category: .ads),
        .init(id: "adaway", name: "AdAway", url: "https://adaway.org/hosts.txt", category: .ads),
        .init(id: "easyprivacy", name: "EasyPrivacy (hosts)", url: "https://v.firebog.net/hosts/Easyprivacy.txt", category: .trackers),
        .init(id: "urlhaus", name: "URLhaus malware (malware-filter)", url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", category: .malware),
        .init(id: "phishing-army", name: "Phishing Army", url: "https://phishing.army/download/phishing_army_blocklist_extended.txt", category: .malware),
        .init(id: "spy", name: "Windows telemetry (WindowsSpyBlocker)", url: "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt", category: .telemetry),
        .init(id: "stevenblack-porn", name: "StevenBlack adult", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts", category: .adult),
        .init(id: "adguard-cname", name: "AdGuard CNAME-disguised trackers", url: "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt", category: .fingerprinting),
        .init(id: "pollock", name: "Dan Pollock's hosts", url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_4.txt", category: .trackers),
        // Phase 2: HaGeZi (GPL-3.0), downloaded from jsDelivr, which publishes once a day and answers conditional requests (304).
        .init(id: "hagezi-light", name: "HaGeZi Multi Light", url: hagezi("light"), category: .allInOne),
        .init(id: "hagezi-normal", name: "HaGeZi Multi Normal", url: hagezi("multi"), category: .allInOne),
        .init(id: "hagezi-pro", name: "HaGeZi Multi Pro", url: hagezi("pro"), category: .allInOne),
        .init(id: "hagezi-proplus", name: "HaGeZi Multi Pro++", url: hagezi("pro.plus"), category: .allInOne),
        .init(id: "hagezi-ultimate", name: "HaGeZi Multi Ultimate", url: hagezi("ultimate"), category: .allInOne),
        .init(id: "hagezi-tif", name: "HaGeZi Threat Intelligence Feeds", url: hagezi("tif"), category: .malware),
        .init(id: "hagezi-tif-medium", name: "HaGeZi Threat Intelligence Feeds (Medium)", url: hagezi("tif.medium"), category: .malware),
        .init(id: "hagezi-tif-mini", name: "HaGeZi Threat Intelligence Feeds (Mini)", url: hagezi("tif.mini"), category: .malware),
        .init(id: "hagezi-apple", name: "HaGeZi Apple native trackers", url: hagezi("native.apple"), category: .telemetry),
    ]
    static func hagezi(_ name: String) -> String { "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/\(name).txt" }

    /// The nine lists of Build 61, the only ones a category selected by an older build stands for.
    public static let legacyIDs: Set<String> = ["adguard-dns", "adaway", "easyprivacy", "urlhaus", "phishing-army", "spy", "stevenblack-porn", "adguard-cname", "pollock"]

    static let hz = "https://github.com/hagezi/dns-blocklists"
    public static let info: [String: CatalogInfo] = [
        "adguard-dns": .init(summary: "Ads and trackers, compiled by AdGuard for DNS filtering. Already covers most CNAME-cloaked trackers.", approxEntries: 205_000,
                             homepage: "https://github.com/AdguardTeam/AdguardSDNSFilter", licence: "GPL-3.0", breakage: .low, group: nil),
        "adaway": .init(summary: "A small ad-server list from the AdAway project.", approxEntries: 6_500,
                        homepage: "https://adaway.org", licence: "CC BY 3.0", breakage: .low, group: nil),
        "easyprivacy": .init(summary: "Tracking and analytics hosts from EasyPrivacy.", approxEntries: 43_000,
                             homepage: "https://easylist.to", licence: "CC BY-SA 3.0", breakage: .low, group: nil),
        "urlhaus": .init(summary: "Hosts serving malware, from abuse.ch URLhaus.", approxEntries: 2_600,
                         homepage: "https://gitlab.com/malware-filter/urlhaus-filter", licence: "CC0 and MIT", breakage: .minimal, group: nil),
        "phishing-army": .init(summary: "Phishing domains collected by the Phishing Army community.", approxEntries: 150_000,
                               homepage: "https://phishing.army", licence: "Free for personal use", breakage: .low, group: nil),
        "spy": .init(summary: "Microsoft Windows telemetry hosts. It does nothing for macOS itself; the Apple list below is the Mac equivalent.", approxEntries: 350,
                     homepage: "https://github.com/crazy-max/WindowsSpyBlocker", licence: "MIT", breakage: .low, group: nil),
        "stevenblack-porn": .init(summary: "Adult websites.", approxEntries: 77_000,
                                  homepage: "https://github.com/StevenBlack/hosts", licence: "MIT", breakage: .low, group: nil),
        "adguard-cname": .init(summary: "Trackers hidden behind a site's own domain (CNAME cloaking). About 92% are already in the AdGuard DNS filter.", approxEntries: 298_000,
                               homepage: "https://github.com/AdguardTeam/cname-trackers", licence: "MIT", breakage: .low, group: nil),
        "pollock": .init(summary: "Dan Pollock's long-running hosts list of ad and tracking servers.", approxEntries: 13_000,
                         homepage: "https://someonewhocares.org", licence: "Free for non-commercial use", breakage: .low, group: nil),
        "hagezi-light": .init(summary: "Ads, trackers, metrics and threats, with almost nothing that breaks sites. Pick one HaGeZi Multi tier.", approxEntries: 91_000,
                              homepage: hz, licence: "GPL-3.0", breakage: .minimal, group: "hagezi-multi"),
        "hagezi-normal": .init(summary: "Everything in Light and more. Pick one HaGeZi Multi tier.", approxEntries: 179_000,
                               homepage: hz, licence: "GPL-3.0", breakage: .low, group: "hagezi-multi"),
        "hagezi-pro": .init(summary: "Extended protection, the tier HaGeZi recommends. Pick one HaGeZi Multi tier.", approxEntries: 237_000,
                            homepage: hz, licence: "GPL-3.0", breakage: .low, group: "hagezi-multi"),
        "hagezi-proplus": .init(summary: "More aggressive than Pro: may block some legitimate sites. Pick one HaGeZi Multi tier.", approxEntries: 251_000,
                                homepage: hz, licence: "GPL-3.0", breakage: .moderate, group: "hagezi-multi"),
        "hagezi-ultimate": .init(summary: "The most aggressive tier: expect sites and app features to break and to need allow rules. Pick one HaGeZi Multi tier.", approxEntries: 275_000,
                                 homepage: hz, licence: "GPL-3.0", breakage: .high, group: "hagezi-multi"),
        "hagezi-tif": .init(summary: "Malware, phishing, scam and other live threats: the full feed. Large: it needs the most memory. Pick one size.", approxEntries: 836_000,
                            homepage: hz, licence: "GPL-3.0", breakage: .low, group: "hagezi-tif"),
        "hagezi-tif-medium": .init(summary: "The threat feed's most active entries. Pick one size.", approxEntries: 268_000,
                                   homepage: hz, licence: "GPL-3.0", breakage: .low, group: "hagezi-tif"),
        "hagezi-tif-mini": .init(summary: "The smallest version of the threat feed. Pick one size.", approxEntries: 125_000,
                                 homepage: hz, licence: "GPL-3.0", breakage: .low, group: "hagezi-tif"),
        "hagezi-apple": .init(summary: "Apple's own analytics, ads, diagnostics and crash-report hosts on macOS and iOS. Recommended for this Mac; an Apple feature may occasionally need an allow rule.", approxEntries: 100,
                              homepage: hz, licence: "GPL-3.0", breakage: .moderate, group: nil),
    ]

    /// Build 61's mapping from categories to lists, for settings saved before per-list selection.
    public static func sources(for categories: Set<FilterListCategory>) -> [FilterListSource] {
        all.filter { legacyIDs.contains($0.id) && ($0.category.map(categories.contains) ?? false) }
    }

    /// The lists a category switch turns on: Build 61's lists for its categories, HaGeZi Pro for all-in-one.
    public static func defaultLists(for c: FilterListCategory) -> [String] {
        c == .allInOne ? ["hagezi-pro"] : sources(for: [c]).map(\.id)
    }

    /// `ids` with at most one list of each group: the first one in catalog order (or `preferred`, when it is one of them) is kept.
    public static func normalized(_ ids: Set<String>, preferring preferred: String? = nil) -> Set<String> {
        var out = Set<String>(), taken = Set<String>()
        let known = all.map(\.id).filter(ids.contains)
        let ordered = preferred.map { p in known.contains(p) ? [p] + known.filter { $0 != p } : known } ?? known
        for id in ordered {
            if let g = info[id]?.group { guard !taken.contains(g) else { continue }; taken.insert(g) }
            out.insert(id)
        }
        return out
    }
}

/// Phase 2 presets. A preset is only a set of built-in lists: choosing one replaces which built-in lists are on, and never touches
/// added lists, the owner's rules, exceptions, the resolver, the protocol or the VPN. Which preset is shown is derived from the
/// selection, so a selection that matches none of them (including every selection saved by an older build) is Custom.
///
/// Compositions were chosen from measurements on 2026-12-14 (Phase 2 crosswalk §6): one HaGeZi Multi tier each (tiers are nested;
/// stacking them adds nothing), one size of the threat feed, and in Strict the AdGuard DNS filter, which overlaps Pro++ by only
/// about 40% of its names.
public enum FilterPreset: String, Sendable, CaseIterable, Identifiable {
    case light, balanced, strict, custom
    public var id: String { rawValue }
    public var title: String {
        switch self { case .light: "Light"; case .balanced: "Balanced"; case .strict: "Strict"; case .custom: "Custom" }
    }
    public var lists: Set<String>? {
        switch self {
        case .light: ["hagezi-light", "hagezi-tif-mini"]
        case .balanced: ["hagezi-pro", "hagezi-tif-medium"]
        case .strict: ["adguard-dns", "hagezi-proplus", "hagezi-tif-medium", "hagezi-apple"]
        case .custom: nil
        }
    }
    public var summary: String {
        switch self {
        case .light: "Essential protection against ads, trackers and threats, with almost nothing that breaks sites. About 216,000 entries."
        case .balanced: "Recommended for everyday use: broader ad, tracker and threat blocking with little breakage. About 505,000 entries."
        case .strict: "The strongest protection. It may block some legitimate sites or app features, which then need an allow rule. About 725,000 entries."
        case .custom: "Lists you chose yourself."
        }
    }
    /// The preset a selection of built-in lists corresponds to.
    public static func matching(_ selection: Set<String>) -> FilterPreset {
        allCases.first { $0.lists == selection } ?? .custom
    }
}
