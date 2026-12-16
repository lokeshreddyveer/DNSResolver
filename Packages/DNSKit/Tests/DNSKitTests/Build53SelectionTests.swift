import DNSCore
import Foundation
import Persistence
import Testing

/// B53-01: turning the local filter on switched the resolver. The menu bar applied a profile without updating the window's
/// selection, and the filter switch then applied that older selection. The filter switch never changes the resolver now, and a
/// profile applied from the menu bar becomes the window's selection.
@Suite struct FilterSwitchPlanTests {
    @Test func withTheProxyCarryingDNSOnlyTheFilterIsPublishedWhateverIsSelected() {
        // The live case: Control D in use from the menu bar, Cloudflare still selected in the window.
        #expect(FilterSwitchPlan.turningOn(proxyAvailable: true, proxyCarriesDNS: true, selectionIsResolverInUse: false) == .publishFilter)
        #expect(FilterSwitchPlan.turningOn(proxyAvailable: true, proxyCarriesDNS: true, selectionIsResolverInUse: true) == .publishFilter)
    }
    @Test func theProxyStartsOnlyWithTheResolverAlreadyInUse() {
        #expect(FilterSwitchPlan.turningOn(proxyAvailable: true, proxyCarriesDNS: false, selectionIsResolverInUse: true) == .startProxyWithResolverInUse)
    }
    @Test func anotherSelectionOrNoResolverWaitsForUse() {
        #expect(FilterSwitchPlan.turningOn(proxyAvailable: true, proxyCarriesDNS: false, selectionIsResolverInUse: false) == .chooseProxyEngineOnly)
    }
    @Test func withoutAProxyEngineOnlyTheSettingIsStored() {
        for carries in [true, false] { for inUse in [true, false] {
            #expect(FilterSwitchPlan.turningOn(proxyAvailable: false, proxyCarriesDNS: carries, selectionIsResolverInUse: inUse) == .settingOnly)
        } }
    }
}

@Suite struct SelectionFollowsAppliedProfileTests {
    let known: (String, String, DNSTransport) -> ProtectionMode? = { p, v, _ in
        switch (p, v) {
        case ("cloudflare", "standard"), ("controld", "p0"): return .encrypted
        case ("cloudflare", "families"): return .filtering
        default: return nil
        }
    }
    func start() -> SelectionState {
        SelectionState(providerID: "cloudflare", variantID: "standard", transport: .https, nextDNSID: "abc123", customProfileID: nil, mode: .encrypted, engine: .proxy)
    }

    @Test func aCustomProfileBecomesTheSelectionAndNothingElseMoves() {
        let s = start().following(profileID: "C0FFEE00-0000-4000-8000-000000000001", isCustom: true, catalogMode: known)
        #expect(s.customProfileID == "C0FFEE00-0000-4000-8000-000000000001")
        #expect(s.providerID == "cloudflare" && s.variantID == "standard" && s.transport == .https && s.engine == .proxy && s.nextDNSID == "abc123")
    }
    @Test func aCatalogProfileSetsProviderTierTransportAndMode() {
        var custom = start(); custom.customProfileID = "old-custom"
        let s = custom.following(profileID: "cloudflare.families.tls", isCustom: false, catalogMode: known)
        #expect(s.customProfileID == nil && s.providerID == "cloudflare" && s.variantID == "families" && s.transport == .tls && s.mode == .filtering)
        #expect(s.engine == .proxy && s.nextDNSID == "abc123", "the engine and the configuration ID are never changed here")
    }
    @Test func anIdThatCannotBeMappedLeavesTheSelectionUnchanged() {
        for id in ["unknown.tier.https", "cloudflare.standard.carrierpigeon", "cloudflare.standard", "a.b.c.d", ""] {
            #expect(start().following(profileID: id, isCustom: false, catalogMode: known) == start(), "\(id)")
        }
    }
    @Test func followingTheSelectionItselfChangesNothing() {
        #expect(start().following(profileID: "cloudflare.standard.https", isCustom: false, catalogMode: known) == start())
    }
}
