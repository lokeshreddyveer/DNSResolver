import Foundation
import Testing
@testable import Persistence

/// Build 56: a new install starts on the DNS proxy engine; saved selections keep the engine they were saved with.
@Suite struct DefaultEngineTests {
    private func store() -> (SelectionStore, UserDefaults) {
        let d = UserDefaults(suiteName: "DefaultEngineTests.\(UUID().uuidString)")!
        return (SelectionStore(defaults: d), d)
    }

    @Test func aNewInstallStartsOnTheDNSProxy() {
        let (s, _) = store()
        #expect(s.load().engine == .proxy)
        #expect(SelectionState().engine == .proxy)
    }

    @Test func aSavedNativeChoiceIsKept() {
        let (s, _) = store()
        var sel = SelectionState(); sel.engine = .native
        s.save(sel)
        #expect(s.load().engine == .native)
    }

    @Test func aSelectionSavedBeforeEnginesExistedStaysNative() throws {
        let (s, d) = store()
        let legacy = #"{"providerID":"quad9","variantID":"standard","transport":"https"}"#
        d.set(Data(legacy.utf8), forKey: "selection.v1")
        let loaded = s.load()
        #expect(loaded.providerID == "quad9")
        #expect(loaded.engine == .native, "an update never moves an existing user's DNS onto another engine")
    }
}
