import DNSFilterCore
import Testing

/// Build 34 audit B34-03: a settings-only edit never discards an unacknowledged list change.
@Suite struct ListIntentTests {
    @Test func aToggleAfterAListEditStillRebuilds() {
        var i = ListIntent()
        #expect(i.nextAction == .pushSettingsOnly)
        i.listsEdited()                                              // a list or custom rule changed…
        // …then a toggle arrives (it edits no list, so nothing here changes): the list change is still owed.
        #expect(i.nextAction == .rebuild)
    }
    @Test func aBuildMadeBeforeALaterEditDoesNotClearIt() {
        var i = ListIntent()
        i.listsEdited(); let first = i.snapshot
        i.listsEdited()                                              // an edit while the first build was running
        i.acknowledged(first)
        #expect(i.isDirty && i.nextAction == .rebuild)
        i.acknowledged(i.snapshot)
        #expect(!i.isDirty && i.nextAction == .pushSettingsOnly)
    }
    @Test func aFailedOrSupersededBuildLeavesTheChangeOwed() {
        var i = ListIntent()
        i.listsEdited()
        // nothing acknowledged (the push failed, or was superseded): still dirty, so the next attempt rebuilds
        #expect(i.isDirty)
    }
    @Test func anAcknowledgementNeverRunsAhead() {
        var i = ListIntent()
        i.acknowledged(99)
        #expect(i.published == 0)
        i.listsEdited(); i.acknowledged(5)
        #expect(i.published == 1 && !i.isDirty)
    }
}
