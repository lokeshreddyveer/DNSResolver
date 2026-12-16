import AppKit
import DNSFilterCore
import DesignSystem
import SwiftUI

// Phase 2, batch E: rule groups and weekly schedules. Every change here is a settings change: a group's rules are compiled into
// the policy whatever its state, so switching a group, or editing a schedule, sends only the settings; the DNS proxy works out
// on its own, from the local clock, when each group and scheduled list applies (also with the app closed).

extension FilterManager {
    /// The schedules that can be applied (a schedule without a valid time is kept for editing but applies nowhere).
    var usableSchedules: [WeeklySchedule] { settings.schedules.filter(\.isValid) }

    /// Adds an empty group, switched on. Returns why not, or nil.
    func addRuleGroup() -> String? {
        guard settings.ruleGroups.count < RuleGroup.maxGroups else { return "At most \(RuleGroup.maxGroups) rule groups." }
        let n = (1...).first { i in !settings.ruleGroups.contains { $0.name == "Group \(i)" } } ?? 1
        settings.ruleGroups.append(RuleGroup(name: "Group \(n)", state: .on))
        return nil
    }
    func removeRuleGroup(_ id: String) { settings.ruleGroups.removeAll { $0.id == id } }
    func updateRuleGroup(_ id: String, _ change: (inout RuleGroup) -> Void) {
        guard let i = settings.ruleGroups.firstIndex(where: { $0.id == id }) else { return }
        var g = settings.ruleGroups[i]; change(&g)
        g.name = String(g.name.prefix(RuleGroup.maxNameLength))
        if g != settings.ruleGroups[i] { settings.ruleGroups[i] = g }
    }

    /// Adds a schedule (weekdays, 9:00 to 17:00, to start from) and returns its id, or nil at the limit.
    @discardableResult func addSchedule() -> String? {
        guard settings.schedules.count < FilterSettings.maxSchedules else { return nil }
        let n = (1...).first { i in !settings.schedules.contains { $0.name == "Schedule \(i)" } } ?? 1
        let s = WeeklySchedule(name: "Schedule \(n)", windows: [ScheduleWindow(days: [2, 3, 4, 5, 6], start: 540, end: 1020)])
        settings.schedules.append(s)
        return s.id
    }
    /// Removes a schedule. Groups that followed it are switched off and lists that followed it apply always again, in one change.
    func removeSchedule(_ id: String) {
        var s = settings
        s.schedules.removeAll { $0.id == id }
        for i in s.ruleGroups.indices { if case .scheduled(id) = s.ruleGroups[i].state { s.ruleGroups[i].state = .off } }
        s.listSchedules = s.listSchedules.filter { $0.value != id }
        settings = s
    }
    func updateSchedule(_ id: String, _ change: (inout WeeklySchedule) -> Void) {
        guard let i = settings.schedules.firstIndex(where: { $0.id == id }) else { return }
        var s = settings.schedules[i]; change(&s)
        s.name = String(s.name.prefix(RuleGroup.maxNameLength))
        s.windows = Array(s.windows.prefix(WeeklySchedule.maxWindows))
        if s != settings.schedules[i] { settings.schedules[i] = s }
    }
    /// A list applies only during `schedule`, or always when nil.
    func setListSchedule(_ listID: String, _ schedule: String?) {
        if let schedule { settings.listSchedules[listID] = schedule } else { settings.listSchedules.removeValue(forKey: listID) }
    }
}

/// Words and times for schedules, in the owner's locale and calendar.
enum ScheduleText {
    /// Weekdays in the order the owner's calendar starts its week, as Calendar weekday numbers (1 Sunday … 7 Saturday).
    static var orderedDays: [Int] {
        let first = Calendar.current.firstWeekday
        return (0..<7).map { (first - 1 + $0) % 7 + 1 }
    }
    static func shortDay(_ d: Int) -> String { Calendar.current.veryShortStandaloneWeekdaySymbols[d - 1] }
    static func dayName(_ d: Int) -> String { Calendar.current.standaloneWeekdaySymbols[d - 1] }

    /// 0…1440 minutes as a local time of day ("09:00", "9:00 AM").
    static func time(_ minutes: Int) -> String {
        let ref = reference(minutes % 1440)
        return ref.formatted(date: .omitted, time: .shortened)
    }
    /// A day with no daylight-saving change, at `minutes` past local midnight: only its time of day is used.
    static func reference(_ minutes: Int) -> Date {
        let cal = Calendar.current
        let day = cal.date(from: DateComponents(year: 2001, month: 1, day: 10)) ?? Date(timeIntervalSinceReferenceDate: 0)
        return cal.date(byAdding: .minute, value: minutes, to: cal.startOfDay(for: day)) ?? day
    }
    static func minutes(_ date: Date) -> Int {
        let c = Calendar.current.dateComponents([.hour, .minute], from: date)
        return (c.hour ?? 0) * 60 + (c.minute ?? 0)
    }

    static func describe(_ w: ScheduleWindow) -> String {
        let days = orderedDays.filter(w.days.contains)
        let dayText: String
        switch Set(days) {
        case Set(1...7): dayText = "Every day"
        case [2, 3, 4, 5, 6]: dayText = "Weekdays"
        case [1, 7]: dayText = "Weekends"
        default: dayText = days.map { Calendar.current.shortStandaloneWeekdaySymbols[$0 - 1] }.joined(separator: ", ")
        }
        if w.start == 0 && w.end == 1440 { return dayText + ", all day" }
        return "\(dayText), \(time(w.start)) to \(time(w.end))\(w.overnight ? " the next day" : "")"
    }

    /// "on now, until 17:00" or "off now, from Mon 09:00", at `now`.
    static func state(_ windows: [ScheduleWindow], at now: Date) -> String {
        let cal = Calendar.current
        let on = ScheduleMath.isActive(windows, at: now, calendar: cal)
        // A boundary where one window ends as the next begins changes nothing: the first one that does is shown.
        var t = now, found: Date?
        for _ in 0..<32 {
            guard let n = ScheduleMath.nextChange(windows, after: t, calendar: cal) else { break }
            if ScheduleMath.isActive(windows, at: n, calendar: cal) != on { found = n; break }
            t = n
        }
        guard let next = found else { return on ? "on all the time" : "off now" }
        let when = cal.isDate(next, inSameDayAs: now) ? next.formatted(date: .omitted, time: .shortened)
            : next.formatted(.dateTime.weekday(.abbreviated).hour().minute())
        return on ? "on now, until \(when)" : "off now, from \(when)"
    }

    /// The next few moments at which `windows` switch, for a view that shows the state (redrawn only then, never on a timer).
    static func boundaries(_ windows: [ScheduleWindow], from now: Date) -> [Date] {
        var out: [Date] = [], t = now
        for _ in 0..<4 {
            guard let n = ScheduleMath.nextChange(windows, after: t, calendar: .current) else { break }
            out.append(n); t = n
        }
        return out
    }
}

/// Text that follows a schedule's state, redrawn only at its next boundaries.
struct ScheduleStateText: View {
    let prefix: String
    let windows: [ScheduleWindow]
    var body: some View {
        TimelineView(.explicit(ScheduleText.boundaries(windows, from: Date()))) { ctx in
            Text(prefix + ScheduleText.state(windows, at: ctx.date))
        }
    }
}

// MARK: Rule groups

struct RuleGroupsCard: View {
    @Environment(AppModel.self) private var model
    @State private var error: String?
    private var f: FilterManager { model.filter }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                SectionTitle("Rule groups")
                Spacer()
                Button { error = f.addRuleGroup() } label: { Label("New group", systemImage: "plus") }
                    .buttonStyle(QuietButtonStyle()).accessibilityIdentifier("addRuleGroup")
            }
            if f.settings.ruleGroups.isEmpty {
                note("Keep related rules together and switch them as one: on, off, on for a while, or during a schedule. They use the same syntax as your rules.")
            }
            ForEach(f.settings.ruleGroups) { g in groupRow(g) }
            if let error { Text(error).font(.system(size: 11)).foregroundStyle(Tone.bad.color) }
        }
        .frame(maxWidth: .infinity, alignment: .leading).glassCard()
    }

    private func groupRow(_ g: RuleGroup) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                TextField("Group name", text: Binding(get: { g.name }, set: { v in f.updateRuleGroup(g.id) { $0.name = v } }))
                    .textFieldStyle(CinematicFieldStyle()).frame(maxWidth: 240)
                    .accessibilityLabel("Name of the rule group").accessibilityIdentifier("groupName.\(g.name)")
                Spacer(minLength: 8)
                stateMenu(g)
                Menu {
                    Button("Delete group", role: .destructive) { f.removeRuleGroup(g.id) }
                } label: { FilterListsView.menuGlyph("Actions for \(g.name)", size: 15) }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().help("Actions for \(g.name)")
                .accessibilityLabel("Actions for \(g.name)")
            }
            TextEditor(text: Binding(get: { g.rules }, set: { v in f.updateRuleGroup(g.id) { $0.rules = v } }))
                .font(.system(size: 12, design: .monospaced)).scrollContentBackground(.hidden)
                .frame(minHeight: 70).padding(8)
                .background(.black.opacity(0.25), in: RoundedRectangle(cornerRadius: 10))
                .overlay(alignment: .topLeading) {
                    if g.rules.isEmpty {
                        Text(verbatim: "||games.example^").font(.system(size: 12, design: .monospaced)).foregroundStyle(.white.opacity(0.25))
                            .padding(.leading, 13).padding(.top, 8).allowsHitTesting(false).accessibilityHidden(true)
                    }
                }
                .accessibilityLabel("Rules in \(g.name)").accessibilityIdentifier("groupRules.\(g.name)").technicalTextInput()
            if let issues = f.groupRuleIssues[g.id], let first = issues.first {
                Label(issues.count == 1 ? first.message : "\(first.message) (and \(issues.count - 1) more)",
                      systemImage: first.kind == .invalid ? "xmark.octagon" : "exclamationmark.triangle")
                    .font(.system(size: 11)).foregroundStyle(first.kind == .invalid ? Tone.bad.color : Tone.warn.color)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(10).background(RoundedRectangle(cornerRadius: 10).fill(.white.opacity(0.04)))
        .accessibilityElement(children: .contain).accessibilityLabel("Rule group \(g.name)")
    }

    private func stateMenu(_ g: RuleGroup) -> some View {
        let schedules = f.usableSchedules
        // The label (and what VoiceOver reads) follows the state; it is redrawn only when the state can change, never on a timer.
        return TimelineView(.explicit(boundaries(g))) { ctx in
            Menu {
                Button("Off") { set(g, .off) }
                Button("On") { set(g, .on) }
                Divider()
                ForEach([("On for 1 hour", 3600.0), ("On for 8 hours", 28_800.0), ("On for 24 hours", 86_400.0)], id: \.1) { title, secs in
                    Button(title) { set(g, .until(date: Date().addingTimeInterval(secs))) }
                }
                Divider()
                if schedules.isEmpty {
                    Button("During a new schedule") { if let id = f.addSchedule() { set(g, .scheduled(id: id)) } }
                } else {
                    ForEach(schedules) { s in Button("During \(s.name)") { set(g, .scheduled(id: s.id)) } }
                }
            } label: { Text(stateTitle(g, at: ctx.date)).lineLimit(1).truncationMode(.middle) }
            .menuStyle(.borderlessButton).fixedSize(horizontal: false, vertical: true).frame(maxWidth: 300)
            .padding(.horizontal, 12).frame(height: 28).background(Capsule().fill(.white.opacity(0.08)))
            .help(stateTitle(g, at: ctx.date))
            .accessibilityLabel("When \(g.name) applies").accessibilityValue(stateTitle(g, at: ctx.date))
            .accessibilityIdentifier("groupState.\(g.name)")
        }
    }

    private func set(_ g: RuleGroup, _ s: RuleGroup.State) { f.updateRuleGroup(g.id) { $0.state = s } }

    private func boundaries(_ g: RuleGroup) -> [Date] {
        switch g.state {
        case .off, .on: return []
        case .until(let d): return [d]
        case .scheduled(let id): return f.settings.schedule(id).map { ScheduleText.boundaries($0.windows, from: Date()) } ?? []
        }
    }

    private func stateTitle(_ g: RuleGroup, at now: Date) -> String {
        switch g.state {
        case .off: return "Off"
        case .on: return "On"
        case .until(let d):
            guard d > now else { return "Off (ended)" }
            return "On until " + (Calendar.current.isDate(d, inSameDayAs: now) ? d.formatted(date: .omitted, time: .shortened)
                                                                                 : d.formatted(.dateTime.weekday(.abbreviated).hour().minute()))
        case .scheduled(let id):
            guard let s = f.settings.schedule(id) else { return "Off (no valid schedule)" }
            return "\(s.name): " + ScheduleText.state(s.windows, at: now)
        }
    }

    private func note(_ t: String) -> some View {
        Text(t).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).fixedSize(horizontal: false, vertical: true)
    }
}

// MARK: Schedules

struct SchedulesCard: View {
    @Environment(AppModel.self) private var model
    private var f: FilterManager { model.filter }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                SectionTitle("Schedules")
                Spacer()
                Button { f.addSchedule() } label: { Label("New schedule", systemImage: "plus") }
                    .buttonStyle(QuietButtonStyle()).disabled(f.settings.schedules.count >= FilterSettings.maxSchedules)
                    .accessibilityIdentifier("addSchedule")
            }
            if f.settings.schedules.isEmpty {
                note("A schedule is a set of weekly times. Apply one to a rule group here, or to a list from its actions menu. Times follow this Mac's clock and time zone, including daylight-saving changes, and keep working while the app is closed.")
            }
            ForEach(f.settings.schedules) { s in scheduleRow(s) }
        }
        .frame(maxWidth: .infinity, alignment: .leading).glassCard()
    }

    private func scheduleRow(_ s: WeeklySchedule) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                TextField("Schedule name", text: Binding(get: { s.name }, set: { v in f.updateSchedule(s.id) { $0.name = v } }))
                    .textFieldStyle(CinematicFieldStyle()).frame(maxWidth: 240)
                    .accessibilityLabel("Name of the schedule").accessibilityIdentifier("scheduleName.\(s.name)")
                Spacer(minLength: 8)
                if s.isValid {
                    ScheduleStateText(prefix: "", windows: s.windows).font(.system(size: 11)).foregroundStyle(.white.opacity(0.6))
                } else {
                    Text("Needs a day and a time").font(.system(size: 11)).foregroundStyle(Tone.warn.color)
                }
                Menu {
                    Button("Delete schedule", role: .destructive) { f.removeSchedule(s.id) }
                } label: { FilterListsView.menuGlyph("Actions for \(s.name)", size: 15) }
                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize().help("Actions for \(s.name)")
                .accessibilityLabel("Actions for \(s.name)")
            }
            ForEach(Array(s.windows.enumerated()), id: \.offset) { i, w in windowRow(s, i, w) }
            HStack(spacing: 12) {
                Button { f.updateSchedule(s.id) { $0.windows.append(ScheduleWindow(days: [2, 3, 4, 5, 6], start: 540, end: 1020)) } } label: { Label("Add a time", systemImage: "plus") }
                    .buttonStyle(QuietButtonStyle()).disabled(s.windows.count >= WeeklySchedule.maxWindows)
                    .accessibilityIdentifier("addWindow.\(s.name)")
                if let used = usedBy(s) { Text(used).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).lineLimit(2) }
            }
        }
        .padding(10).background(RoundedRectangle(cornerRadius: 10).fill(.white.opacity(0.04)))
        .accessibilityElement(children: .contain).accessibilityLabel("Schedule \(s.name)")
    }

    private func windowRow(_ s: WeeklySchedule, _ i: Int, _ w: ScheduleWindow) -> some View {
        func change(_ c: @escaping (inout ScheduleWindow) -> Void) { f.updateSchedule(s.id) { if $0.windows.indices.contains(i) { c(&$0.windows[i]) } } }
        let allDay = w.start == 0 && w.end == 1440
        return ViewThatFits(in: .horizontal) {
            HStack(spacing: 10) { days(w, change); times(w, allDay, change); remove(s, i) }
            VStack(alignment: .leading, spacing: 6) { days(w, change); HStack(spacing: 10) { times(w, allDay, change); remove(s, i) } }
        }
        .accessibilityElement(children: .contain).accessibilityLabel(ScheduleText.describe(w))
    }

    private func days(_ w: ScheduleWindow, _ change: @escaping (@escaping (inout ScheduleWindow) -> Void) -> Void) -> some View {
        HStack(spacing: 3) {
            ForEach(ScheduleText.orderedDays, id: \.self) { d in
                let on = w.days.contains(d)
                Button(ScheduleText.shortDay(d)) { change { if on { $0.days.remove(d) } else { $0.days.insert(d) } } }
                    .buttonStyle(PillToggleStyle(on: on))
                    .accessibilityLabel(ScheduleText.dayName(d)).accessibilityValue(on ? "included" : "not included")
                    .accessibilityAddTraits(on ? .isSelected : [])
            }
        }
    }

    @ViewBuilder private func times(_ w: ScheduleWindow, _ allDay: Bool, _ change: @escaping (@escaping (inout ScheduleWindow) -> Void) -> Void) -> some View {
        HStack(spacing: 6) {
            Toggle("All day", isOn: Binding(get: { allDay }, set: { v in change { $0.start = v ? 0 : 540; $0.end = v ? 1440 : 1020 } }))
                .toggleStyle(.checkbox).font(.system(size: 12)).fixedSize()
            if !allDay {
                DatePicker("From", selection: Binding(get: { ScheduleText.reference(w.start) }, set: { d in change { $0.start = ScheduleText.minutes(d) } }),
                           displayedComponents: .hourAndMinute).labelsHidden().datePickerStyle(.field).fixedSize()
                    .accessibilityLabel("From")
                Text("to").font(.system(size: 12)).foregroundStyle(.white.opacity(0.6))
                // Midnight as an end means the end of the day.
                DatePicker("To", selection: Binding(get: { ScheduleText.reference(w.end % 1440) }, set: { d in change { let m = ScheduleText.minutes(d); $0.end = m == 0 ? 1440 : m } }),
                           displayedComponents: .hourAndMinute).labelsHidden().datePickerStyle(.field).fixedSize()
                    .accessibilityLabel("To")
                if w.overnight { Text("next day").font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)) }
                if w.start == w.end { Text("Start and end are the same").font(.system(size: 11)).foregroundStyle(Tone.warn.color) }
            }
        }
    }

    private func remove(_ s: WeeklySchedule, _ i: Int) -> some View {
        IconButton("minus.circle", label: "Remove this time") { f.updateSchedule(s.id) { if $0.windows.indices.contains(i) { $0.windows.remove(at: i) } } }
    }

    private func usedBy(_ s: WeeklySchedule) -> String? {
        let groups = f.settings.ruleGroups.filter { if case .scheduled(s.id) = $0.state { true } else { false } }.map(\.name)
        let lists = f.settings.activeSources.filter { f.settings.listSchedules[$0.id] == s.id }.map(\.name)
        let all = groups + lists
        return all.isEmpty ? nil : "Used by " + all.formatted(.list(type: .and))
    }

    private func note(_ t: String) -> some View {
        Text(t).font(.system(size: 11)).foregroundStyle(.white.opacity(0.5)).fixedSize(horizontal: false, vertical: true)
    }
}
