import FarrierCore
import Foundation
import Testing

@Suite struct LaunchItemsHelperTests {
    static func item(_ plist: String, _ scope: String, _ extra: [String: FactValue] = [:]) -> FactValue {
        .object(["plist": .string(plist), "scope": .string(scope)].merging(extra) { $1 })
    }
    static let unreadable: [String: FactValue] = ["error": .string("cannot read the plist")]
    static let signed: [String: FactValue] = ["label": .string("x"), "inspected": .bool(true),
                                              "signature": .object(["valid": .bool(true), "notarized": .bool(true)])]

    @Test func fillsWhatTheCLICouldNotRead() {
        let d = "/Library/LaunchDaemons/"
        let mine: FactValue = .array([
            Self.item(d + "a.plist", "system-daemon", Self.unreadable),          // the helper read it
            Self.item(d + "b.plist", "system-daemon", Self.signed),              // the CLI read it: kept as is
            Self.item(d + "c.plist", "system-daemon", Self.unreadable),          // not a job (helper doesn't list it)
            Self.item("/Users/u/Library/LaunchAgents/d.plist", "user-agent", Self.unreadable),  // user agents: untouched
        ])
        let theirs: FactValue = .array([
            Self.item(d + "a.plist", "system-daemon", Self.signed),
            Self.item(d + "b.plist", "system-daemon", ["label": .string("from-helper")]),
        ])
        let (merged, filled, dropped) = LaunchItemsCollector.fillUnreadable(mine, from: theirs)
        #expect(filled == 1 && dropped == 1)
        let items = merged.array ?? []
        #expect(items.count == 3)
        #expect(items[0].object?["error"] == nil && items[0].object?["readByHelper"] == .bool(true))
        #expect(items[1].object?["label"] == .string("x"))   // the CLI's own reading wins
        #expect(items[2].object?["scope"] == .string("user-agent") && items[2].object?["error"] != nil)
    }

    @Test func collectionResultMergesAndDropsTheHelperFact() {
        let d = "/Library/LaunchDaemons/"
        let base = CollectionResult(
            facts: [LaunchItemsCollector.fact: .array([Self.item(d + "a.plist", "system-daemon", Self.unreadable)]),
                    "launchd.systemItems": .array([Self.item(d + "a.plist", "system-daemon", Self.signed)])],
            notes: [CollectionNote(fact: LaunchItemsCollector.fact, status: .collected, source: "/Library/LaunchDaemons", detail: "1 item(s)"),
                    CollectionNote(fact: "launchd.systemItems", status: .collected, source: "helper", detail: nil)])
        let r = base.withPrivilegedLaunchItems()
        #expect(r.facts["launchd.systemItems"] == nil)
        #expect(r.facts[LaunchItemsCollector.fact]?.array?.first?.object?["readByHelper"] == .bool(true))
        let note = r.notes.first { $0.fact == LaunchItemsCollector.fact }
        #expect(note?.detail == "1 item(s); 1 read through the helper")
        #expect(!r.notes.contains { $0.fact == "launchd.systemItems" })

        // Without the helper's fact, nothing changes (its note, saying why, stays).
        let noHelper = CollectionResult(facts: [LaunchItemsCollector.fact: .array([])],
                                        notes: [CollectionNote(fact: "launchd.systemItems", status: .unavailable, source: "helper", detail: "not running")])
        #expect(noHelper.withPrivilegedLaunchItems().notes.count == 1)
    }

    @Test func thePostureRuleNowPassesForItemsTheHelperRead() throws {
        // The VM's case: JumpCloud plists readable by root only made posture.core.unsigned-launch-items unknown.
        let d = "/Library/LaunchDaemons/"
        let collected = CollectionResult(
            facts: [LaunchItemsCollector.fact: .array([Self.item(d + "com.jumpcloud.darwin-agent.plist", "system-daemon", Self.unreadable)]),
                    "launchd.systemItems": .array([Self.item(d + "com.jumpcloud.darwin-agent.plist", "system-daemon", Self.signed)])],
            notes: []).withPrivilegedLaunchItems()
        let item = try #require(collected.facts[LaunchItemsCollector.fact]?.array?.first?.object)
        #expect(item["signature"]?.object?["notarized"] == .bool(true) && item["inspected"] == .bool(true))
    }
}
