@testable import FarrierCore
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
            notes: [CollectionNote(fact: LaunchItemsCollector.fact, status: .collected, source: "/Library/LaunchDaemons", detail: "1 item(s), 1 not fully checked"),
                    CollectionNote(fact: "launchd.systemItems", status: .collected, source: "helper", detail: nil)])
        let r = base.withPrivilegedLaunchItems()
        #expect(r.facts["launchd.systemItems"] == nil)
        #expect(r.facts[LaunchItemsCollector.fact]?.array?.first?.object?["readByHelper"] == .bool(true))
        let note = r.notes.first { $0.fact == LaunchItemsCollector.fact }
        #expect(note?.detail == "1 item(s); 1 read through the helper")

        // Only a placeholder the helper doesn't list: it's dropped, and the total says 0 (PR #50 review).
        let placeholder = CollectionResult(
            facts: [LaunchItemsCollector.fact: .array([Self.item(d + "p.plist", "system-daemon", Self.unreadable)]),
                    "launchd.systemItems": .array([])],
            notes: [CollectionNote(fact: LaunchItemsCollector.fact, status: .collected, source: "/Library/LaunchDaemons", detail: "1 item(s), 1 not fully checked")])
            .withPrivilegedLaunchItems()
        #expect(placeholder.facts[LaunchItemsCollector.fact]?.array?.isEmpty == true)
        #expect(placeholder.notes.first?.detail == "0 item(s); 0 read through the helper, 1 without a program dropped")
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

final class Probe: @unchecked Sendable {
    private let lock = NSLock()
    private var list: [String] = []
    func add(_ p: String) { lock.lock(); list.append(p); lock.unlock() }
    var paths: [String] { lock.lock(); defer { lock.unlock() }; return list }
}

@Suite struct LaunchItemsWorkingDirectoryTests {
    // The VM's com.jumpcloud.agent-updater: `bin/jumpcloud-agent-updater`, which launchd runs from WorkingDirectory.
    let exists: (String) -> Bool = { ["/opt/jc/bin/jumpcloud-agent-updater", "/usr/bin/true"].contains($0) }

    @Test func relativeProgramIsResolvedInWorkingDirectory() {
        let plist: [String: FactValue] = ["Program": .string("bin/jumpcloud-agent-updater"), "WorkingDirectory": .string("/opt/jc")]
        let r = LaunchItemsCollector.program(from: plist, fileExists: exists)
        #expect(r.program == "/opt/jc/bin/jumpcloud-agent-updater" && r.problem == nil)
        // The same through ProgramArguments.
        let args: [String: FactValue] = ["ProgramArguments": .array([.string("bin/jumpcloud-agent-updater"), .string("-x")]),
                                         "WorkingDirectory": .string("/opt/jc")]
        #expect(LaunchItemsCollector.program(from: args, fileExists: exists).program == "/opt/jc/bin/jumpcloud-agent-updater")
    }

    @Test func aWorkingDirectoryInAProtectedFolderIsNeverProbed() {
        let home = "/Users/u"
        let probed = Probe()
        let collector = LaunchItemsCollector(
            home: home, locations: [.init(path: "/Library/LaunchDaemons", scope: "system-daemon")],
            fileExists: { path in probed.add(path); return path == "/Library/LaunchDaemons" || path.hasSuffix(".plist") },
            readFile: { _ in Data(#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>x</string><key>Program</key><string>bin/agent</string><key>WorkingDirectory</key><string>/Users/u/Documents/tools</string></dict></plist>"#.utf8) },
            listDirectory: { _ in ["x.plist"] })
        var cache: [String: CodeSignatureInfo?] = [:]
        let item = collector.item(plist: "/Library/LaunchDaemons/x.plist", scope: "system-daemon", cache: &cache)
        #expect(item?.object?["error"]?.string?.contains("privacy-protected") == true)
        #expect(!probed.paths.contains { $0.hasPrefix(home + "/Documents") })
    }

    @Test func relativeProgramWithoutAUsableWorkingDirectoryStaysUnresolved() {
        let none = LaunchItemsCollector.program(from: ["Program": .string("bin/x")], fileExists: exists)
        #expect(none.program == nil && none.problem?.contains("has no WorkingDirectory") == true)
        // A missing program is joined, not probed: `item` checks protected folders, then existence (PR #50 review).
        let missing = LaunchItemsCollector.program(from: ["Program": .string("bin/x"), "WorkingDirectory": .string("/opt/jc")], fileExists: exists)
        #expect(missing.program == "/opt/jc/bin/x" && missing.problem == nil)
        // A relative WorkingDirectory isn't trusted.
        let rel = LaunchItemsCollector.program(from: ["Program": .string("bin/jumpcloud-agent-updater"), "WorkingDirectory": .string("opt/jc")], fileExists: exists)
        #expect(rel.program == nil)
        // A bare name still searches the binary folders, whatever the WorkingDirectory.
        #expect(LaunchItemsCollector.program(from: ["Program": .string("true"), "WorkingDirectory": .string("/opt/jc")], fileExists: exists).program == "/usr/bin/true")
    }
}
