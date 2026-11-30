import Foundation
import MCP
import Testing
@testable import FarrierCore
@testable import FarrierMCP

private let softwareUpdate = """
Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Tahoe 27.3-27D50
\tTitle: macOS Tahoe 27.3, Version: 27.3, Size: 3012345KiB, Recommended: YES, Action: restart,
* Label: Background Security Improvement 27.2.1 (a)-27C110a
\tTitle: Background Security Improvement 27.2.1 (a), Version: 27.2.1 (a), Size: 102400KiB, Recommended: YES, Action: restart,
* Label: Command Line Tools for Xcode-27.2
\tTitle: Command Line Tools for Xcode, Version: 27.2, Size: 900000KiB, Recommended: YES,
"""

private let brewJSON = """
{"formulae":[{"name":"git","installed_versions":["2.50.0"],"current_version":"2.51.0","pinned":false},
             {"name":"node@20","installed_versions":["20.1.0"],"current_version":"20.2.0","pinned":true}],
 "casks":[{"name":"firefox","installed_versions":["145.0"],"current_version":"146.0"}]}
"""

@Suite("Pending updates")
struct UpdatesTests {
    @Test func softwareUpdateIsParsed() {
        let u = UpdateParsers.softwareUpdate(softwareUpdate)
        #expect(u.map(\.source) == ["macos", "security", "other"])
        #expect(u[0].name == "macOS Tahoe 27.3" && u[0].available == "27.3" && u[0].id == "macOS Tahoe 27.3-27D50")
        #expect(u[0].restart == true && u[0].recommended == true && u[0].sizeBytes == 3_012_345 * 1_024)
        #expect(u[1].available == "27.2.1 (a)")
        #expect(u[2].restart == false)
        #expect(UpdateParsers.softwareUpdate("Software Update Tool\n\nFinding available software\nNo new software available.\n").isEmpty)
    }

    @Test func homebrewAndMasAreParsed() {
        let b = UpdateParsers.homebrew(brewJSON)!
        #expect(b.map(\.name) == ["git", "node@20", "firefox"])
        #expect(b[0].installed == "2.50.0" && b[0].available == "2.51.0" && b[0].pinned == nil)
        #expect(b[1].pinned == true && b[2].source == "homebrewCask")
        #expect(UpdateParsers.homebrew("not json") == nil)
        // Notices around the JSON, as on the VM.
        #expect(UpdateParsers.homebrew("==> Downloading Homebrew API data\n" + brewJSON + "\nWarning: taps not trusted\n")?.count == 3)
        #expect(UpdateParsers.homebrew("{\"something\": 1}") == nil)
        let m = UpdateParsers.mas("497799835 Xcode (27.1 -> 27.2)\n1295203466 Microsoft Remote Desktop (10.9 -> 10.10)\nWarning: something\n")
        #expect(m.map(\.name) == ["Xcode", "Microsoft Remote Desktop"] && m[0].id == "497799835" && m[1].available == "10.10")
    }

    @Test func collectorReportsEachSource() throws {
        let home = FakeHome()
        let brew = "\(home.root)/bin/brew"
        home.file("bin/brew", daysAgo: 0)
        chmod(brew, 0o755)
        let runner = RecordedRunner([
            "/usr/sbin/softwareupdate --list": CommandResult(status: 0, stdout: softwareUpdate),
            "\(brew) outdated --json=v2": CommandResult(status: 0, stdout: brewJSON),
        ])
        let r = UpdatesCollector.run(runner: runner, brewPaths: [brew], masPaths: ["\(home.root)/bin/mas"])
        #expect(r.updates.count == 6)
        #expect(r.sources.map(\.status) == ["checked", "checked", "not installed"])
        #expect(r.sources[2].detail?.contains("mas") == true)
        let only = UpdatesCollector.run(only: ["homebrew"], runner: runner, brewPaths: [brew], masPaths: [])
        #expect(only.sources.map(\.source) == ["homebrew"] && only.updates.count == 3)
        // softwareupdate failing doesn't hide the others.
        let failing = UpdatesCollector.run(runner: RecordedRunner(["\(brew) outdated --json=v2": CommandResult(status: 0, stdout: brewJSON)]),
                                           brewPaths: [brew], masPaths: [])
        #expect(failing.sources[0].status == "failed" && failing.updates.count == 3)
        // A non-zero exit with valid JSON still counts; a real failure says brew's own reason.
        let nonzero = UpdatesCollector.run(only: ["homebrew"], runner: RecordedRunner([
            "\(brew) outdated --json=v2": CommandResult(status: 1, stdout: brewJSON)]), brewPaths: [brew], masPaths: [])
        #expect(nonzero.sources[0].status == "checked" && nonzero.updates.count == 3)
        let broken = UpdatesCollector.run(only: ["homebrew"], runner: RecordedRunner([
            "\(brew) outdated --json=v2": CommandResult(status: 1, stdout: "", stderr: "Error: no such tap")]), brewPaths: [brew], masPaths: [])
        #expect(broken.sources[0].detail == "brew outdated: exit 1: Error: no such tap")
    }

    @Test func userToolsGetAHomeAndNoAutoUpdate() throws {
        let r = ProcessRunner.forUserTools(home: "/Users/someone", user: "someone")
        #expect(r.extraEnvironment["HOME"] == "/Users/someone" && r.extraEnvironment["HOMEBREW_NO_AUTO_UPDATE"] == "1")
        #expect(r.extraEnvironment["PATH"]?.hasPrefix("/opt/homebrew/bin:") == true)
        // The environment actually reaches the command (and LANG=C stays).
        let out = ProcessRunner(extraEnvironment: ["HOME": "/tmp/farrier-home"]).run("/usr/bin/env", [], timeout: 5)?.stdout ?? ""
        #expect(out.contains("HOME=/tmp/farrier-home") && out.contains("LANG=C"))
    }

    @Test func mcpTool() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("farrier-ctx-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        var ctx = FarrierContext(
            collectFacts: { CollectionResult(facts: [:], notes: []) }, rulePaths: [],
            plans: PlanStore(directory: dir.appendingPathComponent("plans")),
            journal: Journal(url: dir.appendingPathComponent("j.jsonl")),
            host: { "H" }, applyThroughHelper: { _ in throw OperationError("none") }, actor: "mcp:test")
        var asked: Set<String>?? = .none
        ctx.collectUpdates = { only in
            asked = .some(only)
            return UpdatesReport(updates: UpdateParsers.mas("1 App (1 -> 2)"), sources: [.init(source: "appStore", status: "checked", detail: nil)])
        }
        let r = try ToolCatalog.call("updates_list", arguments: ["sources": .array([.string("appStore")])], context: ctx)
        #expect(r.isError != true && asked == .some(["appStore"]))
        #expect(r.structuredContent?.objectValue?["updates"]?.arrayValue?.count == 1)
        #expect(try ToolCatalog.call("updates_list", arguments: ["sources": .array([.string("windows")])], context: ctx).isError == true)
        #expect(try #require(ToolCatalog.tools.first { $0.name == "updates_list" }).annotations.openWorldHint == true)
    }
}
