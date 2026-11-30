import Foundation
import MCP
import Testing
@testable import FarrierCore
@testable import FarrierHelperKit
@testable import FarrierMCP

private func report(_ items: [PendingUpdate]) -> UpdatesReport {
    UpdatesReport(updates: items, sources: [.init(source: "homebrew", status: "checked", detail: nil)])
}

private let pending: [PendingUpdate] = {
    var macos = PendingUpdate(source: "macos", name: "macOS Tahoe 27.3", installed: nil, available: "27.3", id: "macOS Tahoe 27.3-27D50")
    macos.restart = true
    var pinned = PendingUpdate(source: "homebrew", name: "node@20", installed: "20.1", available: "20.2", id: "node@20")
    pinned.pinned = true
    return [
        macos,
        PendingUpdate(source: "homebrew", name: "git", installed: "2.50", available: "2.51", id: "git"),
        PendingUpdate(source: "homebrewCask", name: "osaurus", installed: "0.23.0", available: "1.0.15", id: "osaurus"),
        PendingUpdate(source: "appStore", name: "Xcode", installed: "27.1", available: "27.2", id: "497799835"),
        PendingUpdate(source: "apps", name: "Levo", installed: "1.0", available: "1.1", id: "co.levo"),
        pinned,
    ]
}()

@Suite("Update plans")
struct UpdatePlanTests {
    @Test func homebrewAndAppStoreArePlannedTheRestExplained() throws {
        let (plan, skipped) = Planner.planUpdates(report: report(pending), host: "H")
        let p = try #require(plan)
        #expect(p.items.map(\.action) == ["update.homebrew", "update.homebrewCask", "update.appStore"])
        #expect(p.tier == .t2 && !p.needsApproval)
        #expect(p.items[1].description == "Upgrade the Homebrew cask: osaurus")
        #expect(try Plan.decodeCanonical(p.canonicalData()) == p)
        let reasons = Dictionary(uniqueKeysWithValues: skipped.map { ($0.ruleID, $0.reason) })
        #expect(reasons["macOS Tahoe 27.3"]?.contains("sudo softwareupdate --install 'macOS Tahoe 27.3-27D50'") == true)
        #expect(reasons["macOS Tahoe 27.3"]?.contains("restarts the Mac") == true)
        #expect(reasons["Levo"]?.contains("Check for Updates") == true)
        #expect(reasons["node@20"]?.contains("pinned") == true)

        let only = Planner.planUpdates(report: report(pending), names: ["git", "497799835", "nope"], host: "H")
        #expect(only.plan?.items.map(\.ruleID) == ["git", "Xcode"])
        #expect(only.skipped.contains { $0.ruleID == "nope" && $0.reason.contains("no pending update") })
    }

    @Test func updateNamesAreChecked() {
        #expect(throws: PlanError.self) { try UpdateItemRules.validate("update.homebrew", ["name": "--force"]) }
        #expect(throws: PlanError.self) { try UpdateItemRules.validate("update.homebrew", ["name": "git; rm -rf /"]) }
        #expect(throws: PlanError.self) { try UpdateItemRules.validate("update.appStore", ["name": "Xcode"]) }
        #expect(throws: PlanError.self) { try UpdateItemRules.validate("update.homebrew", ["name": "a", "x": "y"]) }
        #expect((try? UpdateItemRules.validate("update.homebrew", ["name": "homebrew/cask/firefox"])) == "homebrew/cask/firefox")
        #expect((try? UpdateItemRules.validate("update.homebrew", ["name": "python@3.13"])) == "python@3.13")
    }

    @Test func applyRechecksAndRunsTheUpgrade() throws {
        let plan = try #require(Planner.planUpdates(report: report(pending), host: "H").plan)
        // Since planning: git got updated elsewhere; osaurus and Xcode are still pending.
        let current = report(pending.filter { $0.name != "git" })
        let runner = RecordedRunner([
            "/brew upgrade --cask osaurus": CommandResult(status: 0, stdout: "==> Upgrading osaurus"),
            "/mas upgrade 497799835": CommandResult(status: 1, stdout: "", stderr: "Error: not signed in"),
        ])
        let r = UpdateApplier.apply(plan, current: current, runner: runner, brew: "/brew", mas: "/mas")
        #expect(r.map(\.outcome) == [.refused, .applied, .failed])
        #expect(r[0].detail.contains("no longer pending") && r[1].detail == "updated 0.23.0 → 1.0.15")
        #expect(r[2].detail.contains("not signed in"))
        // brew's progress before the error is left out, on one line.
        #expect(UpdateApplier.errorSummary("  0.23.0 -> 1.0.15\n==> Purging files\n\nWarning: Temporary files retained\nError: osaurus: It seems the App source '/Applications/osaurus.app' is not there.\n")
                == "Error: osaurus: It seems the App source '/Applications/osaurus.app' is not there.")
        #expect(UpdateApplier.errorSummary("progress\nlast line\n") == "last line")
        // mas missing: that item fails, the others still run.
        #expect(UpdateApplier.apply(plan, current: current, runner: runner, brew: "/brew", mas: nil).last?.detail == "mas isn't installed")
    }

    @Test func mcpPlanAndApply() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("farrier-ctx-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        var ctx = FarrierContext(
            collectFacts: { CollectionResult(facts: [:], notes: []) }, rulePaths: [],
            plans: PlanStore(directory: dir.appendingPathComponent("plans")),
            journal: Journal(url: dir.appendingPathComponent("j.jsonl")),
            host: { "H" }, applyThroughHelper: { _ in throw OperationError("the helper must not be asked") }, actor: "mcp:test")
        ctx.collectUpdates = { _ in report(pending) }
        ctx.updateTools = { ("/brew", nil, RecordedRunner(["/brew upgrade git": CommandResult(status: 0, stdout: "")])) }
        let planned = try ToolCatalog.call("updates_plan", arguments: ["names": .array([.string("git")])], context: ctx)
        let planID = try #require(planned.structuredContent?.objectValue?["plan"]?.objectValue?["id"]?.stringValue)
        let applied = try ToolCatalog.call("apply_plan", arguments: ["planID": .string(planID)], context: ctx)
        #expect(applied.isError != true)
        #expect(applied.structuredContent?.objectValue?["results"]?.arrayValue?.first?.objectValue?["outcome"]?.stringValue == "applied")
        #expect(try ctx.journal.entries().map(\.record.outcome) == ["planned", "applied"])
        // Only instructions: no plan, and the reasons say how.
        let manual = try Operations.updatesPlan(ctx, names: ["macOS Tahoe 27.3"])
        #expect(manual.plan == nil && manual.skipped.first?.reason.contains("softwareupdate") == true)
    }
}
