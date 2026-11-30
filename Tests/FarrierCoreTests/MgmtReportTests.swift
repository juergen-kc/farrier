import FarrierCore
import FarrierHelperKit
import FarrierMCP
import Foundation
import Testing

@Suite struct MgmtReportTests {
    static func finding(_ id: String, _ status: Finding.Status) -> Finding {
        // Finding has no public initializer: decode one, as posture_check returns it.
        let json = #"{"ruleID":"\#(id)","title":"t","severity":"medium","status":"\#(status.rawValue)","managed":false,"#
            + #""managementUnknown":false,"fixable":false,"mappings":{}}"#
        return try! JSONDecoder().decode(Finding.self, from: Data(json.utf8))
    }
    static let at = ISO8601DateFormatter().date(from: "2026-11-30T21:00:00Z")!

    @Test func parametersAndValidation() throws {
        let p = MgmtReport.parameters(adapter: "jumpcloud", findings: [Self.finding("posture.core.firewall", .fail),
                                                                       Self.finding("posture.core.filevault", .fail),
                                                                       Self.finding("posture.core.sip", .pass),
                                                                       Self.finding("posture.core.x", .unknown)], checkedAt: Self.at)
        #expect(p == ["adapter": "jumpcloud", "posture": "fail", "failing": "posture.core.filevault,posture.core.firewall",
                      "failCount": "2", "checkedAt": "2026-11-30T21:00:00Z"])
        let r = try MgmtReport.validate(p)
        #expect(r.attributes.map(\.name) == ["farrierPosture", "farrierFailCount", "farrierFailing", "farrierCheckedAt"])
        #expect(r.attributes.map(\.value) == ["fail", "2", "posture.core.filevault,posture.core.firewall", "2026-11-30T21:00:00Z"])

        let pass = MgmtReport.parameters(adapter: "jumpcloud", findings: [Self.finding("a", .pass)], checkedAt: Self.at)
        #expect(pass["posture"] == "pass" && pass["failing"] == "" && pass["failCount"] == "0")
        #expect(try MgmtReport.validate(pass).failing.isEmpty)

        // More than 40 failing: the first 40 are listed, the count is complete.
        let many = (0..<45).map { Self.finding(String(format: "r%02d", $0), .fail) }
        let m = try MgmtReport.validate(MgmtReport.parameters(adapter: "jumpcloud", findings: many, checkedAt: Self.at))
        #expect(m.failing.count == 40 && m.failCount == 45)
    }

    @Test func tamperedParametersAreRefused() {
        let good = MgmtReport.parameters(adapter: "jumpcloud", findings: [Self.finding("posture.core.firewall", .fail)], checkedAt: Self.at)
        func with(_ k: String, _ v: String?) -> [String: String] { var p = good; p[k] = v; return p }
        let bad: [[String: String]?] = [
            nil, [:], with("extra", "x"), with("adapter", nil),
            with("adapter", "jamf"),                                  // not registered
            with("posture", "pass"),                                  // doesn't match the count
            with("failCount", "0"), with("failCount", "-1"), with("failCount", "2"),
            with("failing", "posture.core.firewall,\"x\""),           // not a rule id
            with("failing", "b,a"), with("failing", "a,a"), with("failing", "A"),
            with("checkedAt", "yesterday"), with("checkedAt", "2026-11-30T21:00:00+01:00"),
        ]
        for p in bad { #expect(throws: PlanError.self) { try MgmtReport.validate(p) } }
    }

    @Test func planIsT4AndCanonical() throws {
        let p = MgmtReport.parameters(adapter: "jumpcloud", findings: [Self.finding("posture.core.firewall", .fail)], checkedAt: Self.at)
        let plan = try Planner.planMgmtReport(p, host: "H", now: Self.at)
        #expect(plan.tier == .t4 && plan.needsApproval)
        #expect(plan.items[0].action == "mgmt.report" && plan.items[0].ruleID == "mgmt.jumpcloud")
        #expect(plan.items[0].description
                == "Record the posture result in JumpCloud: fail, 1 failing (posture.core.firewall), checked 2026-11-30T21:00:00Z")
        #expect(try Plan.decodeCanonical(plan.canonicalData()) == plan)
        #expect(RemediationCatalog.undo(of: "mgmt.report") == nil)
        #expect(RemediationCatalog.noUndoReason("mgmt.report").contains("overwrites"))

        // A saved plan edited to report something else no longer decodes.
        let text = String(decoding: try plan.canonicalData(), as: UTF8.self)
        let edited = text.replacingOccurrences(of: "\"posture\":\"fail\"", with: "\"posture\":\"pass\"")
        #expect(edited != text)
        #expect(throws: (any Error).self) { try Plan.decodeCanonical(Data(edited.utf8)) }
    }

    @Test func jumpCloudBodyKeepsOtherAttributes() throws {
        let report = try MgmtReport.validate(MgmtReport.parameters(adapter: "jumpcloud",
                                                                   findings: [Self.finding("posture.core.firewall", .fail)],
                                                                   checkedAt: Self.at))
        let current = Data(#"{"_id":"x","attributes":[{"name":"owner","value":"it"},{"name":"farrierPosture","value":"pass"},{"name":"farrierOld","value":"1"}]}"#.utf8)
        let body = try #require(JumpCloud.reportBody(currentSystemJSON: current, report: report))
        let attrs = try #require((try JSONSerialization.jsonObject(with: body) as? [String: Any])?["attributes"] as? [[String: String]])
        #expect(attrs.map { $0["name"]! } == ["owner", "farrierPosture", "farrierFailCount", "farrierFailing", "farrierCheckedAt"])
        #expect(attrs[0]["value"] == "it" && attrs[1]["value"] == "fail")
        // Only `attributes` is sent.
        #expect((try JSONSerialization.jsonObject(with: body) as? [String: Any])?.keys.sorted() == ["attributes"])

        // No attributes yet (missing or null).
        #expect(JumpCloud.reportBody(currentSystemJSON: Data(#"{"_id":"x"}"#.utf8), report: report) != nil)
        #expect(JumpCloud.reportBody(currentSystemJSON: Data(#"{"_id":"x","attributes":null}"#.utf8), report: report) != nil)
        // Unreadable attributes: nothing is written rather than dropping them.
        #expect(JumpCloud.reportBody(currentSystemJSON: Data(#"{"_id":"x","attributes":"odd"}"#.utf8), report: report) == nil)

        // Stored or not.
        let stored = Data(#"{"attributes":[{"name":"owner","value":"it"}]}"#.utf8)
        #expect(!JumpCloud.holds(stored, report: report))
        let updated = try JSONSerialization.data(withJSONObject: ["_id": "x", "attributes": attrs])
        #expect(JumpCloud.holds(updated, report: report))
    }

    @Test func mcpToolPlansAndAppliesThroughTheHelper() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("farrier-ctx-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        var sent: [Plan] = []
        var ctx = FarrierContext(
            collectFacts: { CollectionResult(facts: [:], notes: []) },
            rulePaths: [URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent().appendingPathComponent("rules").path],
            plans: PlanStore(directory: dir.appendingPathComponent("plans")),
            journal: Journal(url: dir.appendingPathComponent("j.jsonl")),
            host: { "H" }, applyThroughHelper: { plan in
                sent.append(plan)
                return ApplyReply(planID: plan.id, results: [ItemResult(ruleID: "mgmt.jumpcloud", action: "mgmt.report",
                                                                       outcome: .applied, detail: "wrote …")], error: nil)
            }, actor: "mcp:test")
        ctx.adapterPresences = { [AdapterPresence(adapter: "jumpcloud", installed: true, detail: nil)] }
        let r = ToolCatalog.call("mgmt_report_plan", arguments: [:], context: ctx)
        #expect(r.isError != true)
        let plan = try #require(r.structuredContent?.objectValue?["plan"]?.objectValue)
        #expect(plan["tier"]?.stringValue == "T4")
        let id = try #require(plan["id"]?.stringValue)
        #expect(ToolCatalog.call("apply_plan", arguments: ["planID": .string(id)], context: ctx).isError != true)
        #expect(sent.map(\.id) == [id])

        ctx.adapterPresences = { [JumpCloud.detect(fileExists: { _ in false })] }
        #expect(ToolCatalog.call("mgmt_report_plan", arguments: [:], context: ctx).isError == true)
    }
}
