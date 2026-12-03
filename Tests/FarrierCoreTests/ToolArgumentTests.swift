import Foundation
import MCP
import Testing
@testable import FarrierCore
@testable import FarrierMCP

@Suite("Tool arguments")
struct ToolArgumentTests {
    private func context() -> (FarrierContext, URL) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("farrier-args-\(UUID().uuidString)")
        let ctx = FarrierContext(
            collectFacts: { CollectionResult(facts: [:], notes: []) },
            rulePaths: [repoRoot.appendingPathComponent("rules").path],
            plans: PlanStore(directory: dir.appendingPathComponent("plans")),
            journal: Journal(url: dir.appendingPathComponent("j.jsonl")),
            host: { "H" }, applyThroughHelper: { _ in throw OperationError("none") }, actor: "mcp:test")
        return (ctx, dir)
    }

    private func text(_ r: CallTool.Result) -> String {
        r.content.compactMap { if case .text(let t, _, _) = $0 { t } else { nil } }.joined()
    }

    @Test func rejectsUnknownArgumentOnToolWithoutArguments() {
        let (ctx, dir) = context()
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = ToolCatalog.call("disk_usage", arguments: ["path": "/tmp"], context: ctx)
        #expect(r.isError == true)
        #expect(text(r) == "disk_usage doesn't take `path`; it takes no arguments")
    }

    @Test func rejectsMisspeltOptionAndListsAcceptedOnes() {
        let (ctx, dir) = context()
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = ToolCatalog.call("journal_recent", arguments: ["last": 5, "helpr": true, "a": 1], context: ctx)
        #expect(r.isError == true)
        #expect(text(r) == "journal_recent doesn't take `a`, `helpr`; it accepts `helper`, `last`")
    }

    @Test func knownArgumentsStillWork() {
        let (ctx, dir) = context()
        defer { try? FileManager.default.removeItem(at: dir) }
        let r = ToolCatalog.call("journal_recent", arguments: ["last": 5], context: ctx)
        #expect(r.isError != true)
    }

    @Test func unknownToolKeepsItsMessage() {
        let (ctx, dir) = context()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(text(ToolCatalog.call("nope", arguments: ["x": 1], context: ctx)) == "unknown tool nope")
    }

    /// Every argument a tool reads must be in its schema, or the check above would reject it.
    @Test func everyReadArgumentIsInTheSchema() throws {
        let source = try String(contentsOf: repoRoot.appendingPathComponent("Sources/FarrierMCP/MCPServer.swift"), encoding: .utf8)
        let body = try #require(source.range(of: "public static func call(").map { source[$0.upperBound...] })
        let end = try #require(body.range(of: "default:\n"))
        var problems: [String] = []
        var seen = 0
        for chunk in body[..<end.lowerBound].components(separatedBy: "case \"").dropFirst() {
            let tool = String(chunk.prefix { $0 != "\"" })
            let schema = try #require(ToolCatalog.tools.first { $0.name == tool }, "no tool \(tool)")
            let known = Set(schema.inputSchema.objectValue?["properties"]?.objectValue?.keys.map { $0 } ?? [])
            let read = chunk.matches(of: /(?:args, "|args\[")(\w+)"/).map { String($0.1) }
            seen += read.count
            problems += read.filter { !known.contains($0) }.map { "\(tool): \($0)" }
        }
        #expect(seen > 30, "the pattern stopped matching the argument readers")
        #expect(problems.isEmpty, "\(problems)")
    }
}
