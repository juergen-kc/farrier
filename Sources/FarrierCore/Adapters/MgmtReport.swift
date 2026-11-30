import Foundation

/// Write-back (docs/ADAPTERS.md, "Write-back"): the posture result, written into the management plane's record of this
/// Mac so its own groups and policies can act on it. Farrier diagnoses, the management plane enforces.
///
/// The values are fixed when the plan is made and travel as the plan item's parameters, so the T4 approval on the Mac
/// covers exactly what is written. The helper validates them again before writing.
public enum MgmtReport {
    /// The write operation adapters declare in `writeOperations`.
    public static let operation = "reportPosture"
    /// Every attribute Farrier writes starts with this; the adapter leaves all others as they are.
    public static let attributePrefix = "farrier"
    /// At most this many failing rule ids are listed (`failCount` has the full number).
    public static let maxListed = 40

    public struct Report: Sendable, Equatable {
        public let adapter: String
        public let posture: String          // "pass" or "fail"
        public let failing: [String]        // rule ids, sorted, at most `maxListed`
        public let failCount: Int
        public let checkedAt: String        // ISO 8601, UTC

        /// What the adapter writes, in order: name and value.
        public var attributes: [(name: String, value: String)] {
            [("farrierPosture", posture), ("farrierFailCount", String(failCount)),
             ("farrierFailing", failing.joined(separator: ",")), ("farrierCheckedAt", checkedAt)]
        }
    }

    /// The plan item's parameters from a posture check. Unknown results don't count as failing.
    public static func parameters(adapter: String, findings: [Finding], checkedAt: Date) -> [String: String] {
        let failing = Set(findings.filter { $0.status == .fail }.map(\.ruleID)).sorted()
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return ["adapter": adapter, "posture": failing.isEmpty ? "pass" : "fail",
                "failing": failing.prefix(maxListed).joined(separator: ","), "failCount": String(failing.count),
                "checkedAt": f.string(from: checkedAt)]
    }

    /// Checks parameters from a plan (made by anyone who can write a file): exactly these keys, an adapter that writes
    /// back, consistent values, nothing that isn't a rule id.
    public static func validate(_ parameters: [String: String]?) throws -> Report {
        guard let p = parameters, Set(p.keys) == ["adapter", "posture", "failing", "failCount", "checkedAt"] else {
            throw PlanError("a report item takes exactly adapter, posture, failing, failCount and checkedAt")
        }
        guard let adapter = p["adapter"], let type = ManagementAdapters.adapter(adapter) else {
            throw PlanError("unknown adapter `\(p["adapter"] ?? "")`")
        }
        guard type.writeOperations.contains(operation) else { throw PlanError("\(type.displayName) has no write-back") }
        let failing = p["failing"]!.isEmpty ? [] : p["failing"]!.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
        guard failing.count <= maxListed, failing.allSatisfy(isRuleID), failing == Array(Set(failing)).sorted() else {
            throw PlanError("`failing` must be at most \(maxListed) sorted, distinct rule ids")
        }
        guard let count = Int(p["failCount"]!), count >= failing.count, count <= 10_000,
              count == failing.count || failing.count == maxListed else {
            throw PlanError("`failCount` doesn't match `failing`")
        }
        guard let posture = p["posture"], posture == (count == 0 ? "pass" : "fail") else {
            throw PlanError("`posture` must be pass with no failing rules, fail otherwise")
        }
        guard let at = p["checkedAt"], at.count == 20, at.hasSuffix("Z"), ISO8601DateFormatter().date(from: at) != nil else {
            throw PlanError("`checkedAt` must be a UTC time like 2026-11-30T21:00:00Z")
        }
        return Report(adapter: adapter, posture: posture, failing: failing, failCount: count, checkedAt: at)
    }

    /// Lowercase letters, digits, dots, dashes and underscores, as rule ids are.
    static func isRuleID(_ s: String) -> Bool {
        !s.isEmpty && s.count <= 100 && s.unicodeScalars.allSatisfy {
            ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "." || $0 == "-" || $0 == "_"
        }
    }
}

extension Planner {
    /// One T4 item: write the posture result to the management plane.
    public static func planMgmtReport(_ parameters: [String: String], host: String, now: Date = Date(),
                                      ttl: Int64 = Plan.defaultTTL, id: String = UUID().uuidString.lowercased()) throws -> Plan {
        let report = try MgmtReport.validate(parameters)
        let action = RemediationCatalog.mgmtReport
        let observed: FactValue = .object(["posture": .string(report.posture), "failCount": .int(report.failCount)])
        let item = PlanItem(ruleID: "mgmt.\(report.adapter)", action: action.id, tier: action.tier, summary: action.summary,
                            fact: action.fact, observed: observed, parameters: parameters)
        let created = Int64(now.timeIntervalSince1970)
        return Plan(id: id, createdAt: created, expiresAt: created + ttl, host: host, items: [item])
    }
}
