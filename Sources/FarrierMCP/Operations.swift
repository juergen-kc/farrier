import FarrierCore
import FarrierHelperKit
import Foundation

// What the CLI and the MCP server share: the same facts, rules, plans and apply path, so `farrier … --json` and
// a tool's structured content are the same data.

// MARK: - Environment

/// T0 facts from the collectors, plus T1 facts from the privileged helper when it's available (macOS, running
/// from Farrier.app, helper enabled, console session). Without the helper, T1 facts are noted as unavailable.
public func collectAllFacts() -> CollectionResult {
    let base = SystemCollectors().collect()
    #if os(macOS)
    return base.merging(HelperClient.collectPrivilegedFacts()).withPrivilegedLaunchItems()
    #else
    return base
    #endif
}

/// Rule packs when no path is given: those bundled in Farrier.app (`Contents/Resources/rules`) when running from
/// the app, so the installed CLI works from any directory; otherwise `./rules` (a checkout).
public func defaultRulePaths() -> [String] {
    if Bundle.main.bundlePath.hasSuffix(".app"), let resources = Bundle.main.resourceURL {
        let bundled = resources.appendingPathComponent("rules")
        if FileManager.default.fileExists(atPath: bundled.path) { return [bundled.path] }
    }
    return ["rules"]
}

/// The user journal (docs/ARCHITECTURE.md, "Journal"). The helper keeps its own, root-owned one.
public let userJournal = Journal(url: FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/Farrier/journal.jsonl"))

public let helperJournal = Journal(url: URL(fileURLWithPath: HelperConstants.helperJournalPath))

/// Everything an operation touches outside itself, so tests can substitute facts, rules and storage.
public struct FarrierContext {
    public var collectFacts: () -> CollectionResult
    public var rulePaths: [String]
    /// `.bundled` for Farrier's own packs; `.user` for packs given on the command line (they can't plan fixes).
    public var rulePackSource: RulePack.Source = .bundled
    public var plans: PlanStore
    public var journal: Journal
    public var host: () -> String
    /// Applies a T3/T4 plan through the helper (asks the user on the Mac). Not available on Linux.
    public var applyThroughHelper: (Plan) throws -> ApplyReply
    /// Who is asking, for the journal: `cli` or `mcp:<client name>`.
    public var actor: String
    /// Approved posture exceptions (the root-owned file the helper writes).
    public var exceptions: () -> (exceptions: [PostureException], problem: String?) = { ExceptionStore().load() }
    /// The facts only the inventory needs (apps, system extensions, admins); slower, so not part of `collectFacts`.
    public var collectInventory: () -> CollectionResult = { InventoryCollector().collect() }
    /// Evaluates cleanup rules against the user's home folder (read-only).
    public var cleanupScanner: () -> CleanupScanner = { CleanupScanner() }
    /// Where cleanup plans move items to.
    public var quarantine: Quarantine = .default
    /// The volume holding a path, and the number of APFS local snapshots (for `disk_usage`).
    public var volumeUsage: (String) -> VolumeUsage? = { VolumeUsage.live($0) }
    public var localSnapshots: () -> Int? = { DiskUsage.liveLocalSnapshots() }
    /// Put in front of absolute paths `disk_usage` measures (`/Applications`); tests point it at a folder.
    public var systemRoot = ""
    /// Runs the debugging tools' commands (log, pmset); tests replay recorded output.
    public var debugRunner: CommandRunning = ProcessRunner()
    /// The home folder whose DiagnosticReports `crash_reports` reads (with /Library/Logs/DiagnosticReports).
    public var crashHome: String = FileManager.default.homeDirectoryForCurrentUser.path
    /// The Mac's own crash report folder, read beside `crashHome`'s; nil leaves it out (tests).
    public var crashSystemFolder: String? = CrashReports.systemFolder
    /// Checks for pending updates (macOS, Homebrew, App Store).
    public var collectUpdates: (Set<String>?) -> UpdatesReport = { UpdatesCollector.run(only: $0) }
    /// What applies updates: Homebrew's and mas's paths (nil if missing) and a runner with the user's environment.
    public var updateTools: () -> (brew: String?, mas: String?, runner: CommandRunning) = {
        (UpdatesCollector.brewPath, UpdatesCollector.masPath, ProcessRunner.forUserTools())
    }
    /// Runs sysdiagnose through the helper and returns its summary.
    public var runSysdiagnose: (Bool) throws -> SysdiagnoseSummary = { keep in
        #if os(macOS)
        return try HelperClient.runSysdiagnose(keep: keep)
        #else
        throw OperationError("sysdiagnose needs macOS and Farrier.app's helper")
        #endif
    }
    /// Management adapters (docs/ADAPTERS.md): which agents are installed, and an adapter's record of this Mac,
    /// fetched by the helper.
    public var adapterPresences: () -> [AdapterPresence] = { ManagementAdapters.all.map { $0.detect() } }
    public var adapterRecord: (String) throws -> DeviceRecord = { id in
        #if os(macOS)
        return try HelperClient.adapterRequest(adapter: id, op: "deviceRecord")
        #else
        throw OperationError("management adapters need macOS and Farrier.app's helper")
        #endif
    }
    /// This Mac's names: the BSD hostname (what `hostname` prints, which management agents report), then the network name.
    public var localHostnames: () -> [String] = {
        var buf = [CChar](repeating: 0, count: 256)
        let bsd = gethostname(&buf, buf.count) == 0 ? String(cString: buf) : ""
        return [bsd, ProcessInfo.processInfo.hostName]
    }
    /// Saved snapshots of the inventory and settings.
    public var snapshots: SnapshotStore = .default
    /// The privileged helper's scan of system locations, and its root-only quarantine.
    public var scanSystemCleanup: () throws -> CleanupReport = {
        #if os(macOS)
        return try HelperClient.scanSystemCleanup()
        #else
        throw OperationError("system cleanup needs macOS and Farrier.app's helper")
        #endif
    }
    public var systemQuarantine: () throws -> [QuarantineManifest] = {
        #if os(macOS)
        return try HelperClient.listSystemQuarantine()
        #else
        throw OperationError("the system quarantine needs macOS and Farrier.app's helper")
        #endif
    }
    /// The standing approval for automatic expiry, and what it's checked and made with.
    public var autoExpiry: AutoExpiryStore = .default
    /// SHA-256 (hex) of the approval key the helper has enrolled; nil if it can't be read.
    public var enrolledKeyFingerprint: () -> String? = {
        #if os(macOS)
        return try? HelperClient.approvalKeyStatus().fingerprint
        #else
        return nil
        #endif
    }
    /// Signs a payload with the approval key after the user approves on the Mac: (signature, public key).
    public var signWithApprovalKey: (Data, String) throws -> (Data, Data) = { payload, reason in
        #if os(macOS)
        let r = try PlanApplier.signPolicy(payload, reason: reason)
        return (r.signature, r.publicKey)
        #else
        throw OperationError("approving needs macOS and Farrier.app")
        #endif
    }
    /// Installs (with the farrier executable's path) or removes the daily LaunchAgent.
    public var installExpirySchedule: (String) throws -> Void = { try ExpirySchedule.install(executable: $0) }
    public var uninstallExpirySchedule: () -> Void = { ExpirySchedule.uninstall() }
    public var expiryScheduleInstalled: () -> Bool = { ExpirySchedule.installed }
    /// Asks the user on the Mac (Touch ID or password) to approve a plan this process applies itself (T3 expiry of
    /// the quarantine). Throws unless they approved. Not available on Linux.
    public var approveInProcess: (Plan) throws -> Void = { plan in
        #if os(macOS)
        try PlanApplier.approveInProcess(plan)
        #else
        throw OperationError("approving plans needs macOS and Farrier.app")
        #endif
    }

    public init(collectFacts: @escaping () -> CollectionResult, rulePaths: [String], plans: PlanStore, journal: Journal,
                host: @escaping () -> String, applyThroughHelper: @escaping (Plan) throws -> ApplyReply, actor: String) {
        self.collectFacts = collectFacts
        self.rulePaths = rulePaths
        self.plans = plans
        self.journal = journal
        self.host = host
        self.applyThroughHelper = applyThroughHelper
        self.actor = actor
    }

    public static func live(actor: String) -> FarrierContext {
        FarrierContext(
            collectFacts: collectAllFacts,
            rulePaths: defaultRulePaths(),
            plans: .default,
            journal: userJournal,
            host: { HostIdentity.hardwareUUID() ?? "unknown-host" },
            applyThroughHelper: { plan in
                #if os(macOS)
                return try PlanApplier.apply(plan)
                #else
                throw OperationError("applying plans needs macOS and Farrier.app")
                #endif
            },
            actor: actor
        )
    }
}

public struct OperationError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

// MARK: - Outputs (the JSON shapes of the tools and of `--json`)

public struct FactsOutput: Codable {
    public let facts: [String: FactValue]
    public let notes: [CollectionNote]
}

public struct PostureOutput: Codable {
    public let findings: [Finding]
    public let summary: [String: Int]
    /// How this Mac is managed (MDM enrollment, profiles, managed preferences).
    public let management: ManagementSummary
    /// How each fact was obtained, or why it's missing (only for the facts the evaluated rules use).
    public let collection: [CollectionNote]
    /// The approved exceptions in effect, and why none could be read if so.
    public let exceptions: [PostureException]
    public let exceptionsProblem: String?
}

public struct ExceptionsOutput: Codable {
    public let exceptions: [PostureException]
    public let problem: String?
    public let path: String
}

public struct RuleExplanation: Codable {
    public let id: String
    public let pack: String
    public let title: String
    public let severity: Severity
    public let fact: String
    public let expectation: String
    public let managedBy: [ManagedBy]
    public let automaticFix: Bool
    public let fixAction: String?
    /// Whether Farrier can carry the fix out today (it's in the remediation catalog).
    public let fixImplemented: Bool
    public let guidance: String?
    public let mappings: [String: String]
}

public struct PlanOutput: Codable {
    public let plan: Plan?
    public let planHash: String?
    public let skipped: [PlanSkip]
    public let path: String?
    public let next: String
}

public struct PlanView: Codable {
    public let plan: Plan
    public let planHash: String
    public let expired: Bool
    public let expiresInSeconds: Int64
    public let needsApproval: Bool
}

public struct ApplyOutput: Codable {
    public let planID: String
    public let results: [ItemResult]
    /// Set when the plan was not applied (refused, cancelled, not set up) or stopped partway.
    public let error: String?
}

public struct QuarantineSummary: Codable {
    public let planID: String
    public let createdAt: Int64
    /// From then on the items may be deleted for good (by an expiry plan, T3); until then they can be restored.
    public let expiresAt: Int64
    public let expired: Bool
    public let quarantined: Int
    public let restored: Int
    /// What the quarantined items take up: freed only once they're deleted.
    public let bytes: Int64
    public let path: String
    public let items: [QuarantineItem]?
    /// In the root-only system quarantine (restored and deleted through the helper, with approval).
    public var system: Bool? = nil
}

public struct QuarantineOutput: Codable {
    public let plans: [QuarantineSummary]
    /// Space the quarantine holds now (freed after expiry, not before).
    public let bytes: Int64
    /// Whether quarantined items are deleted automatically once their 7 days are over.
    public let autoExpiry: AutoExpiryStatus
    /// Why the system quarantine couldn't be listed (the helper isn't available); nil when it was.
    public var systemError: String? = nil
}

public struct AutoExpiryStatus: Codable {
    /// The user approved automatic expiry (a policy is saved).
    public let enabled: Bool
    /// The approval holds now (matches the enrolled key, this Mac, the retention); nil when not enabled.
    public let active: Bool?
    public let problem: String?
    public let approvedAt: Int64?
    /// The daily LaunchAgent is installed.
    public let scheduled: Bool
}

public struct SnapshotSummary: Codable {
    public let id: String
    public let createdAt: Int64
    public let label: String?
    /// Items per inventory section (absent for sections that couldn't be read then).
    public let counts: [String: Int]
    public let unavailable: [String]

    init(_ s: Snapshot) {
        id = s.id
        createdAt = s.createdAt
        label = s.label
        var c: [String: Int] = [:]
        for sec in s.inventory.sections where sec.available { c[sec.id] = sec.items.count }
        counts = c
        unavailable = s.inventory.sections.filter { !$0.available }.map(\.id)
    }
}

public struct RestoreOutput: Codable {
    public let planID: String
    public let results: [ItemResult]
}

public struct JournalOutput: Codable {
    public let journal: String
    public let path: String
    public let intact: Bool
    public let issues: [String]
    public let entries: [JournalRecord]
}

// MARK: - Operations

public enum Operations {
    /// Loads the rule packs and refuses to go on if any has errors (the same checks as `farrier rules lint`).
    public static func packs(_ ctx: FarrierContext) throws -> [RulePack] {
        let (packs, loadIssues) = RuleLinter.loadPacks(at: ctx.rulePaths, source: ctx.rulePackSource)
        let errors = (loadIssues + RuleLinter.lint(packs)).filter { $0.level == .error }
        guard errors.isEmpty else {
            throw OperationError("rule packs have errors: \(errors.map { "\($0)" }.joined(separator: "; "))")
        }
        return packs
    }

    public static func facts(_ ctx: FarrierContext) -> FactsOutput {
        let result = ctx.collectFacts()
        return FactsOutput(facts: result.facts, notes: result.notes.sorted { $0.fact < $1.fact })
    }

    public static func posture(_ ctx: FarrierContext, ruleIDs: Set<String>? = nil) throws -> PostureOutput {
        let packs = try packs(ctx)
        let collected = ctx.collectFacts()
        let (exceptions, exceptionsProblem) = ctx.exceptions()
        let report = PostureEngine.evaluate(packs, facts: StaticFactStore(collected), exceptions: exceptions)
        var used: Set<String> = [CoreFacts.profilePayloadTypes, CoreFacts.declarationTypes, CoreFacts.managedPreferences,
                                 CoreFacts.profiles, CoreFacts.enrollment]
        for pack in packs { for case .check(let rule) in pack.rules { used.insert(rule.fact) } }
        let findings = ruleIDs.map { ids in report.findings.filter { ids.contains($0.ruleID) } } ?? report.findings
        if let ruleIDs {
            let unknown = ruleIDs.subtracting(report.findings.map(\.ruleID))
            guard unknown.isEmpty else { throw OperationError("no such posture rule: \(unknown.sorted().joined(separator: ", "))") }
        }
        return PostureOutput(findings: findings, summary: PostureReport(findings: findings).summary,
                             management: ManagementSummary(facts: StaticFactStore(collected)),
                             collection: collected.notes.filter { used.contains($0.fact) }.sorted { $0.fact < $1.fact },
                             exceptions: exceptions, exceptionsProblem: exceptionsProblem)
    }

    public static func explain(_ ctx: FarrierContext, ruleID: String) throws -> RuleExplanation {
        for pack in try packs(ctx) {
            for case .check(let rule) in pack.rules where rule.id == ruleID {
                return RuleExplanation(
                    id: rule.id, pack: pack.id, title: rule.title, severity: rule.severity, fact: rule.fact,
                    expectation: rule.expect.description, managedBy: rule.managedBy,
                    automaticFix: rule.remediation.automatic, fixAction: rule.remediation.action,
                    fixImplemented: rule.remediation.action.flatMap(RemediationCatalog.action) != nil,
                    guidance: rule.remediation.guidance?.trimmingCharacters(in: .whitespacesAndNewlines),
                    mappings: rule.mappings)
            }
        }
        throw OperationError("no such posture rule: \(ruleID)")
    }

    /// Plans fixes for failing posture checks and saves the plan. Nothing on the Mac changes.
    public static func planPosture(_ ctx: FarrierContext, ruleIDs: Set<String>? = nil, now: Date = Date()) throws -> PlanOutput {
        let packs = try packs(ctx)
        let store = StaticFactStore(ctx.collectFacts())
        let report = PostureEngine.evaluate(packs, facts: store, exceptions: ctx.exceptions().exceptions)
        let (plan, skipped) = Planner.plan(report: report, packs: packs, facts: store, ruleIDs: ruleIDs,
                                           host: ctx.host(), now: now)
        guard let plan else {
            return PlanOutput(plan: nil, planHash: nil, skipped: skipped, path: nil, next: "nothing to fix automatically")
        }
        let url = try ctx.plans.save(plan)
        let hash = try plan.hash().hexString
        try? ctx.journal.append(JournalRecord(time: plan.createdAt, actor: ctx.actor, planID: plan.id, planHash: hash,
                                              outcome: "planned", detail: "\(plan.items.count) item(s), \(plan.tier.rawValue)"))
        let next = plan.needsApproval
            ? "review the plan with the user; applying it asks them for Touch ID or their password on this Mac"
            : "review the plan with the user, then apply it"
        return PlanOutput(plan: plan, planHash: hash, skipped: skipped, path: url.path, next: next)
    }

    /// Plans undoing an applied plan (by id or unique prefix), from the helper's journal. Nothing changes until the
    /// undo plan is applied, which asks the user on the Mac like any other T4 plan.
    public static func planUndo(_ ctx: FarrierContext, id: String, journal: Journal = helperJournal,
                                now: Date = Date()) throws -> PlanOutput {
        let records: [JournalRecord]
        do { records = try journal.entries().map(\.record) } catch {
            throw OperationError("can't read the helper's journal: \(error)")
        }
        let applied = Set(records.filter { $0.outcome == "applied" && $0.ruleID != nil }.map(\.planID))
        let matches = applied.filter { $0.hasPrefix(id.lowercased()) }
        if matches.isEmpty, id.count >= 4, let quarantined = try? ctx.quarantine.resolve(id) {
            throw OperationError("plan \(quarantined.prefix(8)) was a cleanup: put its items back with `farrier restore \(quarantined.prefix(8))` "
                                 + "(MCP: quarantine_restore)")
        }
        guard matches.count == 1, let planID = matches.first, !id.isEmpty else {
            throw OperationError(matches.isEmpty ? "no applied plan \(id) in the helper's journal"
                                                 : "\(id) matches more than one applied plan; give more of the id")
        }
        let (plan, skipped): (Plan?, [PlanSkip])
        do {
            (plan, skipped) = try Planner.planUndo(planID: planID, journal: records, facts: StaticFactStore(ctx.collectFacts()),
                                                   host: ctx.host(), now: now)
        } catch let error as PlanError {
            throw OperationError(error.description)
        }
        guard let plan else {
            return PlanOutput(plan: nil, planHash: nil, skipped: skipped, path: nil, next: "nothing to undo automatically")
        }
        let url = try ctx.plans.save(plan)
        let hash = try plan.hash().hexString
        try? ctx.journal.append(JournalRecord(time: plan.createdAt, actor: ctx.actor, planID: plan.id, planHash: hash,
                                              outcome: "planned", detail: "undo of \(planID.prefix(8)): \(plan.items.count) item(s)",
                                              reverts: planID))
        return PlanOutput(plan: plan, planHash: hash, skipped: skipped, path: url.path,
                          next: "review the undo plan with the user; applying it asks them for Touch ID or their password on this Mac")
    }

    /// Read-only: what the cleanup rules match, and how much space it takes. `minAge` (`30d`, `12w`) raises every
    /// rule's minimum age; it never lowers one.
    public static func cleanupScan(_ ctx: FarrierContext, ruleIDs: Set<String>? = nil, minAge: String? = nil) throws -> CleanupReport {
        var age: RuleDuration?
        if let minAge {
            guard let d = RuleDuration(minAge) else { throw OperationError("`minAge` must look like 30d, 12w or 48h, got `\(minAge)`") }
            age = d
        }
        let packs = try packs(ctx)
        if let ruleIDs {
            let known = Set(packs.flatMap { $0.rules.compactMap { r -> String? in if case .cleanup(let c) = r { return c.id }; return nil } })
            let unknown = ruleIDs.subtracting(known)
            guard unknown.isEmpty else {
                throw OperationError("unknown cleanup rule(s): \(unknown.sorted().joined(separator: ", ")); `farrier rules list` shows them")
            }
        }
        let user = ctx.cleanupScanner().scan(packs, ruleIDs: ruleIDs, minAge: age)
        guard user.rules.contains(where: { $0.privileged == true }) else { return user }
        // System rules: the helper scans them as root with its own packs; here they're only filtered.
        var system: [String: CleanupRuleResult] = [:]
        var failure: String?
        do {
            for r in try ctx.scanSystemCleanup().rules { system[r.ruleID] = r }
        } catch { failure = "\(error)" }
        let minDays = Int((age?.seconds ?? 0) / 86_400)
        let rules = user.rules.map { r -> CleanupRuleResult in
            guard r.privileged == true else { return r }
            guard let s = system[r.ruleID] else {
                var skipped = CleanupRuleResult(ruleID: r.ruleID, title: r.title, tier: r.tier, regenerable: r.regenerable,
                                                evidence: r.evidence, minAgeDays: r.minAgeDays, candidates: [], bytes: 0,
                                                skipped: "system location: the privileged helper couldn't scan it (\(failure ?? "not in its packs"))",
                                                incomplete: nil)
                skipped.privileged = true
                return skipped
            }
            let kept = s.candidates.filter { $0.ageDays >= minDays }
            var merged = CleanupRuleResult(ruleID: s.ruleID, title: s.title, tier: s.tier, regenerable: s.regenerable,
                                           evidence: s.evidence, minAgeDays: s.minAgeDays, candidates: kept,
                                           bytes: kept.reduce(0) { $0 + $1.bytes }, skipped: s.skipped, incomplete: s.incomplete)
            merged.privileged = true
            return merged
        }
        let all = rules.flatMap(\.candidates)
        return CleanupReport(rules: rules, bytes: all.reduce(0) { $0 + $1.bytes }, candidates: all.count)
    }

    /// What's on this Mac: apps, launch jobs, extensions, profiles, privacy grants, admins, ports. Read-only.
    public static func inventory(_ ctx: FarrierContext, sections: Set<String>? = nil, flaggedOnly: Bool = false) throws -> InventoryReport {
        if let sections {
            let unknown = sections.subtracting(Inventory.sectionIDs)
            guard unknown.isEmpty else {
                throw OperationError("no such inventory section: \(unknown.sorted().joined(separator: ", ")) "
                                     + "(sections: \(Inventory.sectionIDs.joined(separator: ", ")))")
            }
        }
        let collected = ctx.collectFacts().merging(ctx.collectInventory())
        return Inventory.build(facts: collected.facts, notes: collected.notes, only: sections, flaggedOnly: flaggedOnly)
    }

    // MARK: Debugging (read-only)

    public static func logQuery(_ ctx: FarrierContext, _ q: LogQuery) throws -> LogQueryResult {
        do { return try LogParser.run(q, runner: ctx.debugRunner) } catch let e as PlanError { throw OperationError(e.description) }
    }

    public static func powerHistory(_ ctx: FarrierContext, days: Int = 3, now: Date = Date()) throws -> PowerHistory {
        do { return try PowerParser.run(days: days, runner: ctx.debugRunner, now: now) } catch let e as PlanError {
            throw OperationError(e.description)
        }
    }

    public static func crashReports(_ ctx: FarrierContext, days: Int = 14, process: String? = nil, includeOther: Bool = false,
                                    limit: Int = 50, now: Date = Date()) throws -> CrashReportList {
        guard days >= 1, days <= 365 else { throw OperationError("`days` must be between 1 and 365") }
        guard limit >= 1, limit <= 500 else { throw OperationError("`limit` must be between 1 and 500") }
        return CrashReports.list(home: ctx.crashHome, system: ctx.crashSystemFolder, since: now.addingTimeInterval(-Double(days) * 86_400), process: process,
                                 includeOther: includeOther, limit: limit)
    }

    public static func crashReport(_ ctx: FarrierContext, name: String) throws -> CrashReportDetail {
        do { return try CrashReports.detail(home: ctx.crashHome, system: ctx.crashSystemFolder, name: name) } catch let e as PlanError { throw OperationError(e.description) }
    }

    public static func processSnapshot(_ ctx: FarrierContext, seconds: Int = 2, count: Int = 10) throws -> ProcessSnapshot {
        do { return try ProcessSampler.run(seconds: seconds, count: count, runner: ctx.debugRunner) } catch let e as PlanError {
            throw OperationError(e.description)
        }
    }

    public static func networkDiagnose(_ ctx: FarrierContext, host: String = "apple.com", quality: Bool = false) throws -> NetworkReport {
        do { return try NetworkDiagnose.run(host: host, quality: quality, runner: ctx.debugRunner) } catch let e as PlanError {
            throw OperationError(e.description)
        }
    }

    public static func sysdiagnose(_ ctx: FarrierContext, keep: Bool = false) throws -> SysdiagnoseSummary {
        do { return try ctx.runSysdiagnose(keep) } catch let e as OperationError { throw e } catch {
            throw OperationError("sysdiagnose failed: \(error)")
        }
    }

    // MARK: Management adapters

    /// For each registered adapter: whether its agent is installed and, if so, its record of this Mac. Read-only.
    public static func mgmtStatus(_ ctx: FarrierContext) -> MgmtStatusOutput {
        MgmtStatusOutput(adapters: ctx.adapterPresences().map { presence in
            guard presence.installed else { return AdapterStatus(presence: presence, record: nil, error: nil) }
            do { return AdapterStatus(presence: presence, record: try ctx.adapterRecord(presence.adapter), error: nil) } catch {
                return AdapterStatus(presence: presence, record: nil, error: "\(error)")
            }
        })
    }

    /// The adapter to use: the one named, or else the only one whose agent is installed.
    static func selectAdapter(_ ctx: FarrierContext, _ adapter: String?) throws -> any ManagementAdapter.Type {
        let presences = ctx.adapterPresences()
        let presence: AdapterPresence
        if let adapter {
            guard let p = presences.first(where: { $0.adapter == adapter }) else {
                throw OperationError("unknown adapter \(adapter); known: \(presences.map(\.adapter).joined(separator: ", "))")
            }
            guard p.installed else { throw OperationError(p.detail ?? "\(adapter)'s agent isn't installed on this Mac") }
            presence = p
        } else {
            let installed = presences.filter(\.installed)
            guard let only = installed.first else {
                throw OperationError(presences.count == 1 ? (presences[0].detail ?? "no management agent on this Mac")
                                     : "no management agent on this Mac (checked \(presences.map(\.adapter).joined(separator: ", ")))")
            }
            guard installed.count == 1 else {
                throw OperationError("several management agents are installed (\(installed.map(\.adapter).joined(separator: ", "))); name one with `adapter`")
            }
            presence = only
        }
        guard let type = ManagementAdapters.adapter(presence.adapter) else { throw OperationError("unknown adapter \(presence.adapter)") }
        return type
    }

    /// This Mac's facts against a management plane's record: macOS version, FileVault, hostname, last check-in.
    /// `adapter`: which one; by default the only one whose agent is installed.
    public static func mgmtCompare(_ ctx: FarrierContext, adapter: String? = nil) throws -> AdapterComparison {
        let type = try selectAdapter(ctx, adapter)
        let record: DeviceRecord
        do { record = try ctx.adapterRecord(type.id) } catch { throw OperationError("can't get \(type.displayName)'s record: \(error)") }
        return type.compare(record, facts: ctx.collectFacts().facts, hostnames: ctx.localHostnames(), now: Date())
    }

    /// Plans writing the posture result into the management plane's record of this Mac (T4). Nothing is written until
    /// it's applied, which asks the user on the Mac; then the helper sends it with the agent's device key.
    public static func planMgmtReport(_ ctx: FarrierContext, adapter: String? = nil, now: Date = Date()) throws -> PlanOutput {
        let type = try selectAdapter(ctx, adapter)
        guard type.writeOperations.contains(MgmtReport.operation) else {
            throw OperationError("\(type.displayName) has no write-back")
        }
        let posture = try posture(ctx)
        let parameters = MgmtReport.parameters(adapter: type.id, findings: posture.findings, checkedAt: now)
        let plan: Plan
        do { plan = try Planner.planMgmtReport(parameters, host: ctx.host(), now: now) } catch let e as PlanError {
            throw OperationError(e.description)
        }
        let url = try ctx.plans.save(plan)
        let hash = try plan.hash().hexString
        try? ctx.journal.append(JournalRecord(time: plan.createdAt, actor: ctx.actor, planID: plan.id, planHash: hash,
                                              ruleID: plan.items.first?.ruleID, action: plan.items.first?.action,
                                              outcome: "planned", detail: plan.items.first?.description))
        return PlanOutput(plan: plan, planHash: hash, skipped: [], path: url.path,
                          next: "review it with the user; applying it asks them for Touch ID or their password on this Mac, "
                              + "then writes the attributes to \(type.displayName)")
    }

    // MARK: Updates

    /// Pending updates (read-only; asks Apple's servers and the App Store). `sources`: a subset of macos, homebrew, appStore.
    public static func updatesList(_ ctx: FarrierContext, sources: Set<String>? = nil) throws -> UpdatesReport {
        if let sources {
            let unknown = sources.subtracting(UpdatesCollector.sources)
            guard unknown.isEmpty else {
                throw OperationError("unknown source \(unknown.sorted().joined(separator: ", ")) (sources: \(UpdatesCollector.sources.joined(separator: ", ")))")
            }
        }
        return ctx.collectUpdates(sources)
    }

    /// Plans updates: Homebrew and App Store ones as T2 items Farrier applies; macOS and Sparkle apps as instructions
    /// (in `skipped`). `names`: only these (names or ids as updates_list shows them).
    public static func updatesPlan(_ ctx: FarrierContext, sources: Set<String>? = nil, names: Set<String>? = nil,
                                   now: Date = Date()) throws -> PlanOutput {
        let report = try updatesList(ctx, sources: sources)
        let (plan, skipped) = Planner.planUpdates(report: report, names: names, host: ctx.host(), now: now)
        let failed = report.sources.filter { $0.status == "failed" }.map { PlanSkip(ruleID: $0.source, reason: "couldn't check: \($0.detail ?? "failed")") }
        guard let plan else {
            return PlanOutput(plan: nil, planHash: nil, skipped: skipped + failed, path: nil,
                              next: report.updates.isEmpty ? "nothing to update" : "nothing Farrier can update itself; see `skipped` for how")
        }
        let url = try ctx.plans.save(plan)
        let hash = try plan.hash().hexString
        try? ctx.journal.append(JournalRecord(time: plan.createdAt, actor: ctx.actor, planID: plan.id, planHash: hash,
                                              outcome: "planned", detail: "updates: \(plan.items.count) item(s)"))
        return PlanOutput(plan: plan, planHash: hash, skipped: skipped + failed, path: url.path,
                          next: "review it with the user; applying it upgrades these as the user (it can't be undone by Farrier). "
                              + "Updates in `skipped` are installed by the user as described there")
    }

    /// Applies an update plan in this process, as the user.
    static func applyUpdates(_ ctx: FarrierContext, _ plan: Plan, now: Date) -> ApplyOutput {
        let hash = (try? plan.hash().hexString) ?? ""
        func journal(_ outcome: String, ruleID: String? = nil, action: String? = nil, detail: String?) {
            try? ctx.journal.append(JournalRecord(time: Int64(Date().timeIntervalSince1970), actor: ctx.actor, planID: plan.id,
                                                  planHash: hash, ruleID: ruleID, action: action, outcome: outcome, detail: detail))
        }
        let t = Int64(now.timeIntervalSince1970)
        if let refusal = plan.host != ctx.host() ? "the plan was made on another Mac" : t >= plan.expiresAt ? "the plan expired; make a new one" : nil {
            journal("notApplied", detail: refusal)
            return ApplyOutput(planID: plan.id, results: [], error: refusal)
        }
        // Check again what's pending, only in the sources the plan touches.
        var sources = Set<String>()
        for item in plan.items { sources.insert(item.action == RemediationCatalog.updateAppStore.id ? "appStore" : "homebrew") }
        let current = ctx.collectUpdates(sources)
        let tools = ctx.updateTools()
        let results = UpdateApplier.apply(plan, current: current, runner: tools.runner, brew: tools.brew, mas: tools.mas)
        let items = zip(plan.items, results).map { item, r in
            ItemResult(ruleID: r.ruleID, action: item.action,
                       outcome: r.outcome == .applied ? .applied : r.outcome == .refused ? .refused : .failed, detail: r.detail)
        }
        for r in items { journal(r.outcome.rawValue, ruleID: r.ruleID, action: r.action, detail: r.detail) }
        return ApplyOutput(planID: plan.id, results: items, error: nil)
    }

    // MARK: Snapshots

    static func liveSnapshot(_ ctx: FarrierContext, label: String?, now: Date) -> Snapshot {
        Snapshot.take(ctx.collectFacts().merging(ctx.collectInventory()), host: ctx.host(), label: label, now: now)
    }

    /// Saves a snapshot of the inventory and settings, to diff against later. Writes only Farrier's own state.
    public static func snapshotCreate(_ ctx: FarrierContext, label: String? = nil, now: Date = Date()) throws -> SnapshotSummary {
        if let label, label.count > 200 { throw OperationError("`label` is longer than 200 characters") }
        let s = liveSnapshot(ctx, label: label, now: now)
        do { try ctx.snapshots.save(s) } catch { throw OperationError("\(error)") }
        return SnapshotSummary(s)
    }

    public static func snapshotList(_ ctx: FarrierContext) -> [SnapshotSummary] { ctx.snapshots.list().map(SnapshotSummary.init) }

    public static func snapshotLoad(_ ctx: FarrierContext, _ id: String) throws -> Snapshot {
        do { return try ctx.snapshots.load(id) } catch let e as PlanError { throw OperationError(e.description) }
    }

    /// What changed between two snapshots (ids, prefixes or `latest`); `to` nil means now (collected, not saved).
    public static func snapshotDiff(_ ctx: FarrierContext, from: String = "latest", to: String? = nil, now: Date = Date()) throws -> SnapshotDiff {
        let a = try snapshotLoad(ctx, from)
        if let to { return SnapshotDiffer.diff(a, try snapshotLoad(ctx, to)) }
        return SnapshotDiffer.diff(a, liveSnapshot(ctx, label: nil, now: now), toIsLive: true)
    }

    public static func snapshotDelete(_ ctx: FarrierContext, _ id: String) throws -> SnapshotSummary {
        do { return SnapshotSummary(try ctx.snapshots.delete(id)) } catch let e as PlanError { throw OperationError(e.description) }
    }

    public static func exceptions(_ ctx: FarrierContext) -> ExceptionsOutput {
        let (list, problem) = ctx.exceptions()
        return ExceptionsOutput(exceptions: list, problem: problem, path: ExceptionStore.defaultPath)
    }

    /// Plans an exception (add, or remove when `reason` is nil and `remove` is set). Nothing changes until it's
    /// applied, which asks the user on the Mac.
    public static func planException(_ ctx: FarrierContext, ruleID: String, teamID: String, identifier: String?,
                                     reason: String?, remove: Bool, now: Date = Date()) throws -> PlanOutput {
        let existing = ctx.exceptions().exceptions
        let plan: Plan
        do {
            if remove {
                plan = try Planner.planExceptionRemoval(ruleID: ruleID, teamID: teamID, identifier: identifier,
                                                        existing: existing, host: ctx.host(), now: now)
            } else {
                guard let reason else { throw OperationError("an exception needs a reason") }
                plan = try Planner.planException(ruleID: ruleID, teamID: teamID, identifier: identifier, reason: reason,
                                                 facts: StaticFactStore(ctx.collectFacts()), existing: existing,
                                                 host: ctx.host(), now: now)
            }
        } catch let error as PlanError {
            throw OperationError(error.description)
        }
        let url = try ctx.plans.save(plan)
        let hash = try plan.hash().hexString
        try? ctx.journal.append(JournalRecord(time: plan.createdAt, actor: ctx.actor, planID: plan.id, planHash: hash,
                                              ruleID: ruleID, action: plan.items.first?.action, outcome: "planned",
                                              detail: plan.items.first?.description))
        return PlanOutput(plan: plan, planHash: hash, skipped: [], path: url.path,
                          next: "review it with the user; applying it asks them for Touch ID or their password on this Mac")
    }

    public static func show(_ ctx: FarrierContext, id: String, now: Date = Date()) throws -> PlanView {
        let plan = try ctx.plans.load(id)
        let left = plan.expiresAt - Int64(now.timeIntervalSince1970)
        return PlanView(plan: plan, planHash: try plan.hash().hexString, expired: left <= 0,
                        expiresInSeconds: max(0, left), needsApproval: plan.needsApproval)
    }

    /// Applies a saved plan. Blocks until the user answers the prompt on the Mac (or cancels).
    public static func apply(_ ctx: FarrierContext, id: String, now: Date = Date()) throws -> ApplyOutput {
        let plan = try ctx.plans.load(id)
        if plan.items.allSatisfy({ $0.action.hasPrefix("update.") }) { return applyUpdates(ctx, plan, now: now) }
        if plan.tier == .t2 && !plan.needsApproval { return applyCleanup(ctx, plan, now: now) }
        if plan.items.allSatisfy({ $0.action == RemediationCatalog.quarantineExpire.id }) {
            return applyExpiry(ctx, plan, now: now)
        }
        let hash = try plan.hash().hexString
        func record(_ outcome: String, _ r: ItemResult? = nil, detail: String? = nil) {
            try? ctx.journal.append(JournalRecord(time: Int64(Date().timeIntervalSince1970), actor: ctx.actor, planID: plan.id,
                                                  planHash: hash, ruleID: r?.ruleID, action: r?.action,
                                                  outcome: outcome, detail: detail ?? r?.detail))
        }
        do {
            let reply = try ctx.applyThroughHelper(plan)
            for r in reply.results { record(r.outcome.rawValue, r) }
            if let error = reply.error { record("stopped", detail: error) }
            return ApplyOutput(planID: plan.id, results: reply.results, error: reply.error)
        } catch {
            record("notApplied", detail: "\(error)")
            return ApplyOutput(planID: plan.id, results: [], error: "\(error)")
        }
    }

    // MARK: Cleanup plans and the quarantine

    /// Scans and plans moving the candidates (all, or only `paths`) into the quarantine. T2: applying needs no
    /// approval on the Mac, and every item can be restored for 7 days.
    public static func planCleanup(_ ctx: FarrierContext, ruleIDs: Set<String>? = nil, minAge: String? = nil,
                                   paths: Set<String>? = nil, system: Bool = false, now: Date = Date()) throws -> PlanOutput {
        guard ctx.rulePackSource == .bundled else {
            throw OperationError("cleanup plans only come from Farrier's own rule packs; user packs can scan, not plan")
        }
        let report = try cleanupScan(ctx, ruleIDs: ruleIDs, minAge: minAge)
        let (plan, skipped) = Planner.planCleanup(report: report, paths: paths, system: system, host: ctx.host(), now: now)
        guard let plan else {
            return PlanOutput(plan: nil, planHash: nil, skipped: skipped, path: nil,
                              next: system ? "nothing to clean up in system locations" : "nothing to clean up")
        }
        let url = try ctx.plans.save(plan)
        let hash = try plan.hash().hexString
        let bytes = plan.items.reduce(0) { $0 + Int64($1.observed.object?["bytes"]?.number ?? 0) }
        try? ctx.journal.append(JournalRecord(time: plan.createdAt, actor: ctx.actor, planID: plan.id, planHash: hash,
                                              outcome: "planned", detail: "cleanup: \(plan.items.count) item(s), \(ByteCount.format(bytes))"))
        let next = system
            ? "review the plan with the user; applying it asks them for Touch ID or their password on this Mac, then the "
                + "helper moves the items into the system quarantine (restorable for 7 days)"
            : "review the plan with the user; applying it moves the items into Farrier's quarantine, "
                + "where they stay restorable for 7 days (space is freed when the quarantine expires)"
        return PlanOutput(plan: plan, planHash: hash, skipped: skipped, path: url.path, next: next)
    }

    /// Applies a cleanup (T2) plan in this process: no helper, no approval prompt.
    static func applyCleanup(_ ctx: FarrierContext, _ plan: Plan, now: Date) -> ApplyOutput {
        let hash = (try? plan.hash().hexString) ?? ""
        func journal(_ outcome: String, ruleID: String? = nil, detail: String?) {
            try? ctx.journal.append(JournalRecord(time: Int64(now.timeIntervalSince1970), actor: ctx.actor, planID: plan.id,
                                                  planHash: hash, ruleID: ruleID,
                                                  action: ruleID == nil ? nil : RemediationCatalog.cleanupQuarantine.id,
                                                  outcome: outcome, detail: detail))
        }
        let refusal: String?
        if plan.host != ctx.host() { refusal = "the plan was made on another Mac" }
        else if Int64(now.timeIntervalSince1970) >= plan.expiresAt { refusal = "the plan expired; make a new one" }
        else { refusal = nil }
        if let refusal {
            journal("notApplied", detail: refusal)
            return ApplyOutput(planID: plan.id, results: [], error: refusal)
        }
        do {
            let results = try CleanupApplier.apply(plan, packs: try packs(ctx), scanner: ctx.cleanupScanner(),
                                                   quarantine: ctx.quarantine, now: now)
            let items = results.map { r -> ItemResult in
                let outcome: ItemResult.Outcome = r.outcome == .applied ? .applied : r.outcome == .refused ? .refused : .failed
                return ItemResult(ruleID: r.ruleID, action: RemediationCatalog.cleanupQuarantine.id, outcome: outcome,
                                  detail: "\(r.path): \(r.detail)")
            }
            for r in items { journal(r.outcome.rawValue, ruleID: r.ruleID, detail: r.detail) }
            return ApplyOutput(planID: plan.id, results: items, error: nil)
        } catch {
            journal("notApplied", detail: "\(error)")
            return ApplyOutput(planID: plan.id, results: [], error: "\(error)")
        }
    }

    /// Plans deleting quarantined items for good (T3): every cleanup plan past its 7 days, or the given ones
    /// (ids or prefixes) also before. Nothing is deleted until the plan is applied and the user approves on the Mac.
    public static func planExpiry(_ ctx: FarrierContext, ids: [String]? = nil, system: Bool = false, now: Date = Date()) throws -> PlanOutput {
        var planIDs: [String]?
        let (plan, skipped): (Plan?, [PlanSkip])
        if system {
            let manifests: [QuarantineManifest]
            do { manifests = try ctx.systemQuarantine() } catch { throw OperationError("the system quarantine can't be read: \(error)") }
            var chosen = manifests
            var missing: [String] = []
            if let ids, !ids.isEmpty {
                chosen = ids.compactMap { id in resolve(id, in: manifests) ?? { missing.append(id); return nil }() }
                planIDs = chosen.map(\.planID)
            }
            (plan, skipped) = Planner.planExpiry(manifests: chosen, missing: missing, named: planIDs != nil, system: true,
                                                 host: ctx.host(), now: now)
        } else {
            if let ids, !ids.isEmpty {
                do { planIDs = try ids.map { try ctx.quarantine.resolve($0) } } catch let e as PlanError { throw OperationError(e.description) }
            }
            (plan, skipped) = Planner.planExpiry(quarantine: ctx.quarantine, planIDs: planIDs, host: ctx.host(), now: now)
        }
        guard let plan else {
            let none = planIDs == nil ? "nothing in the quarantine is past its 7 days" : "nothing to delete"
            return PlanOutput(plan: nil, planHash: nil, skipped: skipped, path: nil, next: none)
        }
        let url = try ctx.plans.save(plan)
        let hash = try plan.hash().hexString
        let bytes = plan.items.reduce(0) { $0 + Int64($1.observed.object?["bytes"]?.number ?? 0) }
        try? ctx.journal.append(JournalRecord(time: plan.createdAt, actor: ctx.actor, planID: plan.id, planHash: hash,
                                              outcome: "planned", detail: "expiry: \(plan.items.count) quarantined plan(s), \(ByteCount.format(bytes))"))
        return PlanOutput(plan: plan, planHash: hash, skipped: skipped, path: url.path,
                          next: "review it with the user: this deletes the items for good. Applying it asks them for Touch ID "
                              + "or their password on this Mac")
    }

    /// Applies an expiry (T3) plan in this process, after the user approved it on the Mac.
    static func applyExpiry(_ ctx: FarrierContext, _ plan: Plan, now: Date) -> ApplyOutput {
        let hash = (try? plan.hash().hexString) ?? ""
        func journal(_ outcome: String, ruleID: String? = nil, detail: String?) {
            try? ctx.journal.append(JournalRecord(time: Int64(Date().timeIntervalSince1970), actor: ctx.actor, planID: plan.id,
                                                  planHash: hash, ruleID: ruleID,
                                                  action: ruleID == nil ? nil : RemediationCatalog.quarantineExpire.id,
                                                  outcome: outcome, detail: detail))
        }
        let t = Int64(now.timeIntervalSince1970)
        let refusal: String? = plan.host != ctx.host() ? "the plan was made on another Mac"
            : t >= plan.expiresAt ? "the plan expired; make a new one" : nil
        if let refusal {
            journal("notApplied", detail: refusal)
            return ApplyOutput(planID: plan.id, results: [], error: refusal)
        }
        // Don't ask for an approval that can't lead anywhere (already deleted, restored since, …).
        let problems = CleanupApplier.expiryProblems(plan, quarantine: ctx.quarantine)
        if problems.count == plan.items.count {
            let why = problems.sorted { $0.key < $1.key }.map { "\($0.key.prefix(8)): \($0.value)" }.joined(separator: "; ")
            journal("notApplied", detail: why)
            return ApplyOutput(planID: plan.id, results: [], error: "nothing to delete, so nothing was asked: \(why)")
        }
        do {
            try ctx.approveInProcess(plan)
            journal("approved", detail: "on this Mac")
        } catch {
            journal("notApplied", detail: "\(error)")
            return ApplyOutput(planID: plan.id, results: [], error: "\(error)")
        }
        do {
            let results = try CleanupApplier.expire(plan, quarantine: ctx.quarantine, now: Date())
            let items = results.map { r in
                ItemResult(ruleID: r.ruleID, action: RemediationCatalog.quarantineExpire.id,
                           outcome: r.outcome == .applied ? .applied : r.outcome == .refused ? .refused : .failed,
                           detail: "\(r.path): \(r.detail)")
            }
            for r in items { journal(r.outcome.rawValue, ruleID: r.ruleID, detail: r.detail) }
            return ApplyOutput(planID: plan.id, results: items, error: nil)
        } catch {
            journal("notApplied", detail: "\(error)")
            return ApplyOutput(planID: plan.id, results: [], error: "\(error)")
        }
    }

    /// Read-only: how the disk is used, and what Farrier can free and when.
    public static func diskUsage(_ ctx: FarrierContext, now: Date = Date()) throws -> DiskUsageReport {
        let scan = try cleanupScan(ctx)
        let home = ctx.cleanupScanner().home
        let quarantined = ctx.quarantine.list() + ((try? ctx.systemQuarantine()) ?? [])
        return DiskUsage.report(home: home, scan: scan, quarantine: quarantined, volume: ctx.volumeUsage(home),
                                localSnapshots: ctx.localSnapshots(), now: now, root: ctx.systemRoot)
    }

    // MARK: Automatic expiry

    public static func autoExpiryStatus(_ ctx: FarrierContext) -> AutoExpiryStatus {
        let scheduled = ctx.expiryScheduleInstalled()
        guard ctx.autoExpiry.exists else {
            return AutoExpiryStatus(enabled: false, active: nil, problem: nil, approvedAt: nil, scheduled: scheduled)
        }
        guard let policy = ctx.autoExpiry.load() else {
            return AutoExpiryStatus(enabled: true, active: false, problem: "the saved approval can't be read; turn it on again",
                                    approvedAt: nil, scheduled: scheduled)
        }
        let problem = policy.problem(enrolledFingerprint: ctx.enrolledKeyFingerprint(), host: ctx.host())
        return AutoExpiryStatus(enabled: true, active: problem == nil, problem: problem, approvedAt: policy.approvedAt,
                                scheduled: scheduled)
    }

    /// Turns automatic expiry on: the user approves on the Mac (T3, standing), the approval is saved, and the daily
    /// LaunchAgent that runs `executable quarantine expire-due` is installed.
    public static func enableAutoExpiry(_ ctx: FarrierContext, executable: String, now: Date = Date()) throws -> AutoExpiryStatus {
        let days = Int(Quarantine.retention / 86_400)
        let approvedAt = Int64(now.timeIntervalSince1970)
        let host = ctx.host()
        let payload = AutoExpiryPolicy.payload(retentionDays: days, approvedAt: approvedAt, host: host)
        let (signature, publicKey): (Data, Data)
        do {
            (signature, publicKey) = try ctx.signWithApprovalKey(
                payload, "turn on Farrier's automatic deletion of quarantined items once their \(days) days are over")
        } catch {
            try? ctx.journal.append(JournalRecord(time: approvedAt, actor: ctx.actor, planID: "auto-expiry", planHash: "",
                                                  outcome: "notApplied", detail: "automatic expiry: \(error)"))
            throw OperationError("\(error)")
        }
        try ctx.autoExpiry.save(AutoExpiryPolicy(retentionDays: days, approvedAt: approvedAt, host: host,
                                                 publicKey: publicKey, signature: signature))
        do { try ctx.installExpirySchedule(executable) } catch {
            throw OperationError("approved, but the daily schedule couldn't be installed: \(error)")
        }
        try? ctx.journal.append(JournalRecord(time: approvedAt, actor: ctx.actor, planID: "auto-expiry", planHash: "",
                                              outcome: "approved", detail: "automatic expiry turned on (after \(days) days, daily)"))
        return autoExpiryStatus(ctx)
    }

    /// Turns automatic expiry off. Needs no approval: it only stops deletions.
    public static func disableAutoExpiry(_ ctx: FarrierContext) throws -> AutoExpiryStatus {
        try ctx.autoExpiry.remove()
        ctx.uninstallExpirySchedule()
        try? ctx.journal.append(JournalRecord(time: Int64(Date().timeIntervalSince1970), actor: ctx.actor, planID: "auto-expiry",
                                              planHash: "", outcome: "removed", detail: "automatic expiry turned off"))
        return autoExpiryStatus(ctx)
    }

    /// The scheduled run: if the standing approval holds, delete every quarantined plan past its 7 days.
    public static func runDueExpiry(_ ctx: FarrierContext, now: Date = Date()) -> ApplyOutput {
        let status = autoExpiryStatus(ctx)
        guard status.enabled else { return ApplyOutput(planID: "auto-expiry", results: [], error: "automatic expiry is off") }
        if let problem = status.problem {
            try? ctx.journal.append(JournalRecord(time: Int64(now.timeIntervalSince1970), actor: "schedule", planID: "auto-expiry",
                                                  planHash: "", outcome: "notApplied", detail: "automatic expiry: \(problem)"))
            return ApplyOutput(planID: "auto-expiry", results: [], error: problem)
        }
        let (plan, results) = CleanupApplier.expireDue(quarantine: ctx.quarantine, host: ctx.host(), now: now)
        guard let plan else { return ApplyOutput(planID: "auto-expiry", results: [], error: nil) }
        let hash = (try? plan.hash().hexString) ?? ""
        _ = try? ctx.plans.save(plan)
        func journal(_ outcome: String, ruleID: String? = nil, detail: String) {
            try? ctx.journal.append(JournalRecord(time: Int64(now.timeIntervalSince1970), actor: "schedule", planID: plan.id,
                                                  planHash: hash, ruleID: ruleID,
                                                  action: ruleID == nil ? nil : RemediationCatalog.quarantineExpire.id,
                                                  outcome: outcome, detail: detail))
        }
        let approved = status.approvedAt.map { ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: TimeInterval($0))) } ?? "?"
        journal("planned", detail: "automatic expiry: \(plan.items.count) quarantined plan(s), under the approval of \(approved)")
        let items = results.map { r in
            ItemResult(ruleID: r.ruleID, action: RemediationCatalog.quarantineExpire.id,
                       outcome: r.outcome == .applied ? .applied : r.outcome == .refused ? .refused : .failed,
                       detail: "\(r.path): \(r.detail)")
        }
        for r in items { journal(r.outcome.rawValue, ruleID: r.ruleID, detail: r.detail ?? "") }
        return ApplyOutput(planID: plan.id, results: items, error: nil)
    }

    public static func quarantineList(_ ctx: FarrierContext, details: Bool = false, now: Date = Date()) -> QuarantineOutput {
        let t = Int64(now.timeIntervalSince1970)
        func summary(_ m: QuarantineManifest, _ q: Quarantine, system: Bool) -> QuarantineSummary {
            var s = QuarantineSummary(planID: m.planID, createdAt: m.createdAt, expiresAt: m.expiresAt, expired: t >= m.expiresAt,
                                      quarantined: m.held.count, restored: m.items.filter { $0.state == .restored }.count,
                                      bytes: m.quarantinedBytes, path: q.folder(m.planID), items: details ? m.items : nil)
            s.system = system ? true : nil
            return s
        }
        // Fully restored plans hold nothing; their manifests stay, as a record, but aren't listed.
        var plans = ctx.quarantine.list().filter { !$0.held.isEmpty }.map { summary($0, ctx.quarantine, system: false) }
        var systemError: String?
        do {
            plans += try ctx.systemQuarantine().filter { !$0.held.isEmpty }.map { summary($0, .system, system: true) }
        } catch { systemError = "\(error)" }
        var out = QuarantineOutput(plans: plans, bytes: plans.reduce(0) { $0 + $1.bytes }, autoExpiry: autoExpiryStatus(ctx))
        out.systemError = systemError
        return out
    }

    /// Puts a cleanup plan's items back (all, or only the given original paths). T2, no approval.
    public static func quarantineRestore(_ ctx: FarrierContext, id: String, paths: Set<String>? = nil,
                                         now: Date = Date()) throws -> RestoreOutput {
        let planID: String
        do { planID = try ctx.quarantine.resolve(id) } catch let e as PlanError {
            // Not the user's: maybe the system quarantine's, restored by the helper after approval on the Mac.
            if let system = try? ctx.systemQuarantine(), let m = resolve(id, in: system) {
                return try restoreSystem(ctx, m, now: now)
            }
            throw OperationError(e.description)
        }
        let results: [CleanupItemResult]
        do { results = try CleanupApplier.restore(planID: planID, paths: paths, quarantine: ctx.quarantine, now: now) }
        catch { throw OperationError("can't restore plan \(planID.prefix(8)): \(error)") }
        let items = results.map { r -> ItemResult in
            ItemResult(ruleID: r.ruleID, action: "cleanup.restore",
                       outcome: r.outcome == .applied ? .applied : r.outcome == .refused ? .refused : .failed,
                       detail: "\(r.path): \(r.detail)")
        }
        for r in items {
            try? ctx.journal.append(JournalRecord(time: Int64(now.timeIntervalSince1970), actor: ctx.actor, planID: planID,
                                                  planHash: "", ruleID: r.ruleID, action: r.action,
                                                  outcome: r.outcome == .applied ? "restored" : r.outcome.rawValue,
                                                  detail: r.detail, reverts: planID))
        }
        return RestoreOutput(planID: planID, results: items)
    }

    static func resolve(_ id: String, in manifests: [QuarantineManifest]) -> QuarantineManifest? {
        let wanted = id.lowercased()
        guard wanted.count >= 4 else { return nil }
        let matches = manifests.filter { $0.planID.hasPrefix(wanted) }
        return matches.count == 1 ? matches[0] : nil
    }

    /// Plans putting a system quarantine's items back and applies it through the helper (Touch ID or password).
    static func restoreSystem(_ ctx: FarrierContext, _ m: QuarantineManifest, now: Date) throws -> RestoreOutput {
        guard let plan = Planner.planSystemRestore(manifest: m, host: ctx.host(), now: now) else {
            return RestoreOutput(planID: m.planID, results: [
                ItemResult(ruleID: "-", action: RemediationCatalog.quarantineRestoreSystem.id, outcome: .refused,
                           detail: "\(Quarantine.system.folder(m.planID)): nothing left to restore"),
            ])
        }
        _ = try ctx.plans.save(plan)
        let out = try apply(ctx, id: plan.id, now: now)
        if let error = out.error, out.results.isEmpty { throw OperationError(error) }
        return RestoreOutput(planID: m.planID, results: out.results)
    }

    public static func journal(_ which: Journal, name: String, last: Int) -> JournalOutput {
        let issues = which.verify()
        let entries = ((try? which.entries()) ?? []).suffix(max(0, min(last, 500))).map(\.record)
        return JournalOutput(journal: name, path: which.url.path, intact: issues.isEmpty, issues: issues, entries: Array(entries))
    }
}
