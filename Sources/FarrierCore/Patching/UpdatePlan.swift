import Foundation

/// The one parameter of an `update.*` item: the package or app it updates, as its updater names it.
public enum UpdateItemRules {
    /// Homebrew names: letters, digits and `@ . _ + -`, with `tap/owner/name` slashes; App Store: digits only.
    public static func validate(_ action: String, _ parameters: [String: String]?) throws -> String {
        guard let parameters, parameters.count == 1, let name = parameters["name"], !name.isEmpty, name.count <= 200 else {
            throw PlanError("an update item takes exactly one parameter, `name`")
        }
        if action == RemediationCatalog.updateAppStore.id {
            guard name.allSatisfy(\.isNumber) else { throw PlanError("an App Store id is digits only") }
        } else {
            guard !name.hasPrefix("-"), !name.contains(".."), !name.hasPrefix("/"),
                  name.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "@._+-/".contains($0)) }) else {
                throw PlanError("`\(name)` isn't a Homebrew name")
            }
        }
        return name
    }

    public static func action(for source: String) -> RemediationAction? {
        switch source {
        case "homebrew": return RemediationCatalog.updateHomebrew
        case "homebrewCask": return RemediationCatalog.updateHomebrewCask
        case "appStore": return RemediationCatalog.updateAppStore
        default: return nil
        }
    }
}

extension Planner {
    /// Plans the updates Farrier can apply (Homebrew, App Store), all or only `names`. The others are listed with
    /// how to install them: macOS through softwareupdate or System Settings (root, and on Apple silicon the volume
    /// owner's password), Sparkle apps through the app itself; pinned formulae stay pinned.
    public static func planUpdates(report: UpdatesReport, names: Set<String>? = nil, host: String, now: Date = Date(),
                                   ttl: Int64 = Plan.defaultTTL,
                                   id: String = UUID().uuidString.lowercased()) -> (plan: Plan?, skipped: [PlanSkip]) {
        var items: [PlanItem] = []
        var skipped: [PlanSkip] = []
        var seen = Set<String>()
        for u in report.updates where names.map({ $0.contains(u.name) || $0.contains(u.id) }) ?? true {
            seen.insert(u.name); seen.insert(u.id)
            let versions = [u.installed, u.available].compactMap { $0 }.joined(separator: " → ")
            switch u.source {
            case "macos", "security", "other":
                let restart = u.restart == true ? " (restarts the Mac)" : ""
                skipped.append(PlanSkip(ruleID: u.name, reason: "install it yourself\(restart): System Settings → General → Software "
                                        + "Update, or `sudo softwareupdate --install '\(u.id)'`"))
                continue
            case "apps":
                skipped.append(PlanSkip(ruleID: u.name, reason: "update it from the app (Check for Updates…), \(versions)"))
                continue
            default: break
            }
            if u.pinned == true {
                skipped.append(PlanSkip(ruleID: u.name, reason: "pinned in Homebrew (`brew unpin \(u.name)` to let it upgrade)"))
                continue
            }
            guard let action = UpdateItemRules.action(for: u.source),
                  (try? UpdateItemRules.validate(action.id, ["name": u.id])) != nil else {
                skipped.append(PlanSkip(ruleID: u.name, reason: "Farrier can't update this"))
                continue
            }
            items.append(PlanItem(ruleID: u.name, action: action.id, tier: action.tier, summary: action.summary, fact: action.fact,
                                  observed: .object(["installed": u.installed.map(FactValue.string) ?? .null,
                                                     "available": u.available.map(FactValue.string) ?? .null]),
                                  parameters: ["name": u.id]))
        }
        for missing in (names ?? []).subtracting(seen).sorted() {
            skipped.append(PlanSkip(ruleID: missing, reason: "no pending update by that name"))
        }
        guard !items.isEmpty else { return (nil, skipped) }
        let created = Int64(now.timeIntervalSince1970)
        return (Plan(id: id, createdAt: created, expiresAt: created + ttl, host: host, items: items), skipped)
    }
}

public enum UpdateApplier {
    /// One line for the journal: the tool's `Error:` lines, else its last line (brew and mas print progress first).
    static func errorSummary(_ output: String) -> String {
        let lines = output.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let errors = lines.filter { $0.hasPrefix("Error:") }
        let picked = errors.isEmpty ? Array(lines.suffix(1)) : errors
        return String(picked.joined(separator: " ").prefix(300))
    }

    /// Applies an update plan as the user: each item must still be pending (a fresh check of its source), then
    /// `brew upgrade [--cask] <name>` or `mas upgrade <id>`, one at a time. Results per item.
    public static func apply(_ plan: Plan, current: UpdatesReport, runner: CommandRunning,
                             brew: String?, mas: String?) -> [CleanupItemResult] {
        var results: [CleanupItemResult] = []
        for item in plan.items {
            func result(_ o: CleanupItemResult.Outcome, _ d: String) {
                results.append(CleanupItemResult(ruleID: item.ruleID, path: item.ruleID, outcome: o, detail: d))
            }
            let name: String
            do { name = try UpdateItemRules.validate(item.action, item.parameters) } catch { result(.refused, "\(error)"); continue }
            let source = item.action == RemediationCatalog.updateHomebrew.id ? "homebrew"
                : item.action == RemediationCatalog.updateHomebrewCask.id ? "homebrewCask" : "appStore"
            guard let pending = current.updates.first(where: { $0.source == source && $0.id == name }) else {
                result(.refused, "no longer pending (updated since planning?)"); continue
            }
            if pending.pinned == true { result(.refused, "pinned in Homebrew since planning"); continue }
            let (tool, args): (String?, [String]) = switch source {
            case "homebrew": (brew, ["upgrade", name])
            case "homebrewCask": (brew, ["upgrade", "--cask", name])
            default: (mas, ["upgrade", name])
            }
            guard let tool else { result(.failed, "\(source == "appStore" ? "mas" : "brew") isn't installed"); continue }
            guard let r = runner.run(tool, args, timeout: 1_800) else { result(.failed, "couldn't run \(tool)"); continue }
            if r.timedOut { result(.failed, "took over 30 minutes; stopped"); continue }
            guard r.status == 0 else { result(.failed, "exit \(r.status): \(errorSummary(r.combined))"); continue }
            result(.applied, "updated \([pending.installed, pending.available].compactMap { $0 }.joined(separator: " → "))")
        }
        return results
    }
}
