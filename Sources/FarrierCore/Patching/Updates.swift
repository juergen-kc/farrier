import Foundation

/// One pending update.
public struct PendingUpdate: Codable, Sendable, Equatable {
    /// macos, security, appStore, homebrew, homebrewCask, apps (Sparkle), other
    public let source: String
    public let name: String
    public let installed: String?
    public let available: String?
    /// The identifier its updater uses (softwareupdate label, brew name, App Store id).
    public let id: String
    public var recommended: Bool?
    /// Installing it restarts the Mac.
    public var restart: Bool?
    public var sizeBytes: Int64?
    /// Homebrew: pinned, so `brew upgrade` leaves it.
    public var pinned: Bool?
    /// Sparkle apps: the feed checked.
    public var feed: String?
}

public struct UpdatesReport: Codable, Sendable {
    public let updates: [PendingUpdate]
    /// Per source: checked, not installed, failed (with why).
    public let sources: [SourceStatus]

    public struct SourceStatus: Codable, Sendable, Equatable {
        public let source: String
        public let status: String
        public let detail: String?
    }
}

public enum UpdateParsers {
    /// `softwareupdate --list`:
    /// `* Label: macOS Tahoe 26.2-25C56` then `\tTitle: macOS Tahoe 26.2, Version: 26.2, Size: 3012345KiB, Recommended: YES, Action: restart,`
    public static func softwareUpdate(_ s: String) -> [PendingUpdate] {
        var out: [PendingUpdate] = []
        var label: String?
        for raw in s.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("* Label:") {
                label = line.dropFirst("* Label:".count).trimmingCharacters(in: .whitespaces)
                continue
            }
            guard line.hasPrefix("Title:"), let id = label else { continue }
            var fields: [String: String] = [:]
            for part in line.components(separatedBy: ", ") {
                guard let colon = part.range(of: ": ") else { continue }
                fields[String(part[..<colon.lowerBound])] = part[colon.upperBound...].trimmingCharacters(in: CharacterSet(charactersIn: ", "))
            }
            let title = fields["Title"] ?? id
            let lower = title.lowercased()
            let source = lower.contains("security") || lower.contains("rapid") || lower.contains("background security") ? "security"
                : lower.hasPrefix("macos") ? "macos" : "other"
            var size: Int64?
            if let sz = fields["Size"], sz.hasSuffix("KiB"), let k = Int64(sz.dropLast(3)) { size = k * 1_024 }
            var u = PendingUpdate(source: source, name: title, installed: nil, available: fields["Version"], id: id)
            u.recommended = fields["Recommended"].map { $0 == "YES" }
            u.restart = fields["Action"].map { $0 == "restart" || $0 == "shut down" } ?? false   // no Action: no restart
            u.sizeBytes = size
            out.append(u)
            label = nil
        }
        return out
    }

    /// `brew outdated --json=v2`: `{"formulae": [{name, installed_versions, current_version, pinned}], "casks": [...]}`.
    /// Homebrew can print progress or notices around the JSON (API downloads, tap warnings): the object from the
    /// first `{` to the last `}` is read.
    public static func homebrew(_ s: String) -> [PendingUpdate]? {
        guard let open = s.firstIndex(of: "{"), let close = s.lastIndex(of: "}"), open < close,
              let o = try? JSONSerialization.jsonObject(with: Data(s[open...close].utf8)) as? [String: Any],
              o["formulae"] != nil || o["casks"] != nil else { return nil }
        func items(_ key: String, _ source: String) -> [PendingUpdate] {
            ((o[key] as? [[String: Any]]) ?? []).compactMap { f in
                guard let name = f["name"] as? String else { return nil }
                var u = PendingUpdate(source: source, name: name, installed: (f["installed_versions"] as? [String])?.last,
                                      available: f["current_version"] as? String, id: name)
                if let pinned = f["pinned"] as? Bool, pinned { u.pinned = true }
                return u
            }
        }
        return items("formulae", "homebrew") + items("casks", "homebrewCask")
    }

    /// `mas outdated`: `497799835 Xcode (15.0 -> 15.1)`.
    public static func mas(_ s: String) -> [PendingUpdate] {
        s.split(separator: "\n").compactMap { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard let space = line.firstIndex(of: " "), Int(line[..<space]) != nil else { return nil }
            let id = String(line[..<space])
            var rest = line[line.index(after: space)...].trimmingCharacters(in: .whitespaces)
            var installed: String?, available: String?
            if let open = rest.lastIndex(of: "("), rest.hasSuffix(")") {
                let versions = rest[rest.index(after: open)..<rest.index(before: rest.endIndex)].components(separatedBy: " -> ")
                if versions.count == 2 { installed = versions[0]; available = versions[1] }
                rest = rest[..<open].trimmingCharacters(in: .whitespaces)
            }
            return PendingUpdate(source: "appStore", name: rest, installed: installed, available: available, id: id)
        }
    }
}

public enum UpdatesCollector {
    public static let sources = ["macos", "homebrew", "appStore", "apps"]

    static func firstExisting(_ paths: [String]) -> String? { paths.first { FileManager.default.isExecutableFile(atPath: $0) } }
    public static var brewPath: String? { firstExisting(["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]) }
    public static var masPath: String? { firstExisting(["/opt/homebrew/bin/mas", "/usr/local/bin/mas"]) }

    /// `only`: a subset of `sources` (nil: all). macOS asks Apple's servers (slow); Homebrew reads its local
    /// index (as of the last `brew update`); mas asks the App Store.
    /// `userRunner` runs Homebrew and mas, which need the user's environment (HOME); `runner` runs softwareupdate.
    public static func run(only: Set<String>? = nil, runner: CommandRunning = ProcessRunner(),
                           userRunner: CommandRunning? = nil,
                           brewPaths: [String] = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"],
                           masPaths: [String] = ["/opt/homebrew/bin/mas", "/usr/local/bin/mas"],
                           appFolders: [String] = ["/Applications", FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path],
                           fetch: @escaping @Sendable (URL) -> Result<Data, PlanError> = { SparkleUpdates.fetch($0) },
                           osVersion: String = SparkleUpdates.osVersion) -> UpdatesReport {
        let userRunner = userRunner ?? (runner is ProcessRunner ? ProcessRunner.forUserTools() : runner)
        var updates: [PendingUpdate] = []
        var status: [UpdatesReport.SourceStatus] = []
        func want(_ s: String) -> Bool { only?.contains(s) ?? true }

        if want("macos") {
            if let r = runner.run("/usr/sbin/softwareupdate", ["--list"], timeout: 180), !r.timedOut {
                let found = UpdateParsers.softwareUpdate(r.combined)
                updates += found
                let ok = r.status == 0 || r.combined.contains("No new software available")
                status.append(.init(source: "macos", status: ok ? "checked" : "failed",
                                    detail: ok ? nil : String(r.combined.trimmingCharacters(in: .whitespacesAndNewlines).suffix(200))))
            } else {
                status.append(.init(source: "macos", status: "failed", detail: "softwareupdate didn't answer within 3 minutes (or isn't available)"))
            }
        }
        if want("homebrew") {
            if let brew = firstExisting(brewPaths) {
                // Reads the local index; it doesn't update it (that's `brew update`'s job, and it changes things).
                // The JSON decides, not the exit status: brew can exit non-zero while still listing what's outdated.
                let r = userRunner.run(brew, ["outdated", "--json=v2"], timeout: 120)
                if let r, let found = UpdateParsers.homebrew(r.stdout) {
                    updates += found
                    status.append(.init(source: "homebrew", status: "checked", detail: "as of the last `brew update`"))
                } else {
                    let why = r.map { r in
                        r.timedOut ? "timed out" : "exit \(r.status): \(r.stderr.trimmingCharacters(in: .whitespacesAndNewlines).suffix(300))"
                    } ?? "couldn't run \(brew)"
                    status.append(.init(source: "homebrew", status: "failed", detail: "brew outdated: \(why)"))
                }
            } else {
                status.append(.init(source: "homebrew", status: "not installed", detail: nil))
            }
        }
        if want("appStore") {
            if let mas = firstExisting(masPaths) {
                if let r = userRunner.run(mas, ["outdated"], timeout: 120), r.status == 0 {
                    updates += UpdateParsers.mas(r.stdout)
                    status.append(.init(source: "appStore", status: "checked", detail: nil))
                } else {
                    status.append(.init(source: "appStore", status: "failed", detail: "mas outdated failed"))
                }
            } else {
                status.append(.init(source: "appStore", status: "not installed",
                                    detail: "App Store updates need `mas` (brew install mas), or see the App Store app"))
            }
        }
        if want("apps") {
            let (apps, noFeed) = SparkleUpdates.apps(in: appFolders)
            let r = SparkleUpdates.check(apps, osVersion: osVersion, fetch: fetch)
            updates += r.updates
            var detail = "\(apps.count) app(s) with a Sparkle feed checked"
            if !r.unchecked.isEmpty { detail += "; not checked: \(r.unchecked.joined(separator: "; "))" }
            if !noFeed.isEmpty { detail += "; set their feed in code, so not checked: \(noFeed.joined(separator: ", "))" }
            status.append(.init(source: "apps", status: "checked", detail: detail))
        }
        return UpdatesReport(updates: updates, sources: status)
    }
}
