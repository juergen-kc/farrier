#if os(macOS)
import FarrierCore
import FarrierHelperKit
import Foundation

/// Runs sysdiagnose as root into a root-only folder, summarises it, then deletes it, or with `keep` moves it to
/// /var/tmp and gives it to the user who asked. One at a time.
enum SysdiagnoseRun {
    static let lock = NSLock()
    nonisolated(unsafe) static var running = false
    static let workDir = "/private/var/tmp/farrier-sysdiagnose"

    static func run(keep: Bool, owner: uid_t) throws -> SysdiagnoseSummary {
        let started: Bool = lock.withLock { if running { return false }; running = true; return true }
        guard started else { throw PlanError("a sysdiagnose is already running; wait for it to finish") }
        defer { lock.withLock { running = false } }

        let fm = FileManager.default
        try fm.createDirectory(atPath: workDir, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: NSNumber(value: 0o700), .ownerAccountID: NSNumber(value: 0)])
        _ = chmod(workDir, 0o700)
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "yyyyMMdd-HHmmss"
        let name = "farrier_sysdiagnose_\(f.string(from: Date()))"
        let t0 = Date()
        guard let r = ProcessRunner().run("/usr/bin/sysdiagnose", SysdiagnoseSummarizer.arguments(dir: workDir, name: name), timeout: 1_200) else {
            throw PlanError("/usr/bin/sysdiagnose isn't available")
        }
        if r.timedOut { throw PlanError("sysdiagnose didn't finish within 20 minutes") }
        let folder = "\(workDir)/\(name)"
        guard fm.fileExists(atPath: folder) else {
            throw PlanError("sysdiagnose made no folder (exit \(r.status)): \(r.combined.trimmingCharacters(in: .whitespacesAndNewlines).suffix(300))")
        }
        var summary = SysdiagnoseSummarizer.summarize(folder, seconds: Int(Date().timeIntervalSince(t0)))
        if keep {
            let dest = "/private/var/tmp/\(name)"
            guard rename(folder, dest) == 0 else { throw PlanError("could not move the sysdiagnose to \(dest) (errno \(errno))") }
            // Hand it to the user who asked: every entry, links themselves rather than what they point to.
            _ = lchown(dest, owner, 20)
            if let e = fm.enumerator(atPath: dest) {
                while let rel = e.nextObject() as? String { _ = lchown("\(dest)/\(rel)", owner, 20) }
            }
            summary.keptAt = dest
        } else {
            try? fm.removeItem(atPath: folder)
        }
        helperLog("sysdiagnose \(name): \(summary.files) files, \(summary.seconds ?? 0) s, \(keep ? "kept" : "deleted")")
        return summary
    }
}
#endif
