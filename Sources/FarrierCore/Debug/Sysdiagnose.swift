import Foundation

/// The key findings of a sysdiagnose, read from its folder. Only this summary leaves the helper: the sysdiagnose
/// itself (logs, process lists, network details) stays root-owned until it's deleted, or given to the user with `keep`.
public struct SysdiagnoseSummary: Codable, Sendable {
    public struct ProcessCount: Codable, Sendable, Equatable { public let process: String; public let kind: String; public let count: Int }
    public struct Volume: Codable, Sendable, Equatable { public let mount: String; public let capacityPercent: Int }
    public struct CPU: Codable, Sendable, Equatable { public let command: String; public let cpu: Double }

    public var seconds: Int?
    public var files: Int
    public var bytes: Int64
    /// Crash, hang and panic reports collected, by process.
    public var reports: [ProcessCount]
    /// Volumes at least 90% full.
    public var fullVolumes: [Volume]
    public var pageouts: Int64?
    public var swapouts: Int64?
    /// Processes using the most CPU when it was taken (executable names only).
    public var topCPU: [CPU]
    /// Loaded kernel extensions that aren't Apple's.
    public var thirdPartyKexts: [String]
    /// Processes sysdiagnose sampled because they used a lot of CPU (`sample-<pid>-highcpu.txt`).
    public var highCPUSampled: [String] = []
    /// Where the sysdiagnose was kept (`keep`), else nil: it was deleted.
    public var keptAt: String?
    /// What wasn't found in it.
    public var notes: [String]
}

public enum SysdiagnoseSummarizer {
    /// Files anywhere in the folder (two levels deep), by name.
    static func find(_ root: String, _ names: [String]) -> String? {
        let fm = FileManager.default
        for name in names where fm.fileExists(atPath: "\(root)/\(name)") { return "\(root)/\(name)" }
        for sub in (try? fm.contentsOfDirectory(atPath: root)) ?? [] {
            for name in names where fm.fileExists(atPath: "\(root)/\(sub)/\(name)") { return "\(root)/\(sub)/\(name)" }
        }
        return nil
    }

    static func read(_ path: String?, max: Int = 4_000_000) -> String? {
        guard let path, let h = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? h.close() }
        return String(decoding: h.readData(ofLength: max), as: UTF8.self)
    }

    /// `df`: the first token ending in `%` is the capacity; the mount point is the first token after it that starts
    /// with `/` (the inode columns between can be numbers or `-`), to the end. Only volumes people store things on
    /// count: `/`, the Data volume and `/Volumes/…`; not devfs, automount maps, or read-only images (simulator
    /// runtimes, cryptexes), which are always full.
    public static func fullVolumes(_ df: String, threshold: Int = 90) -> [SysdiagnoseSummary.Volume] {
        var out: [SysdiagnoseSummary.Volume] = []
        for line in df.split(separator: "\n").dropFirst() {
            let t = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard let fs = t.first, !["devfs", "map"].contains(fs),
                  let i = t.firstIndex(where: { $0.hasSuffix("%") && Int($0.dropLast()) != nil }), let pct = Int(t[i].dropLast()),
                  pct >= threshold, let start = t[(i + 1)...].firstIndex(where: { $0.hasPrefix("/") }) else { continue }
            let mount = t[start...].joined(separator: " ")
            guard mount == "/" || mount == "/System/Volumes/Data" || mount.hasPrefix("/Volumes/") else { continue }
            out.append(.init(mount: mount, capacityPercent: pct))
        }
        return out
    }

    /// `vm_stat`: `Pageouts: 1234.` and `Swapouts: 56.`
    public static func vmStat(_ s: String) -> (pageouts: Int64?, swapouts: Int64?) {
        func v(_ k: String) -> Int64? {
            s.split(separator: "\n").first { $0.hasPrefix("\(k):") }
                .flatMap { Int64($0.split(separator: ":")[1].trimmingCharacters(in: CharacterSet(charactersIn: " .\t"))) }
        }
        return (v("Pageouts"), v("Swapouts"))
    }

    /// The executable in a ps command line, which holds arguments too and paths can contain spaces: the longest
    /// leading run of words that `exists` (the helper reads the sysdiagnose on the Mac it describes), else the first word.
    static func executable(_ words: [String], exists: (String) -> Bool) -> String {
        guard let first = words.first else { return "?" }
        if first.hasPrefix("/") {
            for k in stride(from: min(words.count, 12), through: 1, by: -1) {
                let candidate = words[0..<k].joined(separator: " ")
                if exists(candidate) { return (candidate as NSString).lastPathComponent }
            }
        }
        return (first as NSString).lastPathComponent
    }

    /// `ps` with a header naming `%CPU` and `COMMAND`/`COMM`: the executable's name only (the column holds arguments).
    public static func topCPU(_ ps: String, count: Int = 8,
                              exists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }) -> [SysdiagnoseSummary.CPU] {
        let lines = ps.split(separator: "\n").map(String.init)
        guard let headerAt = lines.firstIndex(where: { $0.contains("%CPU") && ($0.contains("COMMAND") || $0.contains("COMM")) }) else { return [] }
        let header = lines[headerAt].split(separator: " ").map(String.init)
        guard let cpuAt = header.firstIndex(of: "%CPU"),
              let cmdAt = header.firstIndex(where: { $0 == "COMMAND" || $0 == "COMM" }) else { return [] }
        var rows: [SysdiagnoseSummary.CPU] = []
        for line in lines[(headerAt + 1)...] {
            let t = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard t.count > cmdAt, let cpu = Double(t[cpuAt]) else { continue }
            let exe = executable(Array(t[cmdAt...]), exists: exists)
            rows.append(.init(command: String(exe.prefix(60)), cpu: cpu))
        }
        return Array(rows.sorted { $0.cpu > $1.cpu }.prefix(count))
    }

    /// kextstat / kmutil showloaded: bundle identifiers that aren't Apple's.
    public static func thirdPartyKexts(_ s: String) -> [String] {
        var ids = Set<String>()
        for line in s.split(separator: "\n") {
            for token in line.split(separator: " ") where token.filter({ $0 == "." }).count >= 2 {
                let id = String(token)
                guard id.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == "_" }),
                      !id.lowercased().hasPrefix("com.apple."), id.first?.isLetter == true, !id.contains("..") else { continue }
                ids.insert(id)
                break
            }
        }
        return ids.sorted()
    }

    public static func summarize(_ root: String, seconds: Int? = nil) -> SysdiagnoseSummary {
        var notes: [String] = []
        var files = 0, bytes: Int64 = 0
        if let e = FileManager.default.enumerator(atPath: root) {
            while let rel = e.nextObject() as? String {
                guard let a = e.fileAttributes, (a[.type] as? FileAttributeType) == .typeRegular else { continue }
                files += 1
                bytes += (a[.size] as? NSNumber)?.int64Value ?? 0
                _ = rel
            }
        }
        // Crash, hang and panic reports.
        var counts: [String: Int] = [:]
        if let dir = find(root, ["crashes_and_spins"]) {
            for name in (try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? [] where name.hasSuffix(".ips") || name.hasSuffix(".spin") {
                guard let h = FileHandle(forReadingAtPath: "\(dir)/\(name)") else { continue }
                let head = h.readData(ofLength: 16_384)
                try? h.close()
                let s = CrashReports.summary(path: "\(dir)/\(name)", data: head, bytes: 0)
                let kind = s?.kind ?? (name.hasSuffix(".spin") ? "hang" : "unknown")
                counts["\(s?.process ?? String(name.split(separator: "_").first ?? "?"))\u{0}\(kind)", default: 0] += 1
            }
        } else { notes.append("no crashes_and_spins folder") }
        let reports = counts.map { k, n -> SysdiagnoseSummary.ProcessCount in
            let p = k.split(separator: "\u{0}").map(String.init)
            return .init(process: p[0], kind: p.count > 1 ? p[1] : "?", count: n)
        }.sorted { ($0.count, $1.process) > ($1.count, $0.process) }

        let df = read(find(root, ["df.txt", "disks.txt"]))
        if df == nil { notes.append("no df output") }
        let vm = read(find(root, ["vm_stat.txt"]))
        if vm == nil { notes.append("no vm_stat output") }
        let ps = read(find(root, ["ps.txt"]))
        if ps == nil { notes.append("no ps output") }
        let kexts = read(find(root, ["kextstat.txt", "kmutil_showloaded.txt", "kextstat_v.txt"]))
        if kexts == nil { notes.append("no kernel extension list") }
        let (pageouts, swapouts) = vm.map(vmStat) ?? (nil, nil)
        var summary = SysdiagnoseSummary(seconds: seconds, files: files, bytes: bytes, reports: Array(reports.prefix(20)),
                                         fullVolumes: df.map { fullVolumes($0) } ?? [], pageouts: pageouts, swapouts: swapouts,
                                         topCPU: ps.map { topCPU($0) } ?? [], thirdPartyKexts: kexts.map(thirdPartyKexts) ?? [],
                                         keptAt: nil, notes: notes)
        summary.highCPUSampled = highCPUSamples(root)
        return summary
    }

    /// `sample-<pid>-highcpu.txt` files start with `Process:         name [pid]`.
    static func highCPUSamples(_ root: String) -> [String] {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: root)) ?? []
        var out: [String] = []
        for name in names.sorted() where name.hasPrefix("sample-") && name.hasSuffix("-highcpu.txt") {
            guard let text = read("\(root)/\(name)", max: 4_096),
                  let line = text.split(separator: "\n").first(where: { $0.hasPrefix("Process:") }) else { continue }
            var p = line.dropFirst("Process:".count).trimmingCharacters(in: .whitespaces)
            if let bracket = p.range(of: " [") { p = String(p[..<bracket.lowerBound]) }
            if !p.isEmpty { out.append(String(p.prefix(80))) }
        }
        return out
    }

    /// `sysdiagnose` without the archive (a folder to read), no UI, into `dir` under `name`.
    public static func arguments(dir: String, name: String) -> [String] { ["-u", "-b", "-n", "-f", dir, "-A", name] }
}
