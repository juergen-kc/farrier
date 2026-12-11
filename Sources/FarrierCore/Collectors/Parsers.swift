import Foundation

/// Pure parsers: Apple CLI output in, facts out. They run under `LANG=C`. Each one returns nil when it doesn't
/// recognise the output, which turns the fact into "unknown" rather than a wrong pass or fail.
/// Golden tests: Tests/FarrierCoreTests/ParserTests.swift. Add a case for every macOS version whose output differs.
public enum Parsers {
    /// `fdesetup status` → "On" | "Off" | "Encrypting" | "Decrypting"
    public static func fdesetupStatus(_ text: String) -> FactValue? {
        if text.contains("Encryption in progress") { return .string("Encrypting") }
        if text.contains("Decryption in progress") { return .string("Decrypting") }
        if text.contains("FileVault is On") { return .string("On") }
        if text.contains("FileVault is Off") { return .string("Off") }
        return nil
    }

    /// `csrutil status` → "enabled" | "disabled" | "custom"
    public static func csrutilStatus(_ text: String) -> FactValue? {
        // Only the explicit marker means custom. Any other unrecognised status stays unknown, never a guess.
        if text.contains("(Custom Configuration)") { return .string("custom") }
        guard let value = firstMatch(#"System Integrity Protection status:\s*(\w+)\."#, in: text) else { return nil }
        switch value {
        case "enabled": return .string("enabled")
        case "disabled": return .string("disabled")
        default: return nil
        }
    }

    /// `spctl --status` → "enabled" | "disabled"
    public static func spctlStatus(_ text: String) -> FactValue? {
        if text.contains("assessments enabled") { return .string("enabled") }
        if text.contains("assessments disabled") { return .string("disabled") }
        return nil
    }

    /// `socketfilterfw --getglobalstate` → "off" | "on" | "blockAll"
    public static func firewallGlobalState(_ text: String) -> FactValue? {
        if let state = firstMatch(#"State\s*=\s*(\d+)\)"#, in: text) {  // the whole number: State = 10 is not 1
            switch state {
            case "0": return .string("off")
            case "1": return .string("on")
            case "2": return .string("blockAll")
            default: return nil
            }
        }
        if text.contains("blocking all") { return .string("blockAll") }
        if text.contains("Firewall is enabled") { return .string("on") }
        if text.contains("Firewall is disabled") { return .string("off") }
        return nil
    }

    /// `socketfilterfw --getstealthmode` → "on" | "off". Newer macOS: "Firewall stealth mode is on"; older:
    /// "Stealth mode enabled".
    public static func firewallStealthMode(_ text: String) -> FactValue? {
        guard let word = firstMatch(#"(?i)stealth mode (?:is )?(on|off|enabled|disabled)\b"#, in: text)?.lowercased() else { return nil }
        return .string(word == "on" || word == "enabled" ? "on" : "off")
    }

    /// `netstat -anp tcp` → sorted, unique TCP ports listening on a non-loopback address (reachable from the
    /// network). Requires the "Active Internet connections" header; anything else is unrecognised (nil).
    public static func listeningTCPPorts(_ text: String) -> FactValue? {
        guard text.contains("Active Internet connections") else { return nil }
        var ports = Set<Int>()
        for line in text.split(separator: "\n") {
            let cols = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard cols.count >= 6, cols[0].hasPrefix("tcp"), cols.last == "LISTEN" else { continue }
            let local = cols[3]
            guard let dot = local.lastIndex(of: "."), let port = Int(local[local.index(after: dot)...]) else { continue }
            let host = String(local[..<dot])
            if host.hasPrefix("127.") || host == "::1" || host == "localhost" || host.hasSuffix("%lo0") { continue }  // loopback only
            ports.insert(port)
        }
        return .array(ports.sorted().map { .int($0) })
    }

    /// `sw_vers` → { productName, productVersion, buildVersion }
    public static func swVers(_ text: String) -> FactValue? {
        var o: [String: FactValue] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 2 else { continue }
            switch parts[0] {
            case "ProductName": o["productName"] = .string(parts[1])
            case "ProductVersion": o["productVersion"] = .string(parts[1])
            case "BuildVersion": o["buildVersion"] = .string(parts[1])
            default: continue
            }
        }
        return o["productVersion"] == nil ? nil : .object(o)
    }

    /// `profiles status -type enrollment` → { dep, mdm, userApproved }
    public static func profilesEnrollment(_ text: String) -> FactValue? {
        guard let dep = firstMatch(#"Enrolled via DEP:\s*(\S+)"#, in: text),
              let mdmLine = firstMatch(#"MDM enrollment:\s*(.+)"#, in: text) else { return nil }
        // Only the known forms. Anything else ("Unknown", a new wording) is unparsed, not "not enrolled".
        let depValue: Bool
        switch dep {
        case "Yes": depValue = true
        case "No": depValue = false
        default: return nil
        }
        let mdm: Bool, approved: Bool
        switch mdmLine.trimmingCharacters(in: .whitespaces) {
        case "No": (mdm, approved) = (false, false)
        case "Yes": (mdm, approved) = (true, false)
        case "Yes (User Approved)": (mdm, approved) = (true, true)
        default: return nil
        }
        return .object(["dep": .bool(depValue), "mdm": .bool(mdm), "userApproved": .bool(approved)])
    }

    /// `profiles show -output stdout-xml` (as root) → sorted, unique payload types of the computer-level profiles.
    /// With no profiles installed, `profiles` prints a sentence instead of a plist; that's an empty list, not unknown.
    ///
    /// Strict, because an incomplete list would make a managed setting look unmanaged (and fixable): anything that
    /// isn't exactly that sentence or a plist with well-formed computer-level profiles is nil (unknown).
    public static func profilePayloadTypes(_ output: Data) -> FactValue? {
        let text = String(decoding: output, as: UTF8.self)
        guard let start = text.range(of: "<?xml") ?? text.range(of: "<plist") else {
            // Only the bare diagnostic counts; the same sentence inside profile metadata never reaches this point.
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed == "There are no configuration profiles installed" ? .array([]) : nil
        }
        guard let root = propertyList(Data(text[start.lowerBound...].utf8))?.object else { return nil }
        guard let profiles = root["_computerlevel"] else { return .array([]) }  // only user-level profiles
        guard let list = profiles.array else { return nil }
        var types = Set<String>()
        for profile in list {
            guard let items = profile.object?["ProfileItems"]?.array else { return nil }
            for item in items {
                guard let t = item.object?["PayloadType"]?.string, !t.isEmpty else { return nil }
                types.insert(t)
            }
        }
        return .array(types.sorted().map(FactValue.string))
    }

    /// The same output → the computer-level profiles: `[{ identifier, displayName, organization, payloadTypes,
    /// mdmServer }]`, sorted by identifier. `organization` and `mdmServer` (the host of the MDM payload's ServerURL,
    /// only on the enrollment profile) are left out when absent. As strict as `profilePayloadTypes`.
    public static func profileSummaries(_ output: Data) -> FactValue? {
        let text = String(decoding: output, as: UTF8.self)
        guard let start = text.range(of: "<?xml") ?? text.range(of: "<plist") else {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed == "There are no configuration profiles installed" ? .array([]) : nil
        }
        guard let root = propertyList(Data(text[start.lowerBound...].utf8))?.object else { return nil }
        guard let profiles = root["_computerlevel"] else { return .array([]) }
        guard let list = profiles.array else { return nil }
        var summaries: [(String, FactValue)] = []
        for profile in list {
            guard let p = profile.object, let identifier = p["ProfileIdentifier"]?.string, !identifier.isEmpty,
                  let items = p["ProfileItems"]?.array else { return nil }
            var types = Set<String>()
            var server: String?
            for item in items {
                guard let t = item.object?["PayloadType"]?.string, !t.isEmpty else { return nil }
                types.insert(t)
                if t == "com.apple.mdm", let url = item.object?["PayloadContent"]?.object?["ServerURL"]?.string {
                    server = URL(string: url)?.host
                }
            }
            var o: [String: FactValue] = [
                "identifier": .string(identifier),
                "displayName": .string(p["ProfileDisplayName"]?.string ?? identifier),
                "payloadTypes": .array(types.sorted().map(FactValue.string)),
            ]
            if let org = p["ProfileOrganization"]?.string, !org.isEmpty { o["organization"] = .string(org) }
            if let server { o["mdmServer"] = .string(server) }
            summaries.append((identifier, .object(o)))
        }
        return .array(summaries.sorted { $0.0 < $1.0 }.map(\.1))
    }

    /// `csrutil authenticated-root status` → "enabled" | "disabled" (the Signed System Volume's sealed root).
    public static func authenticatedRoot(_ text: String) -> FactValue? {
        guard let state = firstMatch(#"Authenticated Root status:\s*(\w+)"#, in: text) else { return nil }
        switch state {
        case "enabled", "disabled": return .string(state)
        default: return nil
        }
    }

    /// `dscl . -read /Users/root AuthenticationAuthority` → whether the root account can log in. No authentication
    /// authority, or a disabled one, means it can't.
    public static func rootAccountEnabled(_ text: String) -> FactValue? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("No such key: AuthenticationAuthority") { return .bool(false) }
        guard trimmed.hasPrefix("AuthenticationAuthority:") else { return nil }
        return .bool(!trimmed.contains("DisabledUser"))
    }

    /// `dscl -plist . -readall /Users RecordName hint` (exit 0) → how many local accounts have a password hint. One
    /// record per account, with the hint's key only where it is set. Read as a plist, not line by line, so a hint that
    /// holds a line break still counts once, for its own account. Only the count is kept: a hint often gives the
    /// password away.
    public static func passwordHintCount(_ text: String) -> FactValue? {
        guard let start = text.range(of: "<?xml") ?? text.range(of: "<plist"),
              let records = try? PropertyListDecoder().decode([[String: [String]]].self, from: Data(text[start.lowerBound...].utf8))
        else { return nil }
        // Every key but the record name is the hint, whatever dscl calls it. An empty one is no hint.
        let withHint = records.filter { record in
            record.contains { key, values in
                !key.hasSuffix("RecordName") && values.contains { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            }
        }
        return .int(withHint.count)
    }

    /// `find /Users -mindepth 1 -maxdepth 1 -type d ! ( -perm 700 -o -perm 711 )` → how many home folders other users
    /// can open. /Users/Shared and /Users/Guest are meant to be shared and don't count. Only the count is kept: the
    /// folder names are account names.
    public static func openHomeFolderCount(_ text: String) -> FactValue? {
        let paths = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard paths.allSatisfy({ $0.hasPrefix("/Users/") }) else { return nil }
        return .int(paths.filter { $0 != "/Users/Shared" && $0 != "/Users/Guest" }.count)
    }

    /// `find /Applications -type d -iname *.app -prune -perm -2 -print` → the app bundles anyone may write to, as paths.
    /// Nil if a line isn't a path under /Applications.
    public static func worldWritableApps(_ text: String) -> FactValue? {
        let paths = text.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard paths.allSatisfy({ $0.hasPrefix("/Applications/") }) else { return nil }
        return .array(paths.map { .string($0) })
    }

    /// `sysadminctl -screenLock status` (it logs to stderr, with a timestamp prefix) → `{ enabled, delaySeconds }`:
    /// how soon a password is required after sleep or the screen saver starts.
    public static func screenLock(_ text: String) -> FactValue? {
        if text.range(of: #"screenLock is off"#, options: .regularExpression) != nil { return .object(["enabled": .bool(false)]) }
        if text.contains("screenLock delay is immediate") { return .object(["enabled": .bool(true), "delaySeconds": .int(0)]) }
        if let n = firstMatch(#"screenLock delay is (\d+) seconds?"#, in: text), let seconds = Int(n) {
            return .object(["enabled": .bool(true), "delaySeconds": .int(seconds)])
        }
        return nil
    }

    /// `sysadminctl -smbGuestAccess status` (stderr, with a timestamp prefix) → whether guests may open SMB shares.
    /// This is its own setting: it stays on while File Sharing is off and applies once sharing is turned on.
    public static func smbGuestAccess(_ text: String) -> FactValue? {
        switch firstMatch(#"SMB guest access (enabled|disabled)"#, in: text) {
        case "enabled": return .bool(true)
        case "disabled": return .bool(false)
        default: return nil
        }
    }

    /// `pmset -g custom` → `{ powernap, womp }`, each true if it is on for any power source (AC, battery, UPS). A setting
    /// no source lists is left out (off). Nil when the output has no power source section.
    public static func powerSettings(_ text: String) -> FactValue? {
        let keys: Set<String> = ["powernap", "womp"]
        var o: [String: FactValue] = [:]
        var sections = 0
        for raw in text.split(separator: "\n") {
            let line = String(raw)
            if !line.hasPrefix(" "), line.hasSuffix("Power:") { sections += 1; continue }
            let parts = line.split(separator: " ", omittingEmptySubsequences: true)
            guard sections > 0, parts.count == 2, keys.contains(String(parts[0])), let n = Int(parts[1]) else { continue }
            o[String(parts[0])] = .bool(n != 0 || o[String(parts[0])] == .bool(true))
        }
        return sections > 0 ? .object(o) : nil
    }

    /// `defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled` → whether Bluetooth Sharing is on for
    /// the current user. A missing key or domain is the default, off; any other output is unknown.
    public static func bluetoothSharing(_ result: CommandResult) -> FactValue? {
        let text = result.combined.trimmingCharacters(in: .whitespacesAndNewlines)
        if result.status == 0 {
            switch text {
            case "1": return .bool(true)
            case "0": return .bool(false)
            default: return nil
            }
        }
        if text.contains("does not exist") || text.contains("not found") { return .bool(false) }
        return nil
    }

    /// `launchctl print system/com.apple.timed` → whether the time synchronisation daemon is loaded. Exit 0 is loaded;
    /// exit 113 ("Could not find service") is not loaded (unloaded or disabled); any other failure is unknown.
    public static func timeSyncDaemon(_ result: CommandResult) -> FactValue? {
        if result.status == 0 { return .bool(true) }
        if result.status == 113 || result.combined.contains("Could not find service") { return .bool(false) }
        return nil
    }

    /// `sudo -V` run as root → `{ timeoutMinutes, timestampType, logAllowed }`. sudoers prints a line for each
    /// timeout and tuple setting, but a flag only when it's on, so a missing "Log when a command is allowed" line is
    /// `false`. Without root, sudo prints only its version: no timeout or type line, so unknown (nil).
    public static func sudoSettings(_ text: String) -> FactValue? {
        guard let timeout = firstMatch(#"Authentication timestamp timeout: (-?[0-9]+(?:\.[0-9]+)?) minutes"#, in: text)
                .flatMap(Double.init),
              let type = firstMatch(#"Type of authentication timestamp record: ([a-z]+)"#, in: text) else { return nil }
        return .object(["timeoutMinutes": .double(timeout), "timestampType": .string(type),
                        "logAllowed": .bool(text.contains("Log when a command is allowed by sudoers"))])
    }

    /// `nvram boot-args` → whether Apple Mobile File Integrity is on: `false` if a boot argument
    /// `amfi_get_out_of_my_way` is set to anything but 0 (alone, as a flag, it counts as set). No `boot-args`
    /// variable ("data was not found") is the default, on; any other failure is unknown.
    public static func amfiEnabled(_ result: CommandResult) -> FactValue? {
        guard result.status == 0 else {
            return result.combined.contains("data was not found") ? .bool(true) : nil
        }
        // "boot-args\t<arguments>"
        guard let tab = result.stdout.firstIndex(of: "\t"), result.stdout[..<tab] == "boot-args" else { return nil }
        let off = result.stdout[result.stdout.index(after: tab)...].split(whereSeparator: \.isWhitespace).contains { arg in
            let parts = arg.split(separator: "=", maxSplits: 1)
            guard parts.first == "amfi_get_out_of_my_way" else { return false }
            guard parts.count == 2 else { return true }
            return !["0", "0x0", "0x00"].contains(parts[1].lowercased())
        }
        return .bool(!off)
    }

    /// The folder CIS 5.1.6 covers: /System on the data volume, the part of /System that isn't sealed.
    public static let systemFolderRoot = "/System/Volumes/Data/System"

    /// `find <systemFolderRoot> -type d -perm -2 -print` as root → `{ count, paths, unreadable }`: the world-writable
    /// folders (the first 50 paths) and how many folders find couldn't read (one stderr line each). Asset folders
    /// named `locks` or `downloadDir`, and what's in them, are left out: MobileAsset makes them world-writable on
    /// purpose. Unknown (nil) if the root is missing or a line isn't under it.
    public static func worldWritableSystemFolders(stdout: String, stderr: String) -> FactValue? {
        let root = systemFolderRoot
        if stderr.contains("\(root): No such file or directory") { return nil }
        let lines = stdout.split(separator: "\n").map(String.init).filter { !$0.isEmpty }
        guard lines.allSatisfy({ $0 == root || $0.hasPrefix(root + "/") }) else { return nil }
        let excluded: Set<Substring> = ["locks", "downloadDir"]
        let paths = lines.filter { path in !path.split(separator: "/").contains { excluded.contains($0) } }.sorted()
        let unreadable = stderr.split(separator: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
        return .object(["count": .int(paths.count), "paths": .array(paths.prefix(50).map { .string($0) }),
                        "unreadable": .int(unreadable)])
    }

    /// Internet Sharing from `/Library/Preferences/SystemConfiguration/com.apple.nat.plist` (`NAT.Enabled`) and the
    /// managed MCX `forceInternetSharingOff`, which wins. No plist (nil) means it was never turned on.
    public static func internetSharing(nat: [String: FactValue]?, mcx: [String: FactValue]?) -> FactValue? {
        if mcx?["forceInternetSharingOff"] == .bool(true) { return .bool(false) }
        guard let nat else { return .bool(false) }
        switch nat["NAT"]?.object?["Enabled"] {
        case .int(let n)?: return .bool(n != 0)
        case .bool(let b)?: return .bool(b)
        case nil: return .bool(false)
        default: return nil
        }
    }

    /// `systemextensionsctl list` → `[{ category, teamID, bundleID, version, name, state, enabled, active }]`.
    /// Strict: the "N extension(s)" count must match the rows read, or the output isn't trusted (nil).
    public static func systemExtensions(_ text: String) -> FactValue? {
        guard let countText = firstMatch(#"^(\d+) extension\(s\)"#, in: text), let count = Int(countText) else { return nil }
        guard let row = try? NSRegularExpression(pattern: #"^(\*?)\t(\*?)\t(\S+)\t(\S+) \(([^)]*)\)\t(.*)\t\[([^\]]*)\]\s*$"#) else { return nil }
        var category = ""
        var items: [FactValue] = []
        for line in text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init) {
            if line.hasPrefix("--- ") { category = String(line.dropFirst(4)).trimmingCharacters(in: .whitespaces); continue }
            guard let m = row.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)) else { continue }
            func g(_ i: Int) -> String { Range(m.range(at: i), in: line).map { String(line[$0]) } ?? "" }
            items.append(.object([
                "category": .string(category), "enabled": .bool(g(1) == "*"), "active": .bool(g(2) == "*"),
                "teamID": .string(g(3)), "bundleID": .string(g(4)), "version": .string(g(5)),
                "name": .string(g(6).trimmingCharacters(in: .whitespaces)), "state": .string(g(7)),
            ]))
        }
        return items.count == count ? .array(items) : nil
    }

    /// `spctl --assess --type execute -vv <path>` → Gatekeeper's verdict and its source, e.g.
    /// "<path>: accepted" / "source=Notarized Developer ID". Nil if neither verdict is there for that path.
    public static func spctlAssessment(_ text: String, path: String) -> (accepted: Bool, source: String?)? {
        let lines = text.split(separator: "\n").map(String.init)
        let accepted: Bool
        if lines.contains("\(path): accepted") { accepted = true }
        else if lines.contains("\(path): rejected") { accepted = false }
        else { return nil }
        let source = lines.first { $0.hasPrefix("source=") }.map { String($0.dropFirst("source=".count)) }
        return (accepted, source)
    }

    /// `dscl . -read /Groups/admin GroupMembership` → sorted member names. A group without the key has no members.
    public static func groupMembers(_ text: String) -> FactValue? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.contains("No such key: GroupMembership") { return .array([]) }
        guard trimmed.hasPrefix("GroupMembership:") else { return nil }
        let names = trimmed.dropFirst("GroupMembership:".count).split(whereSeparator: \.isWhitespace).map(String.init)
        return .array(Set(names).sorted().map(FactValue.string))
    }

    /// A property list (XML or binary) → object. Dates become ISO 8601 strings, data becomes base64.
    public static func propertyList(_ data: Data) -> FactValue? {
        guard let value = try? PropertyListDecoder().decode(FactValue.self, from: data), value.object != nil else { return nil }
        return value
    }

    static func firstMatch(_ pattern: String, in text: String) -> String? {
        guard let re = try? NSRegularExpression(pattern: pattern),
              let m = re.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              m.numberOfRanges > 1, let r = Range(m.range(at: 1), in: text) else { return nil }
        return String(text[r]).trimmingCharacters(in: .whitespaces)
    }
}
