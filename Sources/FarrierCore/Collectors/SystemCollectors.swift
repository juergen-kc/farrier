import Foundation

/// What happened when collecting one fact. Shown by `farrier facts`, so a missing fact is never a mystery.
public struct CollectionNote: Sendable, Codable, Hashable {
    public enum Status: String, Sendable, Codable {
        case collected
        case unavailable  // the tool or file doesn't exist here (for example on Linux)
        case unparsed     // the tool ran, but its output wasn't recognised (a parser needs updating)
        case failed       // the tool failed or timed out
    }

    public let fact: String
    public let status: Status
    public let source: String
    public let detail: String?

    public init(fact: String, status: Status, source: String, detail: String?) {
        self.fact = fact
        self.status = status
        self.source = source
        self.detail = detail
    }
}

public struct CollectionResult: Sendable {
    public let facts: [String: FactValue]
    public let notes: [CollectionNote]

    public init(facts: [String: FactValue], notes: [CollectionNote]) {
        self.facts = facts
        self.notes = notes
    }

    /// Adds another result (for example the helper's T1 facts) to this one.
    /// When both have a note for the same fact, the one that collected it wins (the other's note is dropped), so a
    /// fact is never shown as both collected and unavailable. If both collected it, `other`'s value and note win.
    /// Fills `launchd.items` entries the CLI couldn't read from the helper's `launchd.systemItems`, then drops that
    /// helper-only fact (it only exists to fill these in). If the helper couldn't provide it, its note stays.
    public func withPrivilegedLaunchItems() -> CollectionResult {
        let helperFact = "launchd.systemItems"
        guard let privileged = facts[helperFact] else { return self }
        var f = facts
        f[helperFact] = nil
        var n = notes.filter { $0.fact != helperFact }
        if let items = f[LaunchItemsCollector.fact] {
            let (merged, filled, dropped) = LaunchItemsCollector.fillUnreadable(items, from: privileged)
            f[LaunchItemsCollector.fact] = merged
            if filled + dropped > 0, let i = n.firstIndex(where: { $0.fact == LaunchItemsCollector.fact }) {
                let old = n[i]
                // The CLI counted its unchecked items before the merge: count them again.
                let unchecked = (merged.array ?? []).filter { $0.object?["signature"]?.object?["notarized"] == nil }.count
                var detail = old.detail ?? ""
                // Dropped placeholders change the total too.
                if let re = try? NSRegularExpression(pattern: #"^\d+ item\(s\)"#) {
                    detail = re.stringByReplacingMatches(in: detail, range: NSRange(detail.startIndex..., in: detail),
                                                         withTemplate: "\((merged.array ?? []).count) item(s)")
                }
                if let re = try? NSRegularExpression(pattern: #", \d+ not fully checked"#) {
                    detail = re.stringByReplacingMatches(in: detail, range: NSRange(detail.startIndex..., in: detail),
                                                         withTemplate: unchecked > 0 ? ", \(unchecked) not fully checked" : "")
                }
                let extra = "\(filled) read through the helper" + (dropped > 0 ? ", \(dropped) without a program dropped" : "")
                n[i] = CollectionNote(fact: old.fact, status: old.status, source: old.source + " + helper",
                                      detail: [detail.isEmpty ? nil : detail, extra].compactMap { $0 }.joined(separator: "; "))
            }
        }
        return CollectionResult(facts: f, notes: n)
    }

    public func merging(_ other: CollectionResult) -> CollectionResult {
        let mine = notes.filter { other.facts[$0.fact] == nil }
        let theirs = other.notes.filter { other.facts[$0.fact] != nil || facts[$0.fact] == nil }
        return CollectionResult(facts: facts.merging(other.facts) { _, new in new }, notes: mine + theirs)
    }
}

/// Collectors for the facts `posture.core` uses, all read-only and unprivileged (tier T0). Facts that need root
/// or Full Disk Access (installed profile payloads, TCC grants) come with the helper, through `readPrivileged`.
/// The catalog is in docs/FACTS.md.
public struct SystemCollectors: Sendable {
    public let runner: CommandRunning
    public let readFile: @Sendable (String) -> Data?
    /// Separate from `readFile`, so an absent file can be told apart from one that exists but can't be read.
    public let fileExists: @Sendable (String) -> Bool
    public let signatures: CodeSignatureChecking
    /// Directory entries (names), or nil if the directory can't be listed. Only asked after `fileExists`.
    public let listDirectory: @Sendable (String) -> [String]?

    public init(runner: CommandRunning = ProcessRunner(),
                readFile: @escaping @Sendable (String) -> Data? = { FileManager.default.contents(atPath: $0) },
                fileExists: @escaping @Sendable (String) -> Bool = { FileManager.default.fileExists(atPath: $0) },
                signatures: CodeSignatureChecking = SecurityFrameworkSignatures(),
                listDirectory: @escaping @Sendable (String) -> [String]? = { try? FileManager.default.contentsOfDirectory(atPath: $0) }) {
        self.runner = runner
        self.readFile = readFile
        self.fileExists = fileExists
        self.signatures = signatures
        self.listDirectory = listDirectory
    }

    /// A property-list file: absent (nil, nil), read (object, nil), or present but unreadable/corrupt (nil, problem).
    func loadPlist(_ path: String) -> (object: [String: FactValue]?, problem: String?) {
        guard fileExists(path) else { return (nil, nil) }
        guard let data = readFile(path) else { return (nil, "cannot read \(path)") }
        guard let object = Parsers.propertyList(data)?.object else { return (nil, "cannot parse \(path)") }
        return (object, nil)
    }

    /// Fact id → how to collect it.
    struct Source: Sendable {
        let fact: String
        let executable: String
        let arguments: [String]
        let parse: @Sendable (CommandResult) -> FactValue?
    }

    static let commandSources: [Source] = [
        Source(fact: "os.version", executable: "/usr/bin/sw_vers", arguments: []) { Parsers.swVers($0.stdout) },
        Source(fact: "filevault.status", executable: "/usr/bin/fdesetup", arguments: ["status"]) { Parsers.fdesetupStatus($0.combined) },
        Source(fact: "sip.status", executable: "/usr/bin/csrutil", arguments: ["status"]) { Parsers.csrutilStatus($0.combined) },
        Source(fact: "gatekeeper.assessments", executable: "/usr/sbin/spctl", arguments: ["--status"]) { Parsers.spctlStatus($0.combined) },
        Source(fact: "firewall.globalState", executable: "/usr/libexec/ApplicationFirewall/socketfilterfw",
               arguments: ["--getglobalstate"]) { Parsers.firewallGlobalState($0.combined) },
        Source(fact: "mdm.enrollment", executable: "/usr/bin/profiles", arguments: ["status", "-type", "enrollment"]) {
            Parsers.profilesEnrollment($0.combined)
        },
        Source(fact: "firewall.stealthMode", executable: "/usr/libexec/ApplicationFirewall/socketfilterfw",
               arguments: ["--getstealthmode"]) { Parsers.firewallStealthMode($0.combined) },
        Source(fact: "sip.authenticatedRoot", executable: "/usr/bin/csrutil", arguments: ["authenticated-root", "status"]) {
            Parsers.authenticatedRoot($0.combined)
        },
        Source(fact: "accounts.rootEnabled", executable: "/usr/bin/dscl", arguments: [".", "-read", "/Users/root", "AuthenticationAuthority"]) {
            Parsers.rootAccountEnabled($0.combined)
        },
        Source(fact: "accounts.passwordHintCount", executable: "/usr/bin/dscl", arguments: ["-plist", ".", "-readall", "/Users", "RecordName", "hint"]) {
            $0.status == 0 ? Parsers.passwordHintCount($0.stdout) : nil
        },
        Source(fact: "accounts.openHomeFolderCount", executable: "/usr/bin/find",
               arguments: ["/Users", "-mindepth", "1", "-maxdepth", "1", "-type", "d", "!", "(", "-perm", "700", "-o", "-perm", "711", ")"]) {
            $0.status == 0 ? Parsers.openHomeFolderCount($0.stdout) : nil
        },
        // Stops at each bundle (-prune): apps inside other apps aren't checked, and the walk takes milliseconds.
        Source(fact: "apps.worldWritable", executable: "/usr/bin/find",
               arguments: ["/Applications", "-type", "d", "-iname", "*.app", "-prune", "-perm", "-2", "-print"]) {
            $0.status == 0 ? Parsers.worldWritableApps($0.stdout) : nil
        },
        Source(fact: "screenlock", executable: "/usr/sbin/sysadminctl", arguments: ["-screenLock", "status"]) {
            Parsers.screenLock($0.combined)
        },
        Source(fact: "smb.guestAccess", executable: "/usr/sbin/sysadminctl", arguments: ["-smbGuestAccess", "status"]) {
            Parsers.smbGuestAccess($0.combined)
        },
        Source(fact: "power.settings", executable: "/usr/bin/pmset", arguments: ["-g", "custom"]) {
            $0.status == 0 ? Parsers.powerSettings($0.stdout) : nil
        },
        // Per user: the current user's setting (the collectors run as the user, not as root).
        Source(fact: "sharing.bluetooth", executable: "/usr/bin/defaults",
               arguments: ["-currentHost", "read", "com.apple.Bluetooth", "PrefKeyServicesEnabled"]) {
            Parsers.bluetoothSharing($0)
        },
        // The system domain can be read without privileges; loaded is what mSCP checks (timed runs on demand).
        // Only the verdict is kept, not the boot arguments themselves.
        Source(fact: "amfi.enabled", executable: "/usr/sbin/nvram", arguments: ["boot-args"]) {
            Parsers.amfiEnabled($0)
        },
        Source(fact: "time.syncDaemon", executable: "/bin/launchctl", arguments: ["print", "system/com.apple.timed"]) {
            Parsers.timeSyncDaemon($0)
        },
        // Sockets of all users are listed without privileges (no process names, which would need root).
        Source(fact: "network.listeningTCP", executable: "/usr/sbin/netstat", arguments: ["-anp", "tcp"]) {
            Parsers.listeningTCPPorts($0.stdout)
        },
    ]

    /// Commands that legitimately print nothing when run unprivileged, and why.
    static let emptyOutputHints: [String: String] = [
        "network.listeningTCP": "no sockets visible without privileges (macOS 27+); the privileged helper collects it",
    ]

    /// Software update settings: the local preferences, with managed preferences (from a profile) taking precedence.
    static let softwareUpdatePlist = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
    static let softwareUpdateManagedPlist = "/Library/Managed Preferences/com.apple.SoftwareUpdate.plist"
    static let commercePlist = "/Library/Preferences/com.apple.commerce.plist"
    static let commerceManagedPlist = "/Library/Managed Preferences/com.apple.commerce.plist"
    static let softwareUpdateKeys = [
        "AutomaticCheckEnabled", "AutomaticDownload", "CriticalUpdateInstall", "ConfigDataInstall",
        "AutomaticallyInstallMacOSUpdates", "AutomaticallyInstallAppUpdates",
    ]

    public func collect() -> CollectionResult {
        var facts: [String: FactValue] = [:]
        var notes: [CollectionNote] = []

        for source in Self.commandSources {
            let label = ([source.executable] + source.arguments).joined(separator: " ")
            guard let result = runner.run(source.executable, source.arguments, timeout: 10) else {
                notes.append(CollectionNote(fact: source.fact, status: .unavailable, source: label, detail: "not found"))
                continue
            }
            if result.timedOut {
                notes.append(CollectionNote(fact: source.fact, status: .failed, source: label, detail: "timed out"))
                continue
            }
            if let value = source.parse(result) {
                facts[source.fact] = value
                notes.append(CollectionNote(fact: source.fact, status: .collected, source: label, detail: nil))
            } else if result.status == 0 && result.combined.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                      let hint = Self.emptyOutputHints[source.fact] {
                // Nothing at all, by design of the OS, not a parser problem.
                notes.append(CollectionNote(fact: source.fact, status: .unavailable, source: label, detail: hint))
            } else {
                let snippet = result.combined.trimmingCharacters(in: .whitespacesAndNewlines).prefix(160)
                notes.append(CollectionNote(fact: source.fact, status: result.status == 0 ? .unparsed : .failed,
                                            source: label, detail: "exit \(result.status): \(snippet)"))
            }
        }

        collectSoftwareUpdate(into: &facts, notes: &notes)
        collectLoginWindow(into: &facts, notes: &notes)
        collectInternetSharing(into: &facts, notes: &notes)
        collectScreenSaverIdleTime(into: &facts, notes: &notes)
        collectDeclarationTypes(into: &facts, notes: &notes)
        collectManagedPreferences(into: &facts, notes: &notes)
        // The Guest account's home folder, left behind after the account was turned off. Only whether it exists, and
        // only where /Users does: elsewhere "absent" would be a guess.
        if fileExists("/Users") {
            facts["accounts.guestHomeFolder"] = .bool(fileExists(Self.guestHomeFolder))
            notes.append(CollectionNote(fact: "accounts.guestHomeFolder", status: .collected, source: Self.guestHomeFolder, detail: nil))
        } else {
            notes.append(CollectionNote(fact: "accounts.guestHomeFolder", status: .unavailable, source: "/Users", detail: "not found"))
        }

        let volumes = VolumeEncryptionCollector(runner: runner).collect()
        if let value = volumes.value { facts[VolumeEncryptionCollector.fact] = value }
        notes.append(volumes.note)

        let launch = LaunchItemsCollector(fileExists: fileExists, readFile: readFile, signatures: signatures).collect()
        if let value = launch.value { facts[LaunchItemsCollector.fact] = value }
        notes.append(launch.note)
        return CollectionResult(facts: facts, notes: notes)
    }

    static let managedPreferencesDirectory = "/Library/Managed Preferences"
    static let guestHomeFolder = "/Users/Guest"

    static let loginWindowPlist = "/Library/Preferences/com.apple.loginwindow.plist"
    static let loginWindowManagedPlist = "/Library/Managed Preferences/com.apple.loginwindow.plist"
    static let mcxManagedPlist = "/Library/Managed Preferences/com.apple.MCX.plist"

    /// Login window settings, as in effect: `{ GuestEnabled, RetriesUntilHint, SHOWFULLNAME, autoLogin }`.
    /// Managed values win: the MCX guest controls (`DisableGuestAccount`, `EnableGuestAccount`) over a managed or local
    /// `GuestEnabled`; a managed `DisableAutoLoginClient` over any `autoLoginUser`. `autoLogin` says whether automatic
    /// login is on (the user's name isn't kept); the others only when set. Read when either plist exists.
    func collectLoginWindow(into facts: inout [String: FactValue], notes: inout [CollectionNote]) {
        let fact = "loginwindow.prefs"
        let (local, localProblem) = loadPlist(Self.loginWindowPlist)
        let (managed, managedProblem) = loadPlist(Self.loginWindowManagedPlist)
        let (mcx, mcxProblem) = loadPlist(Self.mcxManagedPlist)
        // Managed settings that can't be read could override anything: unknown, not the local values.
        if let problem = managedProblem ?? mcxProblem ?? localProblem {
            notes.append(CollectionNote(fact: fact, status: .failed, source: Self.loginWindowPlist, detail: problem))
            return
        }
        guard local != nil || managed != nil || mcx != nil else {
            notes.append(CollectionNote(fact: fact, status: .unavailable, source: Self.loginWindowPlist, detail: "not found"))
            return
        }
        var o: [String: FactValue] = [:]
        for key in ["GuestEnabled", "RetriesUntilHint", "SHOWFULLNAME"] {
            if let v = managed?[key] ?? local?[key] { o[key] = v }
        }
        if mcx?["DisableGuestAccount"] == .bool(true) {
            o["GuestEnabled"] = .bool(false)
        } else if case .bool(let enabled)? = mcx?["EnableGuestAccount"] {
            o["GuestEnabled"] = .bool(enabled)
        }
        let disabledByPolicy = managed?["com.apple.login.mcx.DisableAutoLoginClient"] == .bool(true)
        let user = (managed?["autoLoginUser"] ?? local?["autoLoginUser"])?.string ?? ""
        o["autoLogin"] = .bool(!disabledByPolicy && !user.isEmpty)
        facts[fact] = .object(o)
        let source = managed == nil && mcx == nil ? Self.loginWindowPlist : "\(Self.loginWindowPlist) + managed"
        notes.append(CollectionNote(fact: fact, status: .collected, source: source, detail: nil))
    }

    static let systemConfigurationFolder = "/Library/Preferences/SystemConfiguration"
    /// `screensaver.idleTime`: seconds of inactivity before the screen saver starts for the current user, 0 for never.
    /// A profile's value wins: the user's own managed preferences, then the computer's; otherwise the user's ByHost
    /// setting (`defaults -currentHost`). Not set anywhere: left out, as macOS' default isn't documented.
    func collectScreenSaverIdleTime(into facts: inout [String: FactValue], notes: inout [CollectionNote]) {
        let fact = "screensaver.idleTime"
        for path in [Self.screenSaverManagedPlist(user: NSUserName()), "\(Self.managedPreferencesDirectory)/com.apple.screensaver.plist"] {
            let (managed, problem) = loadPlist(path)
            if let problem {
                notes.append(CollectionNote(fact: fact, status: .failed, source: path, detail: problem))
                return
            }
            if let value = managed?["idleTime"] {
                guard let number = value.number, let seconds = Int(exactly: number) else {
                    notes.append(CollectionNote(fact: fact, status: .unparsed, source: path, detail: "idleTime is not a number"))
                    return
                }
                facts[fact] = .int(seconds)
                notes.append(CollectionNote(fact: fact, status: .collected, source: path, detail: nil))
                return
            }
        }
        let arguments = ["-currentHost", "read", "com.apple.screensaver", "idleTime"]
        let label = (["/usr/bin/defaults"] + arguments).joined(separator: " ")
        guard let result = runner.run("/usr/bin/defaults", arguments, timeout: 10) else {
            notes.append(CollectionNote(fact: fact, status: .unavailable, source: label, detail: "not found"))
            return
        }
        let text = result.combined.trimmingCharacters(in: .whitespacesAndNewlines)
        if result.status == 0, let seconds = Int(text) {
            facts[fact] = .int(seconds)
            notes.append(CollectionNote(fact: fact, status: .collected, source: label, detail: nil))
        } else if text.contains("does not exist") || text.contains("not found") {
            notes.append(CollectionNote(fact: fact, status: .unavailable, source: label, detail: "not set"))
        } else {
            notes.append(CollectionNote(fact: fact, status: result.status == 0 ? .unparsed : .failed, source: label,
                                        detail: "exit \(result.status): \(text.prefix(160))"))
        }
    }

    static func screenSaverManagedPlist(user: String) -> String {
        "\(managedPreferencesDirectory)/\(user)/com.apple.screensaver.plist"
    }

    static let natPlist = "/Library/Preferences/SystemConfiguration/com.apple.nat.plist"

    /// `sharing.internet`: whether Internet Sharing is on. A managed `forceInternetSharingOff` wins; no nat plist (in an
    /// existing SystemConfiguration folder) means it was never turned on. A plist that can't be read makes it unknown.
    func collectInternetSharing(into facts: inout [String: FactValue], notes: inout [CollectionNote]) {
        let fact = "sharing.internet"
        let (nat, natProblem) = loadPlist(Self.natPlist)
        let (mcx, mcxProblem) = loadPlist(Self.mcxManagedPlist)
        if let problem = mcxProblem ?? natProblem {
            notes.append(CollectionNote(fact: fact, status: .failed, source: Self.natPlist, detail: problem))
            return
        }
        // No plist is "never turned on" only where its folder exists; elsewhere it would be a guess.
        if nat == nil, mcx?["forceInternetSharingOff"] != .bool(true), !fileExists(Self.systemConfigurationFolder) {
            notes.append(CollectionNote(fact: fact, status: .unavailable, source: Self.natPlist, detail: "not found"))
            return
        }
        guard let value = Parsers.internetSharing(nat: nat, mcx: mcx) else {
            notes.append(CollectionNote(fact: fact, status: .unparsed, source: Self.natPlist, detail: "NAT.Enabled is not a number"))
            return
        }
        facts[fact] = value
        notes.append(CollectionNote(fact: fact, status: .collected, source: Self.natPlist, detail: nil))
    }

    /// `mdm.managedPreferences` alone, parsed (the helper checks it before changing a setting). Nil if unreadable.
    public func managedPreferences() -> [String: Set<String>]? {
        var facts: [String: FactValue] = [:]
        var notes: [CollectionNote] = []
        collectManagedPreferences(into: &facts, notes: &notes)
        return PostureEngine.managedPreferences(StaticFactStore(facts))
    }

    /// Computer-level managed preferences: every domain a profile sets, with its keys, `{ domain: [keys] }`. Any
    /// profile can write them (Custom Settings, not only a setting's own payload), and their values win over the
    /// local ones. No directory means none (`{}`); a domain file that can't be read makes the whole fact unknown,
    /// because it could hide a managed key. Per-user subfolders aren't read yet.
    func collectManagedPreferences(into facts: inout [String: FactValue], notes: inout [CollectionNote]) {
        let fact = CoreFacts.managedPreferences
        let dir = Self.managedPreferencesDirectory
        guard fileExists(dir) else {
            facts[fact] = .object([:])
            notes.append(CollectionNote(fact: fact, status: .collected, source: dir, detail: "no managed preferences"))
            return
        }
        guard let names = listDirectory(dir) else {
            notes.append(CollectionNote(fact: fact, status: .failed, source: dir, detail: "cannot list \(dir)"))
            return
        }
        var domains: [String: FactValue] = [:]
        for name in names.sorted() where name.hasSuffix(".plist") {
            let (object, problem) = loadPlist("\(dir)/\(name)")
            guard let object else {
                notes.append(CollectionNote(fact: fact, status: .failed, source: dir, detail: problem ?? "cannot read \(name)"))
                return
            }
            // Profile bookkeeping (PayloadUUID, _manualProfile, …) isn't a setting.
            let keys = object.keys.filter { !$0.hasPrefix("_") && !$0.hasPrefix("Payload") }
            domains[String(name.dropLast(".plist".count))] = .array(keys.sorted().map(FactValue.string))
        }
        facts[fact] = .object(domains)
        notes.append(CollectionNote(fact: fact, status: .collected, source: dir, detail: nil))
    }

    /// Declarative Device Management declarations only ever come from an MDM server, so a Mac that isn't
    /// MDM-enrolled has none: `[]`. On an enrolled Mac they can't be read yet, so the fact is left out, and rules a
    /// declaration could manage stay "management unknown" (never fixed).
    func collectDeclarationTypes(into facts: inout [String: FactValue], notes: inout [CollectionNote]) {
        let fact = CoreFacts.declarationTypes
        let source = CoreFacts.enrollment
        switch facts[CoreFacts.enrollment]?.object?["mdm"] {
        case .bool(false)?:
            facts[fact] = .array([])
            notes.append(CollectionNote(fact: fact, status: .collected, source: source, detail: "not MDM-enrolled, so no declarations"))
        case .bool(true)?:
            notes.append(CollectionNote(fact: fact, status: .unavailable, source: source,
                                        detail: "MDM-enrolled: reading declarations isn't supported yet"))
        default:
            notes.append(CollectionNote(fact: fact, status: .unavailable, source: source, detail: "MDM enrollment is unknown"))
        }
    }

    /// The effective software update settings and the keys a profile manages (the helper re-reads them before and
    /// after changing them). Nil if they can't be read.
    public func softwareUpdateSettings() -> (prefs: [String: FactValue], managedKeys: Set<String>)? {
        var facts: [String: FactValue] = [:]
        var notes: [CollectionNote] = []
        collectSoftwareUpdate(into: &facts, notes: &notes)
        guard let prefs = facts["softwareupdate.prefs"]?.object else { return nil }
        let managed = Set((facts["softwareupdate.managedKeys"]?.array ?? []).compactMap(\.string))
        return (prefs, managed)
    }

    func collectSoftwareUpdate(into facts: inout [String: FactValue], notes: inout [CollectionNote]) {
        let fact = "softwareupdate.prefs"
        let (local, localProblem) = loadPlist(Self.softwareUpdatePlist)
        let (managed, managedProblem) = loadPlist(Self.softwareUpdateManagedPlist)
        // Managed settings that exist but can't be read must not be replaced by local values: those might not be
        // the effective settings. The fact stays unknown.
        if let managedProblem {
            notes.append(CollectionNote(fact: fact, status: .failed, source: Self.softwareUpdateManagedPlist, detail: managedProblem))
            return
        }
        if let localProblem, managed == nil {
            notes.append(CollectionNote(fact: fact, status: .failed, source: Self.softwareUpdatePlist, detail: localProblem))
            return
        }
        guard local != nil || managed != nil else {
            notes.append(CollectionNote(fact: fact, status: .unavailable, source: Self.softwareUpdatePlist, detail: "not found"))
            return
        }
        var merged: [String: FactValue] = [:]
        var managedKeys: [FactValue] = []
        for key in Self.softwareUpdateKeys {
            if let v = managed?[key] {
                merged[key] = v
                managedKeys.append(.string(key))
            } else if let v = local?[key] {
                merged[key] = v
            }
            // Absent keys stay absent: a rule either judges them by Apple's documented default (`default:`) or
            // reports them as unknown.
        }
        // App Store updates can also be set as com.apple.commerce's AutoUpdate (managed or local). A managed SoftwareUpdate
        // key wins, then a managed commerce value, then the local SoftwareUpdate key, then the local commerce value.
        let appKey = "AutomaticallyInstallAppUpdates"
        if managed?[appKey] == nil {
            let (commerceManaged, _) = loadPlist(Self.commerceManagedPlist)
            let (commerceLocal, _) = loadPlist(Self.commercePlist)
            if let v = commerceManaged?["AutoUpdate"], v.isBool {
                merged[appKey] = v
                managedKeys.append(.string(appKey))
            } else if merged[appKey] == nil, let v = commerceLocal?["AutoUpdate"], v.isBool {
                merged[appKey] = v
            }
        }
        // The local settings couldn't be read, but a profile exists: a key the profile doesn't set is unknown, not unset.
        // Rules judge an unset key by Apple's default, so report the whole fact as unreadable rather than let a
        // possibly disabled local setting pass as that default.
        if let localProblem, merged.count < Self.softwareUpdateKeys.count {
            notes.append(CollectionNote(fact: fact, status: .failed, source: Self.softwareUpdatePlist,
                                        detail: "\(localProblem); the profile sets only \(merged.count) of \(Self.softwareUpdateKeys.count) key(s)"))
            return
        }
        facts[fact] = .object(merged)
        facts["softwareupdate.managedKeys"] = .array(managedKeys)
        notes.append(CollectionNote(fact: fact, status: .collected,
                                    source: managed == nil ? Self.softwareUpdatePlist : "\(Self.softwareUpdatePlist) + managed",
                                    detail: merged.count < Self.softwareUpdateKeys.count ? "\(Self.softwareUpdateKeys.count - merged.count) key(s) not set" : nil))
    }
}

/// Facts collected live, as a FactStore.
extension StaticFactStore {
    public init(_ result: CollectionResult) { self.init(result.facts) }
}
