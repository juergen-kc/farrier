import Foundation
import Testing
@testable import FarrierCore

private func packs() throws -> [RulePack] {
    let (packs, issues) = RuleLinter.loadPacks(at: [repoRoot.appendingPathComponent("rules/posture").path], source: .bundled)
    try #require(issues.filter { $0.level == .error }.isEmpty, "\(issues)")
    return packs
}

private func status(_ id: String, _ facts: [String: FactValue]) throws -> Finding.Status {
    try #require(PostureEngine.evaluate(try packs(), facts: StaticFactStore(facts)).findings.first { $0.ruleID == id }).status
}

private func plist(_ d: [String: Any]) -> Data { try! PropertyListSerialization.data(fromPropertyList: d, format: .xml, options: 0) }

@Suite("posture.core: the 45 checks")
struct PostureCoreTests {
    @Test func packHas45ChecksWithGuidanceAndMappings() throws {
        let rules = try packs().flatMap(\.rules).compactMap { r -> CheckRule? in if case .check(let c) = r { return c } else { return nil } }
        #expect(rules.count == 45)
        #expect(Set(rules.map(\.id)).count == 45)
        // Every rule either fixes itself or tells the user how.
        for r in rules { #expect(r.remediation.automatic || r.remediation.guidance?.isEmpty == false, "\(r.id)") }
        #expect(rules.filter { $0.mappings["mscp"] != nil }.count >= 42)
    }

    @Test func parsers() {
        #expect(Parsers.authenticatedRoot("Authenticated Root status: enabled\n") == .string("enabled"))
        #expect(Parsers.authenticatedRoot("Authenticated Root status: disabled") == .string("disabled"))
        #expect(Parsers.authenticatedRoot("csrutil: unknown") == nil)
        #expect(Parsers.rootAccountEnabled("No such key: AuthenticationAuthority\n") == .bool(false))
        #expect(Parsers.rootAccountEnabled("AuthenticationAuthority: ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>\n") == .bool(true))
        #expect(Parsers.rootAccountEnabled("AuthenticationAuthority: ;DisabledUser;;ShadowHash;\n") == .bool(false))
        #expect(Parsers.rootAccountEnabled("DS Error: -14009") == nil)
        let ts = "2026-11-23 22:10:01.123 sysadminctl[812:1234] "
        #expect(Parsers.screenLock(ts + "screenLock delay is immediate.\n") == .object(["enabled": .bool(true), "delaySeconds": .int(0)]))
        #expect(Parsers.screenLock(ts + "screenLock delay is 300 seconds\n") == .object(["enabled": .bool(true), "delaySeconds": .int(300)]))
        #expect(Parsers.screenLock(ts + "screenLock is off\n") == .object(["enabled": .bool(false)]))
        #expect(Parsers.screenLock("usage: sysadminctl …") == nil)
        #expect(Parsers.smbGuestAccess(ts + "SMB guest access disabled.\n") == .bool(false))
        #expect(Parsers.smbGuestAccess(ts + "SMB guest access enabled.\n") == .bool(true))
        #expect(Parsers.smbGuestAccess("usage: sysadminctl …") == nil)
        #expect(Parsers.openHomeFolderCount("/Users/ann\n/Users/Shared\n/Users/Guest\n/Users/bob\n") == .int(2))
        #expect(Parsers.openHomeFolderCount("/Users/Shared\n") == .int(0))
        #expect(Parsers.openHomeFolderCount("") == .int(0))
        #expect(Parsers.openHomeFolderCount("find: /Users: No such file or directory\n") == nil)
        #expect(Parsers.worldWritableApps("") == .array([]))
        #expect(Parsers.worldWritableApps("/Applications/Tool.app\n/Applications/Utilities/Other.app\n")
                == .array([.string("/Applications/Tool.app"), .string("/Applications/Utilities/Other.app")]))
        #expect(Parsers.worldWritableApps("find: /Applications: Permission denied\n") == nil)
        #expect(Parsers.bluetoothSharing(CommandResult(status: 0, stdout: "1\n")) == .bool(true))
        #expect(Parsers.bluetoothSharing(CommandResult(status: 0, stdout: "0\n")) == .bool(false))
        #expect(Parsers.bluetoothSharing(CommandResult(status: 1, stdout: "", stderr: "Domain 'com.apple.Bluetooth' not found.\n")) == .bool(false))
        #expect(Parsers.bluetoothSharing(CommandResult(status: 1, stdout: "", stderr:
            "The domain/default pair of (com.apple.Bluetooth, PrefKeyServicesEnabled) does not exist\n")) == .bool(false))
        #expect(Parsers.bluetoothSharing(CommandResult(status: 1, stdout: "", stderr: "Could not open prefs\n")) == nil)
        #expect(Parsers.timeSyncDaemon(CommandResult(status: 0, stdout: "system/com.apple.timed = {\n\tstate = running\n")) == .bool(true))
        #expect(Parsers.timeSyncDaemon(CommandResult(status: 113, stdout: "", stderr:
            "Bad request.\nCould not find service \"com.apple.timed\" in domain for system\n")) == .bool(false))
        #expect(Parsers.timeSyncDaemon(CommandResult(status: 1, stdout: "", stderr: "Operation not permitted\n")) == nil)
        let sudoRoot = """
        Sudo version 1.9.17p2
        Sudoers policy plugin version 1.9.17p2
        Sudoers file grammar version 50
        Sudoers path: /etc/sudoers
        Authentication methods: 'pam'
        Syslog facility if syslog is being used for logging: authpriv
        Log when a command is allowed by sudoers
        Log when a command is denied by sudoers
        Authentication timestamp timeout: 5.0 minutes
        Password prompt timeout: 0.0 minutes
        Type of authentication timestamp record: tty
        """
        #expect(Parsers.sudoSettings(sudoRoot) == .object(["timeoutMinutes": .double(5), "timestampType": .string("tty"),
                                                           "logAllowed": .bool(true)]))
        let hardened = sudoRoot.replacingOccurrences(of: "Log when a command is allowed by sudoers\n", with: "")
            .replacingOccurrences(of: "timeout: 5.0", with: "timeout: 0.0").replacingOccurrences(of: "record: tty", with: "record: global")
        #expect(Parsers.sudoSettings(hardened) == .object(["timeoutMinutes": .double(0), "timestampType": .string("global"),
                                                           "logAllowed": .bool(false)]))
        let nvram = { (args: String) in CommandResult(status: 0, stdout: "boot-args\t\(args)\n") }
        #expect(Parsers.amfiEnabled(nvram("")) == .bool(true))
        #expect(Parsers.amfiEnabled(nvram("-v debug=0x144")) == .bool(true))
        #expect(Parsers.amfiEnabled(nvram("-v amfi_get_out_of_my_way=1")) == .bool(false))
        #expect(Parsers.amfiEnabled(nvram("amfi_get_out_of_my_way=0x1 cs_enforcement_disable=1")) == .bool(false))
        #expect(Parsers.amfiEnabled(nvram("amfi_get_out_of_my_way")) == .bool(false))
        #expect(Parsers.amfiEnabled(nvram("amfi_get_out_of_my_way=0")) == .bool(true))
        #expect(Parsers.amfiEnabled(nvram("not_amfi_get_out_of_my_way=1")) == .bool(true))
        #expect(Parsers.amfiEnabled(CommandResult(status: 1, stdout: "", stderr:
            "nvram: Error getting variable - 'boot-args': (iokit/common) data was not found\n")) == .bool(true))
        #expect(Parsers.amfiEnabled(CommandResult(status: 1, stdout: "", stderr: "nvram: (iokit/common) not permitted\n")) == nil)
        #expect(Parsers.amfiEnabled(CommandResult(status: 0, stdout: "something else\n")) == nil)
        let sys = "/System/Volumes/Data/System"
        let found = """
        \(sys)/Library/AssetsV2/locks
        \(sys)/Library/AssetsV2/locks/com.apple.UnifiedAssetFramework
        \(sys)/Library/AssetsV2/downloadDir
        \(sys)/Library/Vendor/blocks
        \(sys)/Library/Vendor/shared
        """
        #expect(Parsers.worldWritableSystemFolders(stdout: found, stderr: "find: \(sys)/Library/Caches/x: Operation not permitted\n")
                == .object(["count": .int(2), "paths": .array([.string(sys + "/Library/Vendor/blocks"), .string(sys + "/Library/Vendor/shared")]),
                            "unreadable": .int(1)]))
        #expect(Parsers.worldWritableSystemFolders(stdout: "", stderr: "")
                == .object(["count": .int(0), "paths": .array([]), "unreadable": .int(0)]))
        #expect(Parsers.worldWritableSystemFolders(stdout: "", stderr: "find: \(sys): No such file or directory\n") == nil)
        #expect(Parsers.worldWritableSystemFolders(stdout: "/tmp\n", stderr: "") == nil)
        let many = (0..<60).map { "\(sys)/d\($0)" }.joined(separator: "\n")
        let capped = Parsers.worldWritableSystemFolders(stdout: many, stderr: "")?.object
        #expect(capped?["count"] == .int(60))
        #expect(capped?["paths"]?.array?.count == 50)
        // Not root: only the version lines.
        #expect(Parsers.sudoSettings("Sudo version 1.9.17p2\nSudoers policy plugin version 1.9.17p2\n") == nil)
        let pmset = """
        Battery Power:
         Sleep On Power Button 1
         powernap             0
         womp                 0
        AC Power:
         Sleep On Power Button 1
         powernap             1
         womp                 0
        """
        #expect(Parsers.powerSettings(pmset) == .object(["powernap": .bool(true), "womp": .bool(false)]))
        // A desktop that lists no womp: left out, so the rule's default (off) applies.
        #expect(Parsers.powerSettings("AC Power:\n powernap             0\n") == .object(["powernap": .bool(false)]))
        #expect(Parsers.powerSettings("") == nil)
        func users(_ records: String...) -> String {
            """
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><array>\(records.joined())</array></plist>
            """
        }
        func user(_ name: String, hint: String? = nil) -> String {
            let h = hint.map { "<key>dsAttrTypeStandard:AuthenticationHint</key><array><string>\($0)</string></array>" } ?? ""
            return "<dict><key>dsAttrTypeStandard:RecordName</key><array><string>\(name)</string></array>\(h)</dict>"
        }
        #expect(Parsers.passwordHintCount(users(user("_amavisd"), user("juergen"))) == .int(0))
        #expect(Parsers.passwordHintCount(users(user("juergen", hint: ""), user("guest", hint: " \n"))) == .int(0))   // empty hints
        #expect(Parsers.passwordHintCount(users(user("juergen", hint: "my dog's name"), user("guest", hint: "x"))) == .int(2))
        // A hint with a line break is still one account's hint.
        #expect(Parsers.passwordHintCount(users(user("juergen", hint: "\nsecret"), user("root"))) == .int(1))
        #expect(Parsers.passwordHintCount(users(user("juergen", hint: "DS Error\nsecret"))) == .int(1))
        #expect(Parsers.passwordHintCount("") == nil)
        #expect(Parsers.passwordHintCount("DS Error: -14009 (eDSUnknownNodeName)\n") == nil)
    }

    @Test func newChecks() throws {
        #expect(try status("posture.core.web-server-off", ["network.listeningTCP": .array([.int(22)])]) == .pass)
        #expect(try status("posture.core.web-server-off", ["network.listeningTCP": .array([.int(80)])]) == .fail)
        #expect(try status("posture.core.nfs-server-off", ["network.listeningTCP": .array([])]) == .pass)
        #expect(try status("posture.core.nfs-server-off", ["network.listeningTCP": .array([.int(111), .int(2049)])]) == .fail)
        #expect(try status("posture.core.account-password-hints", ["accounts.passwordHintCount": .int(0)]) == .pass)
        #expect(try status("posture.core.account-password-hints", ["accounts.passwordHintCount": .int(1)]) == .fail)
        #expect(try status("posture.core.account-password-hints", [:]) == .unknown)
        #expect(try status("posture.core.guest-folder-removed", ["accounts.guestHomeFolder": .bool(false)]) == .pass)
        #expect(try status("posture.core.guest-folder-removed", ["accounts.guestHomeFolder": .bool(true)]) == .fail)
        #expect(try status("posture.core.smb-guest-access-off", ["smb.guestAccess": .bool(false)]) == .pass)
        #expect(try status("posture.core.smb-guest-access-off", ["smb.guestAccess": .bool(true)]) == .fail)
        #expect(try status("posture.core.smb-guest-access-off", [:]) == .unknown)
        #expect(try status("posture.core.internet-sharing-off", ["sharing.internet": .bool(false)]) == .pass)
        #expect(try status("posture.core.internet-sharing-off", ["sharing.internet": .bool(true)]) == .fail)
        #expect(try status("posture.core.bluetooth-sharing-off", ["sharing.bluetooth": .bool(false)]) == .pass)
        #expect(try status("posture.core.bluetooth-sharing-off", ["sharing.bluetooth": .bool(true)]) == .fail)
        #expect(try status("posture.core.time-sync-on", ["time.syncDaemon": .bool(true)]) == .pass)
        #expect(try status("posture.core.time-sync-on", ["time.syncDaemon": .bool(false)]) == .fail)
        #expect(try status("posture.core.time-sync-on", [:]) == .unknown)
        let sudo = { (timeout: Double, type: String, log: Bool) -> [String: FactValue] in
            ["sudo.settings": .object(["timeoutMinutes": .double(timeout), "timestampType": .string(type), "logAllowed": .bool(log)])]
        }
        #expect(try status("posture.core.sudo-timeout-zero", sudo(0, "tty", true)) == .pass)
        #expect(try status("posture.core.sudo-timeout-zero", sudo(5, "tty", true)) == .fail)
        #expect(try status("posture.core.sudo-timeout-zero", sudo(-1, "tty", true)) == .fail)   // never expires
        #expect(try status("posture.core.sudo-per-terminal", sudo(5, "tty", true)) == .pass)
        #expect(try status("posture.core.sudo-per-terminal", sudo(5, "ppid", true)) == .fail)
        #expect(try status("posture.core.sudo-logs-commands", sudo(5, "tty", true)) == .pass)
        #expect(try status("posture.core.sudo-logs-commands", sudo(5, "tty", false)) == .fail)
        #expect(try status("posture.core.amfi-on", ["amfi.enabled": .bool(true)]) == .pass)
        #expect(try status("posture.core.amfi-on", ["amfi.enabled": .bool(false)]) == .fail)
        #expect(try status("posture.core.amfi-on", [:]) == .unknown)
        let sysID = "posture.core.system-folders-not-world-writable"
        #expect(try status(sysID, ["system.worldWritableFolders": .object(["count": .int(0), "paths": .array([]), "unreadable": .int(2)])]) == .pass)
        #expect(try status(sysID, ["system.worldWritableFolders": .object(["count": .int(1),
            "paths": .array([.string("/System/Volumes/Data/System/Library/X")]), "unreadable": .int(0)])]) == .fail)
        #expect(try status(sysID, [:]) == .unknown)
        for id in ["sudo-timeout-zero", "sudo-per-terminal", "sudo-logs-commands"] {
            #expect(try status("posture.core." + id, [:]) == .unknown)   // no helper
        }
        #expect(try status("posture.core.power-nap-off", ["power.settings": .object(["powernap": .bool(false)])]) == .pass)
        #expect(try status("posture.core.power-nap-off", ["power.settings": .object(["powernap": .bool(true)])]) == .fail)
        #expect(try status("posture.core.wake-for-network-off", ["power.settings": .object([:])]) == .pass)
        #expect(try status("posture.core.wake-for-network-off", ["power.settings": .object(["womp": .bool(true)])]) == .fail)
        #expect(try status("posture.core.wake-for-network-off", [:]) == .unknown)
        let none: FactValue = .object(["internal": .array([]), "external": .array([])])
        let usb: FactValue = .object(["internal": .array([]), "external": .array([.string("Backup (disk6s1)")])])
        #expect(try status("posture.core.internal-volumes-encrypted", ["disks.unencryptedVolumes": none]) == .pass)
        #expect(try status("posture.core.external-volumes-encrypted", ["disks.unencryptedVolumes": none]) == .pass)
        #expect(try status("posture.core.internal-volumes-encrypted", ["disks.unencryptedVolumes": usb]) == .pass)
        #expect(try status("posture.core.external-volumes-encrypted", ["disks.unencryptedVolumes": usb]) == .fail)
        #expect(try status("posture.core.external-volumes-encrypted", [:]) == .unknown)
        #expect(try status("posture.core.home-folders-private", ["accounts.openHomeFolderCount": .int(0)]) == .pass)
        #expect(try status("posture.core.home-folders-private", ["accounts.openHomeFolderCount": .int(1)]) == .fail)
        #expect(try status("posture.core.screensaver-idle-time", ["screensaver.idleTime": .int(300)]) == .pass)
        #expect(try status("posture.core.screensaver-idle-time", ["screensaver.idleTime": .int(900)]) == .pass)
        #expect(try status("posture.core.screensaver-idle-time", ["screensaver.idleTime": .int(1200)]) == .fail)
        #expect(try status("posture.core.screensaver-idle-time", ["screensaver.idleTime": .int(0)]) == .fail)
        #expect(try status("posture.core.screensaver-idle-time", [:]) == .unknown)
        #expect(try status("posture.core.apps-not-world-writable", ["apps.worldWritable": .array([])]) == .pass)
        #expect(try status("posture.core.apps-not-world-writable", ["apps.worldWritable": .array([.string("/Applications/Tool.app")])]) == .fail)
    }

    @Test func screenSaverIdleTimeProfileFirst() {
        let userManaged = SystemCollectors.screenSaverManagedPlist(user: NSUserName())
        let computerManaged = "/Library/Managed Preferences/com.apple.screensaver.plist"
        let byHost = "/usr/bin/defaults -currentHost read com.apple.screensaver idleTime"
        func collect(_ files: [String: Data], _ runs: [String: CommandResult] = [:]) -> FactValue? {
            SystemCollectors(runner: RecordedRunner(runs), readFile: { files[$0] }, fileExists: { files[$0] != nil })
                .collect().facts["screensaver.idleTime"]
        }
        let local = [byHost: CommandResult(status: 0, stdout: "1200\n")]
        #expect(collect([:], local) == .int(1200))
        #expect(collect([computerManaged: plist(["idleTime": 600])], local) == .int(600))
        #expect(collect([userManaged: plist(["idleTime": 300]), computerManaged: plist(["idleTime": 600])], local) == .int(300))
        // A managed plist without the key: the local value.
        #expect(collect([computerManaged: plist(["askForPassword": 1])], local) == .int(1200))
        // Not set anywhere: unknown, not a guess at macOS' default.
        #expect(collect([:], [byHost: CommandResult(status: 1, stdout: "", stderr:
            "The domain/default pair of (com.apple.screensaver, idleTime) does not exist\n")]) == nil)
    }

    @Test func internetSharingFromTheNatPlist() {
        func collect(_ files: [String: Data]) -> FactValue? {
            SystemCollectors(runner: RecordedRunner([:]), readFile: { files[$0] },
                             fileExists: { files[$0] != nil || $0 == "/Library/Preferences/SystemConfiguration" })
                .collect().facts["sharing.internet"]
        }
        let nat = "/Library/Preferences/SystemConfiguration/com.apple.nat.plist"
        let mcx = "/Library/Managed Preferences/com.apple.MCX.plist"
        // Never set up: no plist, off.
        #expect(collect([:]) == .bool(false))
        #expect(collect([nat: plist(["NAT": ["Enabled": 1]])]) == .bool(true))
        #expect(collect([nat: plist(["NAT": ["Enabled": 0]])]) == .bool(false))
        // The managed control wins.
        #expect(collect([nat: plist(["NAT": ["Enabled": 1]]), mcx: plist(["forceInternetSharingOff": true])]) == .bool(false))
        // No SystemConfiguration folder at all: unknown, not "off".
        #expect(SystemCollectors(runner: RecordedRunner([:]), readFile: { _ in nil }, fileExists: { _ in false })
            .collect().facts["sharing.internet"] == nil)
        // A plist that can't be parsed: unknown.
        #expect(collect([nat: Data("garbage".utf8)]) == nil)
    }

    @Test func guestHomeFolderIsOnlyWhetherItExists() {
        let with = SystemCollectors(runner: RecordedRunner([:]), readFile: { _ in nil }, fileExists: { $0 == "/Users" || $0 == "/Users/Guest" }).collect()
        #expect(with.facts["accounts.guestHomeFolder"] == .bool(true))
        let without = SystemCollectors(runner: RecordedRunner([:]), readFile: { _ in nil }, fileExists: { $0 == "/Users" }).collect()
        #expect(without.facts["accounts.guestHomeFolder"] == .bool(false))
        // No /Users at all: unknown, not "no folder".
        let noUsers = SystemCollectors(runner: RecordedRunner([:]), readFile: { _ in nil }, fileExists: { _ in false }).collect()
        #expect(noUsers.facts["accounts.guestHomeFolder"] == nil)
    }

    @Test func loginWindowSettingsKeepNoUserNames() {
        let files: [String: Data] = [
            "/Library/Preferences/com.apple.loginwindow.plist": plist(["GuestEnabled": true, "autoLoginUser": "juergen", "RetriesUntilHint": 3]),
            "/Library/Managed Preferences/com.apple.loginwindow.plist": plist(["RetriesUntilHint": 0]),
        ]
        let r = SystemCollectors(runner: RecordedRunner([:]), readFile: { files[$0] }, fileExists: { files[$0] != nil }).collect()
        // Managed values win; the auto-login user is only a yes/no.
        #expect(r.facts["loginwindow.prefs"] == .object(["GuestEnabled": .bool(true), "autoLogin": .bool(true), "RetriesUntilHint": .int(0)]))
        let none = SystemCollectors(runner: RecordedRunner([:]), readFile: { _ in nil }, fileExists: { _ in false }).collect()
        #expect(none.facts["loginwindow.prefs"] == nil)
    }

    @Test func managedLoginWindowPoliciesWin() {
        func collect(_ files: [String: Data]) -> FactValue? {
            SystemCollectors(runner: RecordedRunner([:]), readFile: { files[$0] }, fileExists: { files[$0] != nil })
                .collect().facts["loginwindow.prefs"]
        }
        let local = "/Library/Preferences/com.apple.loginwindow.plist"
        let managed = "/Library/Managed Preferences/com.apple.loginwindow.plist"
        let mcx = "/Library/Managed Preferences/com.apple.MCX.plist"
        // Only a managed plist: its values are used, not dropped.
        #expect(collect([managed: plist(["GuestEnabled": false, "RetriesUntilHint": 0])])
                == .object(["GuestEnabled": .bool(false), "RetriesUntilHint": .int(0), "autoLogin": .bool(false)]))
        // The MCX guest policy beats the login window value, either way.
        #expect(collect([local: plist(["GuestEnabled": false]), mcx: plist(["EnableGuestAccount": true])])?.object?["GuestEnabled"] == .bool(true))
        #expect(collect([local: plist(["GuestEnabled": true]), mcx: plist(["DisableGuestAccount": true])])?.object?["GuestEnabled"] == .bool(false))
        // A managed auto-login user counts; a managed "disable automatic login" beats any user.
        #expect(collect([local: plist([:]), managed: plist(["autoLoginUser": "kiosk"])])?.object?["autoLogin"] == .bool(true))
        #expect(collect([local: plist(["autoLoginUser": "juergen"]), managed: plist(["com.apple.login.mcx.DisableAutoLoginClient": true])])?
                    .object?["autoLogin"] == .bool(false))
    }

    @Test func appStoreUpdatesFromCommerce() {
        func prefs(_ files: [String: Data]) -> FactValue? {
            SystemCollectors(runner: RecordedRunner([:]), readFile: { files[$0] }, fileExists: { files[$0] != nil })
                .collect().facts["softwareupdate.prefs"]?.object?["AutomaticallyInstallAppUpdates"]
        }
        let su = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
        let commerce = "/Library/Preferences/com.apple.commerce.plist"
        let commerceManaged = "/Library/Managed Preferences/com.apple.commerce.plist"
        #expect(prefs([su: plist([:]), commerce: plist(["AutoUpdate": true])]) == .bool(true))       // only commerce: used
        #expect(prefs([su: plist(["AutomaticallyInstallAppUpdates": false]), commerce: plist(["AutoUpdate": true])]) == .bool(false))
        #expect(prefs([su: plist(["AutomaticallyInstallAppUpdates": true]), commerceManaged: plist(["AutoUpdate": false])]) == .bool(false))
        #expect(prefs([su: plist([:])]) == nil)                                                        // neither: unknown
    }

    @Test func newChecksEvaluate() throws {
        #expect(try status("posture.core.authenticated-root", ["sip.authenticatedRoot": .string("enabled")]) == .pass)
        #expect(try status("posture.core.authenticated-root", ["sip.authenticatedRoot": .string("disabled")]) == .fail)
        #expect(try status("posture.core.root-account-disabled", ["accounts.rootEnabled": .bool(true)]) == .fail)
        let login: FactValue = .object(["autoLogin": .bool(false), "GuestEnabled": .bool(false)])
        #expect(try status("posture.core.guest-account-off", ["loginwindow.prefs": login]) == .pass)
        #expect(try status("posture.core.automatic-login-off", ["loginwindow.prefs": login]) == .pass)
        #expect(try status("posture.core.password-hints-off", ["loginwindow.prefs": login]) == .pass)   // not set: Apple's default, 0
        #expect(try status("posture.core.password-hints-off", ["loginwindow.prefs": .object(["RetriesUntilHint": .int(3)])]) == .fail)
        #expect(try status("posture.core.update-check", ["softwareupdate.prefs": .object([:])]) == .pass)      // default true
        #expect(try status("posture.core.install-macos-updates", ["softwareupdate.prefs": .object([:])]) == .unknown)  // no default
        #expect(try status("posture.core.screen-lock", ["screenlock": .object(["enabled": .bool(true), "delaySeconds": .int(5)])]) == .pass)
        #expect(try status("posture.core.screen-lock", ["screenlock": .object(["enabled": .bool(true), "delaySeconds": .int(300)])]) == .fail)
        #expect(try status("posture.core.screen-lock", ["screenlock": .object(["enabled": .bool(false)])]) == .fail)
        let ports: FactValue = .array([.int(445), .int(631), .int(3031), .int(7000)])
        for id in ["file-sharing-off", "printer-sharing-off", "remote-apple-events-off", "airplay-receiver-off"] {
            #expect(try status("posture.core.\(id)", ["network.listeningTCP": ports]) == .fail, "\(id)")
            #expect(try status("posture.core.\(id)", ["network.listeningTCP": .array([])]) == .pass, "\(id)")
        }
        let prefs: FactValue = .object(["AutomaticCheckEnabled": .bool(true), "AutomaticDownload": .bool(false)])
        #expect(try status("posture.core.update-check", ["softwareupdate.prefs": prefs]) == .pass)
        #expect(try status("posture.core.update-download", ["softwareupdate.prefs": prefs]) == .fail)
        #expect(try status("posture.core.install-macos-updates", ["softwareupdate.prefs": prefs]) == .unknown)
    }
}
