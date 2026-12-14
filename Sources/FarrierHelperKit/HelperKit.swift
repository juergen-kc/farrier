import FarrierCore
import Foundation

/// Identifiers shared by the CLI (the app's main executable) and the root helper.
public enum HelperConstants {
    public static let appIdentifier = "dev.farrier.app"        // signing identifier of the CLI / Farrier.app
    public static let helperIdentifier = "dev.farrier.helper"  // signing identifier of the helper
    public static let machService = "dev.farrier.helper"       // launchd label and Mach service
    public static let daemonPlist = "dev.farrier.helper.plist" // Farrier.app/Contents/Library/LaunchDaemons/
    /// Bumped when the XPC protocol changes incompatibly.
    public static let protocolVersion = 11
    /// What the version handshake compares: the build version AND the protocol, so a protocol change restarts a
    /// running helper even when the version string stays the same (as it does between development builds).
    public static var handshakeVersion: String { "\(FarrierVersion.string)+p\(protocolVersion)" }

    /// The helper's authorization right for enrolling or revoking the approval key (rule: authenticate-admin).
    public static let enrollRight = "dev.farrier.enroll-approval-key"
    /// Root-owned state: the enrolled public key and the helper's journal.
    public static let stateDirectory = "/Library/Application Support/Farrier"
    public static var approvalKeyPath: String { stateDirectory + "/approval-key.pub" }
    public static var helperJournalPath: String { stateDirectory + "/journal.jsonl" }
}

/// The code requirement each side pins its peer to: an Apple-issued certificate, the exact identifier, and the
/// same Team ID as the running binary (read from its own signature, so nothing is hardcoded).
public func codeRequirement(identifier: String, teamID: String) -> String {
    "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(teamID)\""
}

/// Facts the helper may read. A fixed allowlist: the helper takes fact identifiers, never paths
/// (THREAT_MODEL.md, T-2), and returns derived facts, never raw file contents.
public enum PrivilegedFact: String, CaseIterable, Sendable {
    /// Payload types of the computer-level configuration profiles (`profiles show` needs root).
    case mdmPayloadTypes = "mdm.payloadTypes"
    /// The computer-level profiles, by identifier, name and organization, with their payload types and the MDM
    /// server's host (`Parsers.profileSummaries`). No payload contents beyond that host.
    case mdmProfiles = "mdm.profiles"
    /// TCP ports listening on non-loopback addresses (`netstat` as root). Since macOS 27, an unprivileged
    /// third-party process sees only its own sockets, so the CLI's own attempt comes back empty.
    case listeningTCP = "network.listeningTCP"
    /// Whether Farrier.app has Full Disk Access (the helper opens a file only that grant allows).
    case fullDiskAccess = "helper.fullDiskAccess"
    /// Allowed grants for the most far-reaching privacy services, from the system TCC.db (`PrivacyGrants`).
    case tccGrants = "tcc.grants"
    /// The launch jobs in /Library/LaunchDaemons and /Library/LaunchAgents, read as root: the same parsed items as
    /// `launchd.items` (label, program, script, signature; never the plist itself). Some agents install their plists
    /// readable by root only, which leaves those items unchecked for the CLI (`LaunchItemsCollector.fillUnreadable`).
    case launchdSystemItems = "launchd.systemItems"
    /// sudo's timeout, timestamp type and whether it logs allowed commands (`sudo -V` as root: /etc/sudoers is
    /// readable by root only). Those three values only (`Parsers.sudoSettings`), never sudoers lines.
    case sudoSettings = "sudo.settings"
    /// World-writable folders in /System/Volumes/Data/System, found as root (`Parsers.worldWritableSystemFolders`):
    /// a count, the first paths and how many folders couldn't be read. Paths only, never file contents.
    case systemWorldWritable = "system.worldWritableFolders"
    /// Login items and background tasks from the Background Task Management database (`sfltool dumpbtm`, root
    /// only), parsed by `BackgroundItems`: the system-wide items and the caller's own, never other users'. Names,
    /// types, team IDs, states and paths only; UUIDs, generations and last-use times are dropped.
    case backgroundItems = "launchd.btm"

    /// Facts the helper can only read with Full Disk Access. Without it they're reported as missing for that
    /// reason (never as an empty value), so rules that use them come out unknown rather than passed.
    public var needsFullDiskAccess: Bool {
        switch self {
        case .tccGrants: return true
        case .mdmPayloadTypes, .mdmProfiles, .listeningTCP, .fullDiskAccess, .launchdSystemItems, .sudoSettings,
             .systemWorldWritable, .backgroundItems: return false
        }
    }
}

// MARK: - Wire format (JSON over XPC)

public struct HelperInfo: Codable, Sendable {
    public let version: String
    public let protocolVersion: Int
    public let pid: Int
    public let euid: Int
    /// True when the client's version differs: the helper replies, then exits, and launchd starts the new one.
    public let willExit: Bool

    public init(version: String, protocolVersion: Int, pid: Int, euid: Int, willExit: Bool) {
        self.version = version
        self.protocolVersion = protocolVersion
        self.pid = pid
        self.euid = euid
        self.willExit = willExit
    }
}

/// How the helper sees the caller, and whether it accepts it (console-session check).
public struct SessionDecision: Codable, Sendable {
    public let accepted: Bool
    public let reasons: [String]
    public let callerEUID: Int
    public let consoleUser: String
    public let sessionBits: String

    public init(accepted: Bool, reasons: [String], callerEUID: Int, consoleUser: String, sessionBits: String) {
        self.accepted = accepted
        self.reasons = reasons
        self.callerEUID = callerEUID
        self.consoleUser = consoleUser
        self.sessionBits = sessionBits
    }
}

public struct PrivilegedReply: Codable, Sendable {
    public let fact: String
    public let value: FactValue?
    /// Set when the helper refused (unknown fact, wrong session) or the read failed.
    public let error: String?
    /// True when the fact needs Full Disk Access and Farrier.app doesn't have it (`error` says so too).
    public let needsFullDiskAccess: Bool?

    public init(fact: String, value: FactValue?, error: String?, needsFullDiskAccess: Bool? = nil) {
        self.fact = fact
        self.value = value
        self.error = error
        self.needsFullDiskAccess = needsFullDiskAccess
    }
}

/// `approvalKeyStatus`: is a key enrolled, and which one (SHA-256 of its DER encoding).
public struct ApprovalKeyStatus: Codable, Sendable {
    public let enrolled: Bool
    public let fingerprint: String?
    public let error: String?
    /// When the helper enrolled the key (its root-owned copy's modification time), in seconds since 1970.
    public let enrolledAt: Int64?

    public init(enrolled: Bool, fingerprint: String?, error: String?, enrolledAt: Int64? = nil) {
        self.enrolled = enrolled
        self.fingerprint = fingerprint
        self.error = error
        self.enrolledAt = enrolledAt
    }
}

/// Periodic rotation (THREAT_MODEL.md, T-3): a key blob disclosed by a one-time "Allow" in a keychain dialog leaves no
/// trace, so every key is replaced after `maxAgeDays`. The helper enforces it (it refuses new approvals with an older
/// key); `farrier setup` rotates a key that's due, and warnings start `warnDays` before.
public enum ApprovalKeyPolicy {
    public static let maxAgeDays = 30
    public static let warnDays = 5
    static let day: Int64 = 86_400

    public enum Age: Equatable, Sendable {
        case fresh(days: Int)
        /// Rotation is due within `daysLeft` days (0: today).
        case dueSoon(daysLeft: Int)
        case expired(days: Int)
    }

    public static func age(enrolledAt: Int64, now: Int64) -> Age {
        let seconds = max(0, now - enrolledAt)
        let days = Int(seconds / day)
        if seconds >= Int64(maxAgeDays) * day { return .expired(days: days) }
        // The window starts at exactly maxAgeDays - warnDays (day 25), compared in seconds, not truncated days.
        guard seconds >= Int64(maxAgeDays - warnDays) * day else { return .fresh(days: days) }
        return .dueSoon(daysLeft: Int((Int64(maxAgeDays) * day - seconds) / day))
    }

    /// The helper's refusal for a key it won't use any more.
    public static func expiredMessage(days: Int) -> String {
        "the approval key was enrolled \(days) days ago, and keys are replaced every \(maxAgeDays) days: run `farrier setup` "
            + "in Terminal to rotate it (an admin dialog appears), then try again"
    }

    /// One line for setup, apply and status; nil while nothing needs saying.
    public static func notice(enrolledAt: Int64?, now: Int64) -> String? {
        guard let enrolledAt else { return nil }
        switch age(enrolledAt: enrolledAt, now: now) {
        case .fresh: return nil
        case .dueSoon(let left):
            return "the approval key must be rotated " + (left == 0 ? "today" : "within \(left) day(s)")
                + ": run `farrier setup` (an admin dialog appears); after that, approvals are refused until you do"
        case .expired(let days): return expiredMessage(days: days)
        }
    }
}

/// `beginApproval`: a grant, or why there is none.
public struct BeginApprovalReply: Codable, Sendable {
    public let grant: ApprovalGrant?
    public let error: String?

    public init(grant: ApprovalGrant?, error: String?) {
        self.grant = grant
        self.error = error
    }
}

public struct ItemResult: Codable, Sendable, Equatable {
    public enum Outcome: String, Codable, Sendable {
        case applied, alreadyCompliant, refused, failed
    }
    public let ruleID: String
    public let action: String
    public let outcome: Outcome
    public let detail: String?

    public init(ruleID: String, action: String, outcome: Outcome, detail: String?) {
        self.ruleID = ruleID
        self.action = action
        self.outcome = outcome
        self.detail = detail
    }
}

/// `applyPlan`: per-item results, or why the whole plan was refused (then `results` is empty).
public struct ApplyReply: Codable, Sendable {
    public let planID: String
    public let results: [ItemResult]
    public let error: String?

    public init(planID: String, results: [ItemResult], error: String?) {
        self.planID = planID
        self.results = results
        self.error = error
    }
}

public enum HelperWire {
    public static func encode<T: Encodable>(_ value: T) -> Data {
        (try? JSONEncoder().encode(value)) ?? Data("{}".utf8)
    }

    public static func decode<T: Decodable>(_ type: T.Type, _ data: Data) -> T? {
        try? JSONDecoder().decode(type, from: data)
    }
}

/// `scanSystemCleanup`: the privileged rules' scan, run as root with the helper's own bundled packs.
public struct SystemScanReply: Codable, Sendable {
    public let report: CleanupReport?
    public let error: String?
    public init(report: CleanupReport?, error: String?) { self.report = report; self.error = error }
}

/// `listSystemQuarantine`: the root-only quarantine's manifests.
public struct SystemQuarantineReply: Codable, Sendable {
    public let manifests: [QuarantineManifest]?
    public let error: String?
    public init(manifests: [QuarantineManifest]?, error: String?) { self.manifests = manifests; self.error = error }
}

/// `runSysdiagnose`: the summary, or why there's none.
public struct SysdiagnoseReply: Codable, Sendable {
    public let summary: SysdiagnoseSummary?
    public let error: String?
    public init(summary: SysdiagnoseSummary?, error: String?) { self.summary = summary; self.error = error }
}

/// `adapterRequest`: the management plane's record of this Mac, or why there's none.
public struct AdapterReply: Codable, Sendable {
    public let record: DeviceRecord?
    public let error: String?
    public init(record: DeviceRecord?, error: String?) { self.record = record; self.error = error }
}

#if os(macOS)
/// The XPC interface. Every call carries the client's version (handshake). Replies are JSON (`HelperWire`).
@objc public protocol FarrierHelperProtocol {
    func hello(clientVersion: String, reply: @escaping (Data) -> Void)
    func whoAmI(clientVersion: String, reply: @escaping (Data) -> Void)
    func readPrivileged(fact: String, clientVersion: String, reply: @escaping (Data) -> Void)

    // Approval key (docs/ARCHITECTURE.md, "Enrollment"). `authorization` is an AuthorizationExternalForm; the helper
    // asks for `HelperConstants.enrollRight` with interaction allowed, which shows the admin dialog.
    func approvalKeyStatus(clientVersion: String, reply: @escaping (Data) -> Void)
    func enrollApprovalKey(publicKey: Data, authorization: Data, clientVersion: String, reply: @escaping (Data) -> Void)
    func revokeApprovalKey(authorization: Data, clientVersion: String, reply: @escaping (Data) -> Void)

    // Plans (docs/ARCHITECTURE.md, "Approval flow"). `applyPlan` takes the plan's canonical bytes, the signed
    // payload and its signature, and carries out only `RemediationCatalog` actions. Verifying and applying are one
    // call, so an approval can never be detached from the plan it covers.
    func beginApproval(planHash: Data, clientVersion: String, reply: @escaping (Data) -> Void)
    func applyPlan(plan: Data, payload: Data, signature: Data, clientVersion: String, reply: @escaping (Data) -> Void)

    // System cleanup (read-only; moving, restoring and deleting go through `applyPlan` with an approval).
    func scanSystemCleanup(clientVersion: String, reply: @escaping (Data) -> Void)
    func listSystemQuarantine(clientVersion: String, reply: @escaping (Data) -> Void)

    // Debugging: runs sysdiagnose (minutes) and replies with its summary only.
    func runSysdiagnose(keep: Bool, clientVersion: String, reply: @escaping (Data) -> Void)

    // Management adapters (read-only): a fixed operation, signed with the agent's root-only device key.
    func adapterRequest(adapter: String, op: String, clientVersion: String, reply: @escaping (Data) -> Void)
}
#endif

/// What launchd says about the helper's job: `launchctl print system/dev.farrier.helper`, which needs no root.
/// Read only when the helper doesn't answer, to say why. The approval in Login Items (`sfltool dumpbtm`) would say
/// more, but reading it needs an admin; launchd's view is enough to tell "can't start" from "started but silent".
public struct HelperJobState: Equatable, Sendable {
    /// `spawn failed`, `running`, `exited`, `uninitialized`, …
    public let jobState: String?
    /// nil: the job never exited.
    public let lastExitCode: Int?
    public let runs: Int?
    /// launchd's launch constraint for the job no longer matches the helper on disk (`needs LWCR update`).
    public let needsConstraintUpdate: Bool

    /// nil if the text isn't a `launchctl print` of a job (for example "Could not find service").
    public static func parse(_ text: String) -> HelperJobState? {
        func value(_ key: String) -> String? {
            for line in text.split(separator: "\n") {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix(key + " = ") { return String(trimmed.dropFirst(key.count + 3)) }
            }
            return nil
        }
        let jobState = value("job state")
        let runs = value("runs").flatMap { Int($0) }
        guard jobState != nil || runs != nil else { return nil }
        // "78: EX_CONFIG", or "(never exited)".
        let lastExit = value("last exit code").flatMap { Int($0.prefix { $0 == "-" || $0.isNumber }) }
        let properties = value("properties") ?? ""
        return HelperJobState(jobState: jobState, lastExitCode: lastExit, runs: runs,
                              needsConstraintUpdate: properties.contains("needs LWCR update"))
    }

    /// launchd refuses to start the helper: it exits with EX_CONFIG (78) before the helper runs. Seen after switching
    /// between a development build and a release, and when the background item isn't allowed in Login Items.
    public var launchRefused: Bool {
        lastExitCode == 78 && (jobState == "spawn failed" || needsConstraintUpdate)
    }

    /// A specific reason for a helper that doesn't answer, or nil to fall back to the general hint.
    public var diagnosis: String? {
        guard launchRefused else { return nil }
        return "launchd refuses to start the helper (exit 78\(needsConstraintUpdate ? ", its launch constraint is out of date" : "")"
            + "\(runs.map { ", \($0) tries" } ?? "")). Either Farrier isn't allowed in the background, or the helper's "
            + "registration still expects a build signed differently. Run `farrier helper unregister` and "
            + "`farrier helper register`, make sure Farrier is on in System Settings → General → Login Items & "
            + "Extensions (Allow in the Background), then run `farrier helper status` again"
    }
}
