#if os(macOS)
import FarrierCore
import Foundation
import Security
import ServiceManagement

/// The signing identifier and Team ID of the running binary.
public struct SigningIdentity: Sendable {
    public let identifier: String?
    public let teamID: String?

    public static func current() -> SigningIdentity {
        var code: SecCode?
        var staticCode: SecStaticCode?
        var cfInfo: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &cfInfo) == errSecSuccess,
              let info = cfInfo as? [String: Any]
        else { return SigningIdentity(identifier: nil, teamID: nil) }
        return SigningIdentity(
            identifier: info[kSecCodeInfoIdentifier as String] as? String,
            teamID: info[kSecCodeInfoTeamIdentifier as String] as? String
        )
    }
}

/// Why the helper can't be used right now. Shown to the user as is.
public enum HelperUnavailable: Error, CustomStringConvertible {
    case notInAppBundle
    case unsigned
    case notRegistered(String)
    case connection(String)

    public var description: String {
        switch self {
        case .notInAppBundle:
            return "the privileged helper is only available when farrier runs from Farrier.app"
        case .unsigned:
            return "this farrier binary has no Team ID, so it can't verify the helper"
        case .notRegistered(let status):
            return "the privileged helper is not enabled (\(status)); run `farrier helper register`"
        case .connection(let message):
            return "could not talk to the privileged helper: \(message)"
        }
    }
}

public struct FullDiskAccessUnknown: Error, CustomStringConvertible {
    public let reason: String
    public var description: String { reason }
}

/// The reply (or failure) of an asynchronous XPC call, whichever comes first.
final class ReplyBox: @unchecked Sendable {
    private let lock = NSLock()
    private let done = DispatchSemaphore(value: 0)
    private var finished = false
    private(set) var result: Data?
    private(set) var failure: String?

    func finish(result: Data? = nil, failure: String? = nil) {
        let first: Bool = lock.withLock {
            guard !finished else { return false }
            finished = true
            self.result = result
            self.failure = failure
            return true
        }
        if first { done.signal() }
    }

    /// True if the call finished in time.
    func wait(_ timeout: TimeInterval) -> Bool {
        done.wait(timeout: .now() + timeout) == .success
    }
}

/// Registration of the LaunchDaemon (SMAppService) and calls to it over XPC, with the helper's signature pinned.
public enum HelperClient {
    static var service: SMAppService { SMAppService.daemon(plistName: HelperConstants.daemonPlist) }

    public static var isInAppBundle: Bool { Bundle.main.bundlePath.hasSuffix(".app") }

    public static var status: String {
        guard isInAppBundle else { return "unavailable (not running from Farrier.app)" }
        switch service.status {
        case .notRegistered: return "notRegistered"
        case .enabled: return "enabled"
        case .requiresApproval: return "requiresApproval"
        case .notFound: return "notFound"
        @unknown default: return "unknown(\(service.status.rawValue))"
        }
    }

    /// Registers the helper. `register()` throws while the status becomes `requiresApproval`; that's the API's
    /// way of saying "waiting for the user", so it is reported as such, with System Settings opened.
    public static func register() -> (status: String, message: String?) {
        guard isInAppBundle else { return (status, HelperUnavailable.notInAppBundle.description) }
        var message: String?
        var refused = false
        do { try service.register() } catch {
            message = "\(error)"
            // EPERM: the background-items record says the user turned Farrier off (which `unregister` also does).
            // Only System Settings can turn it back on; `register` can't.
            refused = (error as NSError).code == Int(EPERM) && service.status == .notRegistered
        }
        if service.status == .requiresApproval {
            SMAppService.openSystemSettingsLoginItems()
            message = "approve Farrier under System Settings → General → Login Items (Background App Activity), then run `farrier helper status`"
        } else if refused {
            SMAppService.openSystemSettingsLoginItems()
            message = "macOS refused: Farrier is turned off under System Settings → General → Login Items & Extensions "
                + "(Allow in the Background). Turn it on there, then run `farrier helper register` again"
        }
        return (status, message)
    }

    public static func unregister() -> (status: String, message: String?) {
        guard isInAppBundle else { return (status, HelperUnavailable.notInAppBundle.description) }
        let done = DispatchSemaphore(value: 0)
        var message: String?
        service.unregister { error in
            if let error { message = "\(error)" }
            done.signal()
        }
        done.wait()
        return (status, message)
    }

    /// One synchronous XPC call. The helper must be signed with `helperIdentifier` and our own Team ID.
    /// With a `timeout`, a helper that doesn't answer in time ends the call (the connection is invalidated) instead
    /// of blocking; verbs that wait for the user (the admin dialog) are called without one.
    static func call(timeout: TimeInterval? = nil, _ body: (FarrierHelperProtocol, @escaping (Data) -> Void) -> Void) throws -> Data {
        guard isInAppBundle else { throw HelperUnavailable.notInAppBundle }
        guard let team = SigningIdentity.current().teamID else { throw HelperUnavailable.unsigned }
        guard service.status == .enabled else { throw HelperUnavailable.notRegistered(status) }

        let connection = NSXPCConnection(machServiceName: HelperConstants.machService, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: FarrierHelperProtocol.self)
        connection.setCodeSigningRequirement(codeRequirement(identifier: HelperConstants.helperIdentifier, teamID: team))
        connection.resume()
        defer { connection.invalidate() }

        if let timeout {
            let box = ReplyBox()
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                let ns = error as NSError
                box.finish(failure: "\(ns.localizedDescription) (\(ns.domain) \(ns.code))")
            }
            guard let helper = proxy as? FarrierHelperProtocol else { throw HelperUnavailable.connection("no proxy") }
            body(helper) { data in box.finish(result: data) }
            guard box.wait(timeout) else { throw HelperUnavailable.connection("no reply within \(Int(timeout)) s") }
            if let failure = box.failure { throw HelperUnavailable.connection(failure) }
            guard let result = box.result else { throw HelperUnavailable.connection("no reply") }
            return result
        }

        var result: Data?
        var failure: String?
        let proxy = connection.synchronousRemoteObjectProxyWithErrorHandler { error in
            let ns = error as NSError
            failure = "\(ns.localizedDescription) (\(ns.domain) \(ns.code))"
        }
        guard let helper = proxy as? FarrierHelperProtocol else { throw HelperUnavailable.connection("no proxy") }
        body(helper) { data in result = data }
        if let failure { throw HelperUnavailable.connection(failure) }
        guard let result else { throw HelperUnavailable.connection("no reply") }
        return result
    }

    /// What the privileged cleanup rules match in system locations, scanned by the helper as root.
    public static func scanSystemCleanup() throws -> CleanupReport {
        try ensureCurrent()
        let data = try call(timeout: 300) { h, r in h.scanSystemCleanup(clientVersion: HelperConstants.handshakeVersion, reply: r) }
        guard let reply = HelperWire.decode(SystemScanReply.self, data) else { throw HelperUnavailable.connection("unreadable reply") }
        guard let report = reply.report else { throw HelperUnavailable.connection(reply.error ?? "no report") }
        return report
    }

    /// Runs sysdiagnose through the helper (several minutes) and returns its summary. `keep`: the sysdiagnose is moved
    /// to /var/tmp and given to the user instead of being deleted.
    public static func runSysdiagnose(keep: Bool) throws -> SysdiagnoseSummary {
        try ensureCurrent()
        let data = try call(timeout: 1_500) { h, r in h.runSysdiagnose(keep: keep, clientVersion: HelperConstants.handshakeVersion, reply: r) }
        guard let reply = HelperWire.decode(SysdiagnoseReply.self, data) else { throw HelperUnavailable.connection("unreadable reply") }
        guard let summary = reply.summary else { throw HelperUnavailable.connection(reply.error ?? "no summary") }
        return summary
    }

    /// The management plane's record of this Mac, fetched by the helper with the agent's device key.
    public static func adapterRequest(adapter: String, op: String) throws -> DeviceRecord {
        try ensureCurrent()
        let data = try call(timeout: 60) { h, r in
            h.adapterRequest(adapter: adapter, op: op, clientVersion: HelperConstants.handshakeVersion, reply: r)
        }
        guard let reply = HelperWire.decode(AdapterReply.self, data) else { throw HelperUnavailable.connection("unreadable reply") }
        // The helper answered: its error is about JumpCloud, not about reaching the helper.
        guard let record = reply.record else { throw PlanError(reply.error ?? "no record") }
        return record
    }

    /// The root-only quarantine's manifests.
    public static func listSystemQuarantine() throws -> [QuarantineManifest] {
        try ensureCurrent()
        let data = try call(timeout: 30) { h, r in h.listSystemQuarantine(clientVersion: HelperConstants.handshakeVersion, reply: r) }
        guard let reply = HelperWire.decode(SystemQuarantineReply.self, data) else { throw HelperUnavailable.connection("unreadable reply") }
        guard let manifests = reply.manifests else { throw HelperUnavailable.connection(reply.error ?? "no answer") }
        return manifests
    }

    /// How long the handshake waits. `hello` answers at once, so a helper that doesn't is one launchd can't start: most
    /// often because macOS wants the background item approved again (after an install, or a build signed differently),
    /// even though SMAppService still reports it as enabled. Without a limit the call would wait forever.
    public static let helloTimeout: TimeInterval = 15

    /// launchd's view of the helper's job, read without root; nil if launchd doesn't know it or the output is unexpected.
    public static func jobState() -> HelperJobState? {
        guard let r = ProcessRunner().run("/bin/launchctl", ["print", "system/\(HelperConstants.machService)"], timeout: 5),
              r.status == 0, !r.timedOut
        else { return nil }
        return HelperJobState.parse(r.stdout)
    }

    public static func hello(timeout: TimeInterval? = helloTimeout) throws -> HelperInfo {
        let data: Data
        do {
            data = try call(timeout: timeout) { h, r in h.hello(clientVersion: HelperConstants.handshakeVersion, reply: r) }
        } catch HelperUnavailable.connection(let reason) where reason.hasPrefix("no reply within") {
            if let diagnosis = jobState()?.diagnosis {
                throw HelperUnavailable.connection("the helper didn't answer within \(Int(timeout ?? 0)) s: \(diagnosis)")
            }
            throw HelperUnavailable.connection("the helper didn't answer within \(Int(timeout ?? 0)) s. If Farrier was just "
                + "installed or updated, macOS may need it approved again: turn Farrier off and on in System Settings → "
                + "General → Login Items (Background App Activity), then run `farrier helper status`")
        }
        guard let info = HelperWire.decode(HelperInfo.self, data) else { throw HelperUnavailable.connection("bad reply") }
        return info
    }

    /// Makes sure the running helper is the installed one before using verbs an older helper may not have.
    /// `hello` exists in every protocol version; a helper of another version answers it, exits, and launchd starts
    /// the installed binary on the next connection.
    public static func ensureCurrent(timeout: TimeInterval? = helloTimeout) throws {
        for attempt in 0..<6 {
            let info = try hello(timeout: timeout)
            if !info.willExit {
                guard info.protocolVersion == HelperConstants.protocolVersion else {
                    throw HelperUnavailable.connection("the helper speaks protocol \(info.protocolVersion), this farrier \(HelperConstants.protocolVersion); reinstall Farrier.app")
                }
                return
            }
            Thread.sleep(forTimeInterval: attempt == 0 ? 1.0 : 2.0)  // give the old helper time to exit
        }
        throw HelperUnavailable.connection("the old helper did not restart; try again, or `sudo launchctl kickstart -k system/\(HelperConstants.machService)`")
    }

    public static func whoAmI() throws -> SessionDecision {
        try ensureCurrent()
        let data = try call(timeout: helloTimeout) { h, r in h.whoAmI(clientVersion: HelperConstants.handshakeVersion, reply: r) }
        guard let d = HelperWire.decode(SessionDecision.self, data) else { throw HelperUnavailable.connection("bad reply") }
        return d
    }

    public static func readPrivileged(_ fact: PrivilegedFact, timeout: TimeInterval? = nil) throws -> PrivilegedReply {
        let data = try call(timeout: timeout) { h, r in h.readPrivileged(fact: fact.rawValue, clientVersion: HelperConstants.handshakeVersion, reply: r) }
        guard let reply = HelperWire.decode(PrivilegedReply.self, data) else { throw HelperUnavailable.connection("bad reply") }
        return reply
    }

    /// Whether Farrier.app has Full Disk Access: true or false, or why the helper couldn't tell.
    /// Restarts an outdated helper first (after an update), so the answer never comes back as "restarting".
    public static func fullDiskAccess(timeout: TimeInterval? = nil) throws -> Result<Bool, FullDiskAccessUnknown> {
        try ensureCurrent(timeout: timeout ?? helloTimeout)
        let reply = try readPrivileged(.fullDiskAccess, timeout: timeout)
        if case .bool(let granted)? = reply.value { return .success(granted) }
        return .failure(FullDiskAccessUnknown(reason: reply.error ?? "no answer"))
    }

    /// T1 facts for `farrier facts` / `farrier posture`, with a note for each. Never throws: a helper that isn't
    /// available just makes those facts unavailable (and the posture engine treats them as unknown).
    public static func collectPrivilegedFacts() -> CollectionResult {
        var facts: [String: FactValue] = [:]
        var notes: [CollectionNote] = []
        // An outdated helper (right after an update) would refuse every read while it restarts. If the handshake
        // fails (no helper, or one launchd can't start and that timed out), every T1 fact is unavailable for that
        // reason: no further calls, so a stuck helper costs one timeout, not one per fact.
        do {
            try ensureCurrent()
        } catch {
            for fact in PrivilegedFact.allCases {
                notes.append(CollectionNote(fact: fact.rawValue, status: .unavailable, source: "helper", detail: "\(error)"))
            }
            return CollectionResult(facts: facts, notes: notes)
        }
        for fact in PrivilegedFact.allCases {
            do {
                let reply = try readPrivileged(fact)
                if let value = reply.value {
                    facts[fact.rawValue] = value
                    notes.append(CollectionNote(fact: fact.rawValue, status: .collected, source: "helper", detail: nil))
                } else if reply.needsFullDiskAccess == true {
                    // Not a failure: the grant is missing, and the user can give it.
                    notes.append(CollectionNote(fact: fact.rawValue, status: .unavailable, source: "helper", detail: FullDiskAccess.missingHint))
                } else {
                    notes.append(CollectionNote(fact: fact.rawValue, status: .failed, source: "helper", detail: reply.error))
                }
            } catch {
                notes.append(CollectionNote(fact: fact.rawValue, status: .unavailable, source: "helper", detail: "\(error)"))
            }
        }
        return CollectionResult(facts: facts, notes: notes)
    }
}
#endif
