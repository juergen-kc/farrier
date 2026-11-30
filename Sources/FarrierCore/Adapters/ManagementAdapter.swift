import Foundation

// The adapter SDK (docs/ADAPTERS.md). An adapter has two halves: this one, in FarrierCore, which runs anywhere and is
// tested on Linux (detection, request building, parsing, comparison); and, when the management plane's credentials are
// root-only, a `PrivilegedAdapter` in the helper that makes the request.

/// A management plane Farrier can compare this Mac with. Everything here is static: adapters hold no state.
public protocol ManagementAdapter {
    /// Short, lowercase, stable: the helper and the tools name the adapter by it (`jumpcloud`).
    static var id: String { get }
    /// For people: "JumpCloud".
    static var displayName: String { get }
    /// Is the agent installed? Without root and without the network: look for its LaunchDaemon or folder.
    static func detect() -> AdapterPresence
    /// The operations the helper may perform for this adapter. Fixed names; the helper picks host and path.
    static var operations: Set<String> { get }
    /// Operations that change the management plane (`MgmtReport.operation`). Only through a T4 plan the user approves
    /// on the Mac; the helper refuses them otherwise. Empty for a read-only adapter (the default).
    static var writeOperations: Set<String> { get }
    /// This Mac's facts against the record. Most adapters use `DeviceComparison.standard` and add their own items.
    static func compare(_ record: DeviceRecord, facts: [String: FactValue], hostnames: [String], now: Date) -> AdapterComparison
}

extension ManagementAdapter {
    public static var writeOperations: Set<String> { [] }
}

/// The registered adapters. Add yours here (and its privileged half in the helper's `AdapterRequest`).
public enum ManagementAdapters {
    public static let all: [any ManagementAdapter.Type] = [JumpCloud.self]

    public static func adapter(_ id: String) -> (any ManagementAdapter.Type)? { all.first { $0.id == id } }
}

/// What a management plane knows about this Mac (docs/ARCHITECTURE.md, Management adapters).
public struct DeviceRecord: Codable, Sendable, Equatable {
    public let id: String
    public let displayName: String?
    public let hostname: String?
    public let os: String?
    public let version: String?
    public let agentVersion: String?
    /// ISO 8601, as the management plane reports it.
    public let lastContact: String?
    public let active: Bool?
    public let fileVault: Bool?
    public let fileVaultKeyEscrowed: Bool?

    public init(id: String, displayName: String? = nil, hostname: String? = nil, os: String? = nil, version: String? = nil,
                agentVersion: String? = nil, lastContact: String? = nil, active: Bool? = nil, fileVault: Bool? = nil,
                fileVaultKeyEscrowed: Bool? = nil) {
        self.id = id; self.displayName = displayName; self.hostname = hostname; self.os = os; self.version = version
        self.agentVersion = agentVersion; self.lastContact = lastContact; self.active = active; self.fileVault = fileVault
        self.fileVaultKeyEscrowed = fileVaultKeyEscrowed
    }
}

/// `mgmt_status`: whether the agent is here, and if so what the management plane has on record.
public struct AdapterStatus: Codable, Sendable {
    public let presence: AdapterPresence
    public let record: DeviceRecord?
    public let error: String?
    public init(presence: AdapterPresence, record: DeviceRecord?, error: String?) {
        self.presence = presence; self.record = record; self.error = error
    }
}

public struct AdapterPresence: Codable, Sendable, Equatable {
    public let adapter: String
    /// The management agent is installed on this Mac.
    public let installed: Bool
    public let detail: String?
    public init(adapter: String, installed: Bool, detail: String?) { self.adapter = adapter; self.installed = installed; self.detail = detail }
}

public struct ComparisonItem: Codable, Sendable, Equatable {
    public let check: String
    public let local: String?
    public let remote: String?
    /// nil: one side unknown.
    public let agree: Bool?
    public let note: String?
}

public struct AdapterComparison: Codable, Sendable {
    public let adapter: String
    public let items: [ComparisonItem]
    public let notes: [String]
}

/// `mgmt_status`: every registered adapter, installed or not.
public struct MgmtStatusOutput: Codable, Sendable {
    public let adapters: [AdapterStatus]
    public init(adapters: [AdapterStatus]) { self.adapters = adapters }
}

/// What every management plane can be checked on: macOS version, FileVault, hostname and the last check-in.
public enum DeviceComparison {
    /// `name`: the adapter's display name, for the notes. `hostnames`: this Mac's names, the first one shown when
    /// none matches. `staleAfterHours`: when the last check-in counts as stale.
    public static func standard(_ r: DeviceRecord, adapter: String, name: String, facts: [String: FactValue],
                                hostnames: [String], now: Date, staleAfterHours: Int = 24) -> AdapterComparison {
        var items: [ComparisonItem] = []
        var notes: [String] = []
        // `os.version` is sw_vers' object; a plain string is accepted too.
        let localOS = facts["os.version"]?.object?["productVersion"]?.string ?? facts["os.version"]?.string
        // "15.2" and "15.2.0" are the same version: equal when one is a prefix of the other.
        let osAgree: Bool? = { guard let l = localOS, let rv = r.version else { return nil }
            return l == rv || l.hasPrefix(rv + ".") || rv.hasPrefix(l + ".") }()
        items.append(.init(check: "macOS version", local: localOS, remote: r.version, agree: osAgree,
                           note: osAgree == false ? "\(name)'s record is out of date, or the agent hasn't reported since the update" : nil))
        let localFV = facts["filevault.status"]?.string
        let localOn: Bool? = localFV.map { $0 == "On" || $0 == "Encrypting" }
        let fvAgree: Bool? = (localOn != nil && r.fileVault != nil) ? localOn == r.fileVault : nil
        items.append(.init(check: "FileVault", local: localFV, remote: r.fileVault.map { $0 ? "on" : "off" }, agree: fvAgree,
                           note: r.fileVault == true && r.fileVaultKeyEscrowed == false ? "\(name) has no FileVault recovery key for this Mac" : nil))
        func norm(_ h: String) -> String {
            let l = h.lowercased()
            return l.hasSuffix(".local") ? String(l.dropLast(6)) : l
        }
        let names = hostnames.filter { !$0.isEmpty }
        let match = r.hostname.flatMap { remote in names.first { norm($0) == norm(remote) } }
        let hostAgree: Bool? = r.hostname == nil || names.isEmpty ? nil : match != nil
        items.append(.init(check: "hostname", local: match ?? names.first, remote: r.hostname, agree: hostAgree,
                           note: hostAgree == false ? "this Mac is known by another name in \(name)" : nil))
        if let last = r.lastContact, let date = ISO8601DateFormatter.flexible(last) {
            let hours = Int(now.timeIntervalSince(date) / 3_600)
            let stale = hours >= staleAfterHours
            items.append(.init(check: "agent last contact", local: nil, remote: last, agree: !stale,
                               note: stale ? "\(name) hasn't heard from this Mac for \(hours / 24) day(s)" : nil))
        }
        if r.active == false { notes.append("\(name) shows this Mac as inactive") }
        if let agent = r.agentVersion { notes.append("agent version \(agent)") }
        return AdapterComparison(adapter: adapter, items: items, notes: notes)
    }
}
