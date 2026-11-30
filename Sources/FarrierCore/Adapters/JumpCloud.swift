import Foundation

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

/// JumpCloud through System Context Authorization: the agent's device key signs each request, so no admin API key
/// lives on the Mac. The key (`/opt/jc/client.key`) and config are root-only, so the helper makes the request; this
/// part builds and checks everything that doesn't need root, and is tested on Linux.
public enum JumpCloud {
    public static let id = "jumpcloud"
    public static let agentDirectory = "/opt/jc"
    public static let configPath = "/opt/jc/jcagent.conf"
    public static let keyPath = "/opt/jc/client.key"
    public static let launchDaemon = "/Library/LaunchDaemons/com.jumpcloud.darwin-agent.plist"

    /// Installed: the agent's LaunchDaemon or folder exists (both readable without root).
    public static func detect(fileExists: (String) -> Bool = { FileManager.default.fileExists(atPath: $0) }) -> AdapterPresence {
        let installed = fileExists(launchDaemon) || fileExists(agentDirectory)
        return AdapterPresence(adapter: id, installed: installed,
                               detail: installed ? nil : "the JumpCloud agent isn't installed (no \(launchDaemon))")
    }

    /// `jcagent.conf` (JSON): the device's `systemKey`, and the console to ask (EU when the agent talks to the EU).
    public static func parseConfig(_ data: Data) -> (systemKey: String, console: String)? {
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let key = o["systemKey"] as? String, isSystemKey(key) else { return nil }
        let eu = o.values.contains { ($0 as? String)?.contains("eu.jumpcloud.com") == true }
        return (key, eu ? "https://console.eu.jumpcloud.com" : "https://console.jumpcloud.com")
    }

    /// A JumpCloud object id: 24 hex characters.
    public static func isSystemKey(_ s: String) -> Bool { s.count == 24 && s.allSatisfy(\.isHexDigit) }

    /// The HTTP date the signature covers: `Mon, 30 Nov 2026 18:00:00 GMT`.
    public static func httpDate(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "GMT")
        f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
        return f.string(from: date)
    }

    /// What's signed: `<method> <path> HTTP/1.1\ndate: <date>` (headers="request-line date").
    public static func signingString(method: String, path: String, date: String) -> String {
        "\(method) \(path) HTTP/1.1\ndate: \(date)"
    }

    public static func authorization(systemKey: String, signatureBase64: String) -> String {
        "Signature keyId=\"system/\(systemKey)\",headers=\"request-line date\",algorithm=\"rsa-sha256\",signature=\"\(signatureBase64)\""
    }

    /// The fixed operations the helper performs (no paths or methods come from the client).
    public static func path(for op: String, systemKey: String) -> String? {
        switch op {
        case "deviceRecord": return "/api/systems/\(systemKey)"
        default: return nil
        }
    }

    /// `GET /api/systems/{id}`: only the fields Farrier compares are kept.
    public static func parseSystem(_ data: Data) -> DeviceRecord? {
        guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any], let id = (o["_id"] ?? o["id"]) as? String else { return nil }
        func s(_ k: String) -> String? { (o[k] as? String).flatMap { $0.isEmpty ? nil : String($0.prefix(200)) } }
        let fde = o["fde"] as? [String: Any]
        return DeviceRecord(id: id, displayName: s("displayName"), hostname: s("hostname"), os: s("os"), version: s("version"),
                            agentVersion: s("agentVersion"), lastContact: s("lastContact"), active: o["active"] as? Bool,
                            fileVault: fde?["active"] as? Bool, fileVaultKeyEscrowed: fde?["keyPresent"] as? Bool)
    }

    /// The agent key as DER PKCS#1 (what `SecKeyCreateWithData` takes for RSA): from PEM, either
    /// `RSA PRIVATE KEY` (PKCS#1) or `PRIVATE KEY` (PKCS#8, whose rsaEncryption wrapper is removed).
    public static func pkcs1DER(fromPEM pem: String) -> Data? {
        func body(_ label: String) -> Data? {
            guard let start = pem.range(of: "-----BEGIN \(label)-----"),
                  let end = pem.range(of: "-----END \(label)-----", range: start.upperBound..<pem.endIndex) else { return nil }
            let b64 = pem[start.upperBound..<end.lowerBound].filter { !$0.isWhitespace }
            return Data(base64Encoded: String(b64))
        }
        if let der = body("RSA PRIVATE KEY") { return der }
        guard let der = body("PRIVATE KEY") else { return nil }
        return DER.unwrapPKCS8RSA(der)
    }

    /// This Mac's view against JumpCloud's.
    /// `hostnames`: this Mac's names (the first is shown); JumpCloud's agent reports the BSD hostname, which can differ
    /// from the Bonjour name (for example `macos-dev.shared` on a Parallels VM).
    public static func compare(_ r: DeviceRecord, facts: [String: FactValue], hostnames: [String], now: Date = Date()) -> AdapterComparison {
        var items: [ComparisonItem] = []
        var notes: [String] = []
        // `os.version` is sw_vers' object; a plain string is accepted too.
        let localOS = facts["os.version"]?.object?["productVersion"]?.string ?? facts["os.version"]?.string
        // JumpCloud may report "15.2" for 15.2.0, or the full version: equal when one is a prefix of the other.
        let osAgree: Bool? = { guard let l = localOS, let rv = r.version else { return nil }
            return l == rv || l.hasPrefix(rv + ".") || rv.hasPrefix(l + ".") }()
        items.append(.init(check: "macOS version", local: localOS, remote: r.version, agree: osAgree,
                           note: osAgree == false ? "JumpCloud's record is out of date, or the agent hasn't reported since the update" : nil))
        let localFV = facts["filevault.status"]?.string
        let localOn: Bool? = localFV.map { $0 == "On" || $0 == "Encrypting" }
        let fvAgree: Bool? = (localOn != nil && r.fileVault != nil) ? localOn == r.fileVault : nil
        items.append(.init(check: "FileVault", local: localFV, remote: r.fileVault.map { $0 ? "on" : "off" }, agree: fvAgree,
                           note: r.fileVault == true && r.fileVaultKeyEscrowed == false ? "JumpCloud has no FileVault recovery key for this Mac" : nil))
        func norm(_ h: String) -> String {
            let l = h.lowercased()
            return l.hasSuffix(".local") ? String(l.dropLast(6)) : l
        }
        let names = hostnames.filter { !$0.isEmpty }
        let match = r.hostname.flatMap { remote in names.first { norm($0) == norm(remote) } }
        let hostAgree: Bool? = r.hostname == nil || names.isEmpty ? nil : match != nil
        items.append(.init(check: "hostname", local: match ?? names.first, remote: r.hostname, agree: hostAgree,
                           note: hostAgree == false ? "this Mac is known by another name in JumpCloud" : nil))
        if let last = r.lastContact, let date = ISO8601DateFormatter.flexible(last) {
            let hours = Int(now.timeIntervalSince(date) / 3_600)
            let stale = hours >= 24
            items.append(.init(check: "agent last contact", local: nil, remote: last, agree: !stale,
                               note: stale ? "JumpCloud hasn't heard from this Mac for \(hours / 24) day(s)" : nil))
        }
        if r.active == false { notes.append("JumpCloud shows this Mac as inactive") }
        if let agent = r.agentVersion { notes.append("agent version \(agent)") }
        return AdapterComparison(adapter: id, items: items, notes: notes)
    }
}

/// Just enough DER to take the RSA key out of a PKCS#8 PrivateKeyInfo.
enum DER {
    /// (tag, contents, rest) of the element at the start of `d`.
    static func element(_ d: Data) -> (tag: UInt8, body: Data, rest: Data)? {
        let b = [UInt8](d)
        guard b.count >= 2 else { return nil }
        var i = 1
        var len = Int(b[i]); i += 1
        if len & 0x80 != 0 {
            let n = len & 0x7f
            guard n >= 1, n <= 4, b.count >= i + n else { return nil }
            len = 0
            for _ in 0..<n { len = len << 8 | Int(b[i]); i += 1 }
        }
        guard len >= 0, b.count >= i + len else { return nil }
        return (b[0], Data(b[i..<i + len]), Data(b[(i + len)...]))
    }

    static let rsaEncryption = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])

    /// SEQUENCE { INTEGER version, SEQUENCE { OID rsaEncryption, … }, OCTET STRING privateKey, … } → privateKey.
    static func unwrapPKCS8RSA(_ der: Data) -> Data? {
        guard let seq = element(der), seq.tag == 0x30,
              let version = element(seq.body), version.tag == 0x02,
              let alg = element(version.rest), alg.tag == 0x30,
              let oid = element(alg.body), oid.tag == 0x06, oid.body == rsaEncryption,
              let key = element(alg.rest), key.tag == 0x04 else { return nil }
        return key.body
    }
}

extension ISO8601DateFormatter {
    /// With or without fractional seconds.
    static func flexible(_ s: String) -> Date? {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: s)
    }
}
