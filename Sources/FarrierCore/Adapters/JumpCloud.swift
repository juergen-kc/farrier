import Foundation

/// JumpCloud through System Context Authorization: the agent's device key signs each request, so no admin API key
/// lives on the Mac. The key (`/opt/jc/client.key`) and config are root-only, so the helper makes the request; this
/// part builds and checks everything that doesn't need root, and is tested on Linux.
public enum JumpCloud: ManagementAdapter {
    public static let id = "jumpcloud"
    public static let displayName = "JumpCloud"
    public static let operations: Set<String> = ["deviceRecord"]
    public static let writeOperations: Set<String> = [MgmtReport.operation]
    public static let agentDirectory = "/opt/jc"
    public static let configPath = "/opt/jc/jcagent.conf"
    public static let keyPath = "/opt/jc/client.key"
    public static let launchDaemon = "/Library/LaunchDaemons/com.jumpcloud.darwin-agent.plist"

    /// Installed: the agent's LaunchDaemon or folder exists (both readable without root).
    public static func detect() -> AdapterPresence { detect(fileExists: { FileManager.default.fileExists(atPath: $0) }) }

    public static func detect(fileExists: (String) -> Bool) -> AdapterPresence {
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

    /// The system record's custom attributes (`attributes: [{name, value}]`), as JumpCloud returns them.
    public static func attributes(_ systemJSON: Data) -> [[String: Any]]? {
        guard let o = try? JSONSerialization.jsonObject(with: systemJSON) as? [String: Any] else { return nil }
        guard let a = o["attributes"] else { return [] }
        if a is NSNull { return [] }
        return a as? [[String: Any]]
    }

    /// The PUT body: the record's attributes with Farrier's replaced by `report`'s; every other attribute is kept as
    /// it is (JumpCloud replaces the whole list).
    public static func reportBody(currentSystemJSON: Data, report: MgmtReport.Report) -> Data? {
        guard let current = attributes(currentSystemJSON) else { return nil }
        let kept = current.filter { !(($0["name"] as? String)?.hasPrefix(MgmtReport.attributePrefix) ?? false) }
        let ours: [[String: Any]] = report.attributes.map { ["name": $0.name, "value": $0.value] }
        return try? JSONSerialization.data(withJSONObject: ["attributes": kept + ours], options: [.sortedKeys])
    }

    /// Whether a system record holds exactly `report`'s values (JumpCloud may accept a change it doesn't store).
    public static func holds(_ systemJSON: Data, report: MgmtReport.Report) -> Bool {
        guard let current = attributes(systemJSON) else { return false }
        var byName: [String: String] = [:]
        for a in current { if let n = a["name"] as? String { byName[n] = a["value"] as? String } }
        return report.attributes.allSatisfy { byName[$0.name] == $0.value }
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

    /// The standard comparison (`DeviceComparison`); JumpCloud reports the BSD hostname, which can differ from the
    /// Bonjour name (for example `macos-dev.shared` on a Parallels VM), so all of this Mac's names are tried.
    public static func compare(_ r: DeviceRecord, facts: [String: FactValue], hostnames: [String], now: Date) -> AdapterComparison {
        DeviceComparison.standard(r, adapter: id, name: displayName, facts: facts, hostnames: hostnames, now: now)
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
