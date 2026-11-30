import FarrierCore
import FarrierMCP
import Foundation
import Testing

@Suite struct JumpCloudAdapterTests {
    static let systemJSON = """
    {"_id":"5f1b2c3d4e5f6a7b8c9d0e1f","displayName":"Juergens MacBook","hostname":"jmbp.local","os":"Mac OS X",
     "version":"15.2","agentVersion":"1.180.0","lastContact":"2026-11-30T10:00:00.123Z","active":true,
     "fde":{"active":true,"keyPresent":false},"serialNumber":"C02XXXX","systemTimezone":60}
    """

    @Test func config() {
        let us = Data(#"{"agentServerHost":"agent.jumpcloud.com","systemKey":"5f1b2c3d4e5f6a7b8c9d0e1f"}"#.utf8)
        #expect(JumpCloud.parseConfig(us)?.systemKey == "5f1b2c3d4e5f6a7b8c9d0e1f")
        #expect(JumpCloud.parseConfig(us)?.console == "https://console.jumpcloud.com")
        let eu = Data(#"{"agentServerHost":"agent.eu.jumpcloud.com","systemKey":"5f1b2c3d4e5f6a7b8c9d0e1f"}"#.utf8)
        #expect(JumpCloud.parseConfig(eu)?.console == "https://console.eu.jumpcloud.com")
        // Not enrolled, or a key that could steer the path.
        #expect(JumpCloud.parseConfig(Data(#"{"agentServerHost":"agent.jumpcloud.com"}"#.utf8)) == nil)
        #expect(JumpCloud.parseConfig(Data(#"{"systemKey":"../../api/organizations"}"#.utf8)) == nil)
        #expect(JumpCloud.parseConfig(Data("not json".utf8)) == nil)
    }

    @Test func detect() {
        #expect(JumpCloud.detect(fileExists: { $0 == JumpCloud.launchDaemon }).installed)
        let none = JumpCloud.detect(fileExists: { _ in false })
        #expect(!none.installed && none.detail?.contains("isn't installed") == true)
    }

    @Test func signing() {
        let date = JumpCloud.httpDate(Date(timeIntervalSince1970: 1_796_032_800))
        #expect(date == "Mon, 30 Nov 2026 10:00:00 GMT")
        #expect(JumpCloud.signingString(method: "GET", path: "/api/systems/abc", date: date)
                == "GET /api/systems/abc HTTP/1.1\ndate: Mon, 30 Nov 2026 10:00:00 GMT")
        #expect(JumpCloud.authorization(systemKey: "abc", signatureBase64: "c2ln")
                == #"Signature keyId="system/abc",headers="request-line date",algorithm="rsa-sha256",signature="c2ln""#)
        #expect(JumpCloud.path(for: "deviceRecord", systemKey: "k") == "/api/systems/k")
        #expect(JumpCloud.path(for: "../users", systemKey: "k") == nil)
    }

    @Test func pemKeys() {
        let pkcs1 = """
        -----BEGIN RSA PRIVATE KEY-----
        MIICXAIBAAKBgQC3nOJP0LyYaI7yCY/isEhMr85WHoLvb+beDEJUVObpvWmAlmiF
        +7gONe01qLBR5afZFIbUCBwxvxk53mgTrQOFTw2LDX7p+WSB4413T1WOABIL3mkZ
        VAAQlf+pmqO64W0viKMkfbW8DuG1wrE3RX+yxU+2i1rcKoTC690h2zOduQIDAQAB
        AoGAMQvFIBDf784uMNUBDEqOZX2onjR0QUUg5DteFGzBabpgzipfLTr6BUG+ZVD0
        GExCM6haA5VPArLLKDwSjP7wK104m+wHoxedo6xEuwAOGJOd6ILQfHcYmRyiGa5Z
        D7d0irJ0snYvGe8UdsQ0ya/9kV7V9TyPKu5T7eOYki4sVmkCQQD0Ef0MPkjl8fFW
        ZnEMpwhXVvxUTRJukzkjnYqCc95Q/R66E8m0MBbZe+A2Z/nM1bcPEzCOzZjhK1d5
        XDBl4YyHAkEAwJZmxnFloKRTC8lbTLKMiU/tONiubgXcBUYZHxuQKcbPdEhyOwHb
        Krd+jqlgf31NkZIC+yvZIHp+umLo4MRTvwJAJGCp/rEp3Fv7RI1wPBqJO7tTUJ1M
        Kf73fT917YunjxqrAcEBR0IDpda4zGMi8EzKRAzwJ9is+KKlHwmGjSjY8QJAVEL5
        4KVIs8px01xcJ+iO+J0Ry6dyWg0SQPR0lVm3769eoR/5arvbKotyQfT1lZI7WA+s
        YjzDGSS/Qcl43q7HfQJBANchnQIogWd+9YHLwDWvt+UJurg6LL8JYk9OaOEou6Rc
        33p8lYMDX8HC/90ch95eb9AGMDP17dKyxhpRtJuDMKY=
        -----END RSA PRIVATE KEY-----
        """
        let pkcs8 = """
        -----BEGIN PRIVATE KEY-----
        MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBALec4k/QvJhojvIJ
        j+KwSEyvzlYegu9v5t4MQlRU5um9aYCWaIX7uA417TWosFHlp9kUhtQIHDG/GTne
        aBOtA4VPDYsNfun5ZIHjjXdPVY4AEgveaRlUABCV/6mao7rhbS+IoyR9tbwO4bXC
        sTdFf7LFT7aLWtwqhMLr3SHbM525AgMBAAECgYAxC8UgEN/vzi4w1QEMSo5lfaie
        NHRBRSDkO14UbMFpumDOKl8tOvoFQb5lUPQYTEIzqFoDlU8CsssoPBKM/vArXTib
        7AejF52jrES7AA4Yk53ogtB8dxiZHKIZrlkPt3SKsnSydi8Z7xR2xDTJr/2RXtX1
        PI8q7lPt45iSLixWaQJBAPQR/Qw+SOXx8VZmcQynCFdW/FRNEm6TOSOdioJz3lD9
        HroTybQwFtl74DZn+czVtw8TMI7NmOErV3lcMGXhjIcCQQDAlmbGcWWgpFMLyVtM
        soyJT+042K5uBdwFRhkfG5Apxs90SHI7Adsqt36OqWB/fU2RkgL7K9kgen66Yujg
        xFO/AkAkYKn+sSncW/tEjXA8Gok7u1NQnUwp/vd9P3Xti6ePGqsBwQFHQgOl1rjM
        YyLwTMpEDPAn2Kz4oqUfCYaNKNjxAkBUQvngpUizynHTXFwn6I74nRHLp3JaDRJA
        9HSVWbfvr16hH/lqu9sqi3JB9PWVkjtYD6xiPMMZJL9ByXjersd9AkEA1yGdAiiB
        Z371gcvANa+35Qm6uDosvwliT05o4Si7pFzfenyVgwNfwcL/3RyH3l5v0AYwM/Xt
        0rLGGlG0m4Mwpg==
        -----END PRIVATE KEY-----
        """
        let a = JumpCloud.pkcs1DER(fromPEM: pkcs1)
        #expect(a != nil && a?.first == 0x30)
        #expect(JumpCloud.pkcs1DER(fromPEM: pkcs8) == a)
        #expect(JumpCloud.pkcs1DER(fromPEM: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----") == nil)
        #expect(JumpCloud.pkcs1DER(fromPEM: "") == nil)
    }

    @Test func parseSystem() throws {
        let r = try #require(JumpCloud.parseSystem(Data(Self.systemJSON.utf8)))
        #expect(r.id == "5f1b2c3d4e5f6a7b8c9d0e1f" && r.version == "15.2" && r.agentVersion == "1.180.0")
        #expect(r.fileVault == true && r.fileVaultKeyEscrowed == false && r.active == true)
        #expect(JumpCloud.parseSystem(Data(#"{"message":"Unauthorized"}"#.utf8)) == nil)
    }

    @Test func compare() throws {
        let r = try #require(JumpCloud.parseSystem(Data(Self.systemJSON.utf8)))
        let now = ISO8601DateFormatter().date(from: "2026-11-30T12:00:00Z")!
        let c = JumpCloud.compare(r, facts: ["os.version": .object(["productVersion": .string("15.2.0")]),
                                                 "filevault.status": .string("On")],
                                  hostnames: ["other", "JMBP"], now: now)
        let byCheck = Dictionary(uniqueKeysWithValues: c.items.map { ($0.check, $0) })
        #expect(byCheck["macOS version"]?.agree == true)
        #expect(byCheck["FileVault"]?.agree == true)
        #expect(byCheck["FileVault"]?.note?.contains("no FileVault recovery key") == true)
        #expect(byCheck["hostname"]?.agree == true && byCheck["hostname"]?.local == "JMBP")
        #expect(byCheck["agent last contact"]?.agree == true)
        #expect(c.notes == ["agent version 1.180.0"])

        let later = ISO8601DateFormatter().date(from: "2026-12-04T12:00:00Z")!
        let d = JumpCloud.compare(r, facts: ["os.version": .string("15.3"), "filevault.status": .string("Off")],
                                  hostnames: ["other"], now: later)
        let m = Dictionary(uniqueKeysWithValues: d.items.map { ($0.check, $0) })
        #expect(m["macOS version"]?.agree == false && m["FileVault"]?.agree == false && m["hostname"]?.agree == false)
        #expect(m["agent last contact"]?.note == "JumpCloud hasn't heard from this Mac for 4 day(s)")
        // Unknown locally: no verdict.
        let e = JumpCloud.compare(r, facts: [:], hostnames: ["jmbp"], now: now)
        #expect(e.items.first { $0.check == "FileVault" }?.agree == nil)
    }

    @Test func mcpTools() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("farrier-ctx-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        var ctx = FarrierContext(
            collectFacts: { CollectionResult(facts: ["os.version": .string("15.2")], notes: []) }, rulePaths: [],
            plans: PlanStore(directory: dir.appendingPathComponent("plans")),
            journal: Journal(url: dir.appendingPathComponent("j.jsonl")),
            host: { "H" }, applyThroughHelper: { _ in throw OperationError("none") }, actor: "mcp:test")
        ctx.adapterPresences = { [AdapterPresence(adapter: "jumpcloud", installed: true, detail: nil)] }
        var asked: [String] = []
        ctx.adapterRecord = { id in asked.append(id); return try #require(JumpCloud.parseSystem(Data(Self.systemJSON.utf8))) }
        ctx.localHostnames = { ["jmbp.local"] }
        let s = ToolCatalog.call("mgmt_status", arguments: [:], context: ctx)
        #expect(s.isError != true)
        let first = s.structuredContent?.objectValue?["adapters"]?.arrayValue?.first?.objectValue
        #expect(first?["record"]?.objectValue?["agentVersion"]?.stringValue == "1.180.0")
        let c = ToolCatalog.call("mgmt_compare", arguments: [:], context: ctx)
        #expect(c.isError != true && c.structuredContent?.objectValue?["items"]?.arrayValue?.count == 4)
        #expect(asked == ["jumpcloud", "jumpcloud"])
        #expect(ToolCatalog.call("mgmt_compare", arguments: ["adapter": .string("jumpcloud")], context: ctx).isError != true)
        #expect(ToolCatalog.call("mgmt_compare", arguments: ["adapter": .string("jamf")], context: ctx).isError == true)

        // The helper failing: status says why, compare is an error.
        ctx.adapterRecord = { _ in throw OperationError("HTTP 401") }
        let failed = Operations.mgmtStatus(ctx).adapters[0]
        #expect(failed.record == nil && failed.error == "HTTP 401")
        #expect(ToolCatalog.call("mgmt_compare", arguments: [:], context: ctx).isError == true)

        // Not enrolled: status answers, compare is an error, and the helper isn't asked.
        ctx.adapterPresences = { [JumpCloud.detect(fileExists: { _ in false })] }
        ctx.adapterRecord = { _ in Issue.record("asked the helper"); throw OperationError("x") }
        #expect(Operations.mgmtStatus(ctx).adapters.map(\.presence.installed) == [false])
        #expect(ToolCatalog.call("mgmt_compare", arguments: [:], context: ctx).isError == true)

        // Two agents installed: compare needs to be told which.
        ctx.adapterPresences = { [AdapterPresence(adapter: "jumpcloud", installed: true, detail: nil),
                                  AdapterPresence(adapter: "other", installed: true, detail: nil)] }
        ctx.adapterRecord = { _ in try #require(JumpCloud.parseSystem(Data(Self.systemJSON.utf8))) }
        let both = ToolCatalog.call("mgmt_compare", arguments: [:], context: ctx)
        #expect(both.isError == true)
        #expect(ToolCatalog.call("mgmt_compare", arguments: ["adapter": .string("jumpcloud")], context: ctx).isError != true)
    }

    @Test func registry() {
        #expect(ManagementAdapters.all.map { $0.id } == ["jumpcloud"])
        #expect(ManagementAdapters.adapter("jumpcloud")?.displayName == "JumpCloud")
        #expect(ManagementAdapters.adapter("nope") == nil)
        // Ids are short, lowercase and unique; every adapter has at least deviceRecord.
        let ids = ManagementAdapters.all.map { $0.id }
        #expect(Set(ids).count == ids.count)
        for a in ManagementAdapters.all {
            #expect(a.id.allSatisfy { $0.isLowercase || $0.isNumber || $0 == "-" })
            #expect(a.operations.contains("deviceRecord"))
        }
    }

    @Test func standardComparisonNamesTheAdapter() {
        let r = DeviceRecord(id: "x", hostname: "a", version: "14.0", lastContact: "2026-11-01T00:00:00Z", active: false,
                             fileVault: true, fileVaultKeyEscrowed: false)
        let c = DeviceComparison.standard(r, adapter: "acme", name: "Acme MDM", facts: ["os.version": .string("15.1")],
                                          hostnames: ["b"], now: ISO8601DateFormatter().date(from: "2026-11-30T00:00:00Z")!,
                                          staleAfterHours: 48)
        #expect(c.adapter == "acme")
        #expect(c.items.first { $0.check == "macOS version" }?.note?.hasPrefix("Acme MDM's record") == true)
        #expect(c.items.first { $0.check == "FileVault" }?.note == "Acme MDM has no FileVault recovery key for this Mac")
        #expect(c.items.first { $0.check == "agent last contact" }?.note == "Acme MDM hasn't heard from this Mac for 29 day(s)")
        #expect(c.notes == ["Acme MDM shows this Mac as inactive"])
    }
}
