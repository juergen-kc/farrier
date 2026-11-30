#if os(macOS)
import FarrierCore
import FarrierHelperKit
import Foundation
import Security

/// Management adapters' requests, made as root because the agent's key is root-only. The client names an adapter
/// and an operation; the helper picks the host and path, and returns the parsed record, never the raw response.
enum AdapterRequest {
    static func run(adapter: String, op: String) throws -> DeviceRecord {
        guard adapter == JumpCloud.id else { throw PlanError("unknown adapter \(adapter)") }
        guard JumpCloud.detect().installed else { throw PlanError("the JumpCloud agent isn't installed on this Mac") }
        guard let conf = FileManager.default.contents(atPath: JumpCloud.configPath) else {
            throw PlanError("can't read \(JumpCloud.configPath)")
        }
        guard let (systemKey, console) = JumpCloud.parseConfig(conf) else {
            throw PlanError("\(JumpCloud.configPath) has no systemKey; is the agent enrolled?")
        }
        guard let path = JumpCloud.path(for: op, systemKey: systemKey) else { throw PlanError("unknown operation \(op)") }
        guard let pem = (try? String(contentsOfFile: JumpCloud.keyPath, encoding: .utf8)),
              let der = JumpCloud.pkcs1DER(fromPEM: pem) else { throw PlanError("can't read the agent key \(JumpCloud.keyPath)") }
        var error: Unmanaged<CFError>?
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, &error) else {
            throw PlanError("the agent key isn't a usable RSA key")
        }
        let date = JumpCloud.httpDate(Date())
        let toSign = Data(JumpCloud.signingString(method: "GET", path: path, date: date).utf8)
        guard let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, toSign as CFData, &error) as Data? else {
            throw PlanError("signing failed")
        }
        guard let url = URL(string: console + path) else { throw PlanError("bad URL") }
        var req = URLRequest(url: url, timeoutInterval: 30)
        req.httpMethod = "GET"
        req.setValue(date, forHTTPHeaderField: "Date")
        req.setValue(JumpCloud.authorization(systemKey: systemKey, signatureBase64: sig.base64EncodedString()), forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")

        let (body, status) = try fetch(req)
        guard status == 200 else {
            throw PlanError("JumpCloud answered HTTP \(status)" + (status == 401 ? " (the device signature was refused)" : ""))
        }
        guard let record = JumpCloud.parseSystem(body) else { throw PlanError("JumpCloud's reply had no system record") }
        return record
    }

    /// The reply, filled in by URLSession's callback and read after the wait.
    private final class Box: @unchecked Sendable {
        var result: (Data, Int)?
        var failure: Error?
    }

    private static func fetch(_ req: URLRequest) throws -> (Data, Int) {
        let done = DispatchSemaphore(value: 0)
        let box = Box()
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        let session = URLSession(configuration: config)
        session.dataTask(with: req) { data, response, error in
            if let error { box.failure = error } else { box.result = (data ?? Data(), (response as? HTTPURLResponse)?.statusCode ?? 0) }
            done.signal()
        }.resume()
        let timedOut = done.wait(timeout: .now() + 40) == .timedOut
        session.invalidateAndCancel()
        if timedOut { throw PlanError("JumpCloud didn't answer within 40 seconds") }
        if let failure = box.failure { throw PlanError("can't reach JumpCloud: \(failure.localizedDescription)") }
        guard let result = box.result else { throw PlanError("no reply from JumpCloud") }
        return result
    }
}
#endif
