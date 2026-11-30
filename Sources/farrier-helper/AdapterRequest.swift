#if os(macOS)
import FarrierCore
import FarrierHelperKit
import Foundation
import Security

/// Management adapters' requests, made as root because the agent's key is root-only. The client names an adapter
/// and an operation; the helper picks the host and path, and returns the parsed record, never the raw response.
/// The helper's half of an adapter (docs/ADAPTERS.md): reads what only root can, and makes the request. Register it
/// in `AdapterRequest.adapters`.
protocol PrivilegedAdapter {
    /// The `ManagementAdapter` it belongs to.
    associatedtype Core: ManagementAdapter
    /// The only hosts it may contact (HTTPS).
    static var hosts: Set<String> { get }
    /// Performs one of `Core.operations` and returns the parsed record.
    static func perform(_ op: String) throws -> DeviceRecord
}

enum AdapterRequest {
    static let adapters: [any PrivilegedAdapter.Type] = [JumpCloudRequest.self]

    static func run(adapter: String, op: String) throws -> DeviceRecord {
        guard let a = adapters.first(where: { $0.id == adapter }) else { throw PlanError("unknown adapter \(adapter)") }
        return try a.run(op)
    }
}

extension PrivilegedAdapter {
    static var id: String { Core.id }

    static func run(_ op: String) throws -> DeviceRecord {
        guard Core.operations.contains(op) else { throw PlanError("unknown operation \(op) for \(Core.id)") }
        guard Core.detect().installed else { throw PlanError("the \(Core.displayName) agent isn't installed on this Mac") }
        return try perform(op)
    }

    /// GET over HTTPS to one of `hosts`; the body and status code. Ephemeral session: no cookies, no cache.
    static func get(_ req: URLRequest) throws -> (Data, Int) {
        guard let url = req.url, url.scheme == "https", let host = url.host, hosts.contains(host) else {
            throw PlanError("\(Core.displayName): refusing a request to \(req.url?.absoluteString ?? "?")")
        }
        return try AdapterHTTP.fetch(req, name: Core.displayName)
    }
}

/// JumpCloud through System Context Authorization: the agent's root-only key signs the request.
enum JumpCloudRequest: PrivilegedAdapter {
    typealias Core = JumpCloud
    static let hosts: Set<String> = ["console.jumpcloud.com", "console.eu.jumpcloud.com"]

    static func perform(_ op: String) throws -> DeviceRecord {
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

        let (body, status) = try get(req)
        guard status == 200 else {
            throw PlanError("JumpCloud answered HTTP \(status)" + (status == 401 ? " (the device signature was refused)" : ""))
        }
        guard let record = JumpCloud.parseSystem(body) else { throw PlanError("JumpCloud's reply had no system record") }
        return record
    }
}

enum AdapterHTTP {
    /// The reply, filled in by URLSession's callback and read after the wait.
    private final class Box: @unchecked Sendable {
        var result: (Data, Int)?
        var failure: Error?
    }

    /// Redirects aren't followed: they could take the signed request to another host.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    static func fetch(_ req: URLRequest, name: String) throws -> (Data, Int) {
        let done = DispatchSemaphore(value: 0)
        let box = Box()
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        let session = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)
        session.dataTask(with: req) { data, response, error in
            if let error { box.failure = error } else { box.result = (data ?? Data(), (response as? HTTPURLResponse)?.statusCode ?? 0) }
            done.signal()
        }.resume()
        let timedOut = done.wait(timeout: .now() + 40) == .timedOut
        session.invalidateAndCancel()
        if timedOut { throw PlanError("\(name) didn't answer within 40 seconds") }
        if let failure = box.failure { throw PlanError("can't reach \(name): \(failure.localizedDescription)") }
        guard let result = box.result else { throw PlanError("no reply from \(name)") }
        return result
    }
}
#endif
