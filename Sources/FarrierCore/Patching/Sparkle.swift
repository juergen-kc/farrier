import Foundation
#if canImport(FoundationXML)
import FoundationXML
#endif
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Third-party apps that update themselves with Sparkle: the feed (`SUFeedURL` in Info.plist) is an RSS appcast
/// listing versions. Farrier reads the feed, as the app itself would, and compares the newest item it can install
/// with what's installed. Only HTTPS feeds are fetched.
public struct SparkleApp: Sendable, Equatable {
    public let name: String
    public let bundleID: String
    public let path: String
    /// CFBundleVersion: what Sparkle compares.
    public let build: String
    /// CFBundleShortVersionString: what people see.
    public let version: String?
    public let feed: String
}

public struct AppcastItem: Sendable, Equatable {
    public let build: String
    public let version: String?
    public let minimumSystemVersion: String?
    /// Items on a named channel (beta, …) aren't offered by default.
    public let channel: String?
}

public enum SparkleVersion {
    /// Sparkle's comparison, simplified: runs of digits compare as numbers, other runs as text, separators split.
    /// Returns <0, 0, >0.
    public static func compare(_ a: String, _ b: String) -> Int {
        func parts(_ s: String) -> [String] {
            var out: [String] = [], cur = "", digit: Bool?
            for c in s {
                if c == "." || c == "-" || c == "_" || c == " " { if !cur.isEmpty { out.append(cur) }; cur = ""; digit = nil; continue }
                let d = c.isNumber
                if let digit, digit != d, !cur.isEmpty { out.append(cur); cur = "" }
                cur.append(c); digit = d
            }
            if !cur.isEmpty { out.append(cur) }
            return out
        }
        let pa = parts(a), pb = parts(b)
        for i in 0..<max(pa.count, pb.count) {
            let x = i < pa.count ? pa[i] : "0", y = i < pb.count ? pb[i] : "0"
            if let nx = Int(x), let ny = Int(y) {
                if nx != ny { return nx < ny ? -1 : 1 }
            } else if x != y {
                // A number beats text (1.0 > 1.0b1's "b"); otherwise compare as text.
                if Int(x) != nil { return 1 }
                if Int(y) != nil { return -1 }
                return x < y ? -1 : 1
            }
        }
        return 0
    }
}

/// Reads an appcast's items: `<item>` with `<enclosure sparkle:version=… sparkle:shortVersionString=…>` or the same
/// as `<sparkle:version>` elements, `<sparkle:minimumSystemVersion>`, `<sparkle:channel>`.
public final class AppcastParser: NSObject, XMLParserDelegate {
    private var items: [AppcastItem] = []
    private var inItem = false
    private var text = ""
    private var build: String?, version: String?, minimum: String?, channel: String?

    public static func parse(_ data: Data) -> [AppcastItem]? {
        let p = AppcastParser()
        let parser = XMLParser(data: data)
        parser.delegate = p
        parser.shouldResolveExternalEntities = false
        guard parser.parse() else { return nil }
        return p.items
    }

    public func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?,
                       attributes: [String: String] = [:]) {
        text = ""
        if name == "item" { inItem = true; build = nil; version = nil; minimum = nil; channel = nil }
        if inItem, name == "enclosure" {
            build = build ?? attributes["sparkle:version"]
            version = version ?? attributes["sparkle:shortVersionString"]
        }
    }

    public func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }

    public func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard inItem else { return }
        switch name {
        case "sparkle:version": if !t.isEmpty { build = t }
        case "sparkle:shortVersionString": if !t.isEmpty { version = t }
        case "sparkle:minimumSystemVersion": if !t.isEmpty { minimum = t }
        case "sparkle:channel": if !t.isEmpty { channel = t }
        case "item":
            inItem = false
            if let build { items.append(AppcastItem(build: build, version: version, minimumSystemVersion: minimum, channel: channel)) }
        default: break
        }
    }
}

public enum SparkleUpdates {
    /// Apps with a Sparkle feed in their Info.plist (not App Store apps: mas covers those). `noFeed`: apps that bundle
    /// Sparkle but set the feed in code, so Farrier can't check them.
    public static func apps(in folders: [String]) -> (apps: [SparkleApp], noFeed: [String]) {
        let fm = FileManager.default
        var apps: [SparkleApp] = [], noFeed: [String] = []
        for folder in folders {
            for name in ((try? fm.contentsOfDirectory(atPath: folder)) ?? []).sorted() where name.hasSuffix(".app") {
                let path = "\(folder)/\(name)"
                if fm.fileExists(atPath: "\(path)/Contents/_MASReceipt") { continue }
                guard let data = fm.contents(atPath: "\(path)/Contents/Info.plist"),
                      let info = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                      let id = info["CFBundleIdentifier"] as? String, let build = info["CFBundleVersion"] as? String else { continue }
                let display = (info["CFBundleName"] as? String) ?? String(name.dropLast(4))
                if let feed = info["SUFeedURL"] as? String, !feed.isEmpty {
                    apps.append(SparkleApp(name: display, bundleID: id, path: path, build: build,
                                           version: info["CFBundleShortVersionString"] as? String, feed: feed))
                } else if fm.fileExists(atPath: "\(path)/Contents/Frameworks/Sparkle.framework") {
                    noFeed.append(display)
                }
            }
        }
        return (apps, noFeed)
    }

    /// The newest item this Mac can install, on the default channel.
    public static func newest(_ items: [AppcastItem], osVersion: String) -> AppcastItem? {
        items.filter { $0.channel == nil }
            .filter { $0.minimumSystemVersion.map { SparkleVersion.compare($0, osVersion) <= 0 } ?? true }
            .max { SparkleVersion.compare($0.build, $1.build) < 0 }
    }

    /// Fetches a feed: HTTPS only, at most `maxBytes`, `timeout` seconds. Nil with why when it can't.
    public static func fetch(_ url: URL, timeout: TimeInterval = 15, maxBytes: Int = 2_000_000) -> Result<Data, PlanError> {
        guard url.scheme?.lowercased() == "https" else { return .failure(PlanError("insecure feed (\(url.scheme ?? "?")), not checked")) }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue("Farrier (update check)", forHTTPHeaderField: "User-Agent")
        let done = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var result: Result<Data, PlanError> = .failure(PlanError("no answer")) }
        let box = Box()
        let task = URLSession.shared.dataTask(with: request) { data, response, error in
            if let error { box.result = .failure(PlanError("feed unreachable: \(error.localizedDescription)")) }
            else if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                box.result = .failure(PlanError("feed answered HTTP \(http.statusCode)"))
            } else if let data, data.count <= maxBytes { box.result = .success(data) }
            else { box.result = .failure(PlanError("feed larger than \(maxBytes / 1_000_000) MB")) }
            done.signal()
        }
        task.resume()
        if done.wait(timeout: .now() + timeout + 2) == .timedOut { task.cancel(); return .failure(PlanError("feed timed out")) }
        return box.result
    }

    public struct Result2: Sendable {
        public let updates: [PendingUpdate]
        public let unchecked: [String]
    }

    /// Checks every app's feed, 8 at a time.
    public static func check(_ apps: [SparkleApp], osVersion: String,
                             fetch: @escaping @Sendable (URL) -> Result<Data, PlanError> = { SparkleUpdates.fetch($0) }) -> Result2 {
        final class Collect: @unchecked Sendable {
            let lock = NSLock()
            var updates: [PendingUpdate] = []
            var unchecked: [String] = []
        }
        let c = Collect()
        let limit = DispatchSemaphore(value: 8)
        let group = DispatchGroup()
        for app in apps {
            limit.wait()
            group.enter()
            DispatchQueue.global().async {
                defer { limit.signal(); group.leave() }
                guard let url = URL(string: app.feed) else { c.lock.withLock { c.unchecked.append("\(app.name): feed URL unreadable") }; return }
                switch fetch(url) {
                case .failure(let e): c.lock.withLock { c.unchecked.append("\(app.name): \(e.description)") }
                case .success(let data):
                    guard let items = AppcastParser.parse(data) else {
                        c.lock.withLock { c.unchecked.append("\(app.name): feed isn't a readable appcast") }
                        return
                    }
                    guard let best = newest(items, osVersion: osVersion), SparkleVersion.compare(best.build, app.build) > 0 else { return }
                    var u = PendingUpdate(source: "apps", name: app.name, installed: app.version ?? app.build,
                                          available: best.version ?? best.build, id: app.bundleID)
                    u.feed = app.feed
                    c.lock.withLock { c.updates.append(u) }
                }
            }
        }
        group.wait()
        return Result2(updates: c.updates.sorted { $0.name < $1.name }, unchecked: c.unchecked.sorted())
    }

    public static var osVersion: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)"
    }
}
