import Foundation

/// `launchd.btm`: login items and background tasks, from the Background Task Management database
/// (`sfltool dumpbtm`, which only root may run, so the helper reads it: THREAT_MODEL.md, T-2). This is the list
/// System Settings → General → Login Items & Extensions shows, including the apps' embedded launchd jobs
/// (SMAppService) that `launchd.items` can't see.
///
/// The dump has one section per user ID: `-2` holds the system-wide items, `0` is root's own, and each other user
/// has a section. Only the system-wide sections and the calling user's are kept: other users' items name their home
/// folders. Only derived fields leave the parser; UUIDs, generations and last-use times are dropped.
public enum BackgroundItems {
    public static let fact = "launchd.btm"

    /// Item types that aren't background work: the developer folders the Login Items list groups items by, and
    /// app extensions (dock tiles, Quick Look, Spotlight) that the database also tracks.
    static let skippedTypes: Set<String> = ["developer", "dock tile", "quicklook", "spotlight"]

    /// `[{ name, type, scope, enabled, allowed, … }]`, or nil if the text isn't a dump (no section header).
    /// `uid`: the calling user's; their section is kept as scope `user`, others' are dropped.
    public static func parse(_ text: String, uid: Int) -> FactValue? {
        var sections: [(uid: Int, items: [[String: String]])] = []
        var current: [String: String]?
        func finishItem() {
            if let item = current, !sections.isEmpty { sections[sections.count - 1].items.append(item) }
            current = nil
        }
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Records for UID ") {
                finishItem()
                let rest = line.dropFirst("Records for UID ".count)
                guard let id = Int(rest.prefix { $0 == "-" || $0.isNumber }) else { return nil }
                sections.append((id, []))
            } else if line.hasPrefix("MDM Payload UUIDs") {
                finishItem()
                break
            } else if line.hasPrefix("#"), line.hasSuffix(":"), raw.hasPrefix(" #") {
                // " #3:" starts an item; "    #1: 16.x" under "Embedded Item Identifiers" is part of the item.
                finishItem()
                current = [:]
            } else if current != nil, let colon = line.firstIndex(of: ":") {
                let key = String(line[..<colon])
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if current?[key] == nil { current?[key] = value }
            }
        }
        finishItem()
        guard !sections.isEmpty else { return nil }

        var out: [FactValue] = []
        var seen = Set<String>()
        for section in sections {
            let scope: String
            switch section.uid {
            case -2, 0: scope = "system"
            case uid: scope = "user"
            default: continue
            }
            // Relative URLs (an embedded job's plist) are inside the parent app.
            var urlByIdentifier: [String: String] = [:]
            for item in section.items {
                if let id = item["Identifier"], let url = present(item["URL"]), url.hasPrefix("/") { urlByIdentifier[id] = url }
            }
            for item in section.items {
                guard let o = Self.item(item, scope: scope, parentURL: item["Parent Identifier"].flatMap { urlByIdentifier[$0] })
                else { continue }
                // The same item is often listed in several sections; keep it once unless its state differs.
                let key = ["identifier", "url", "type", "enabled", "allowed"].map { o[$0]?.description ?? "" }.joined(separator: "|")
                if seen.insert(key).inserted { out.append(.object(o)) }
            }
        }
        return .array(out)
    }

    static func item(_ fields: [String: String], scope: String, parentURL: String?) -> [String: FactValue]? {
        let type = words(fields["Type"]).first ?? ""
        guard !type.isEmpty, !skippedTypes.contains(type) else { return nil }
        let disposition = words(fields["Disposition"])
        let flags = words(fields["Flags"])
        // An app item is the app itself: listed because it opens at login (enabled), or only as the parent of its
        // background jobs, which are listed on their own.
        if type == "app", !disposition.contains("enabled") { return nil }

        var o: [String: FactValue] = ["type": .string(type), "scope": .string(scope)]
        o["enabled"] = .bool(disposition.contains("enabled"))
        o["allowed"] = .bool(disposition.contains("allowed"))
        if flags.contains("managed") { o["managed"] = .bool(true) }
        if flags.contains("legacy") { o["legacy"] = .bool(true) }
        if fields["Disposition"]?.contains("(pending authorization)") == true { o["pendingAuthorization"] = .bool(true) }
        if let v = present(fields["Name"]) { o["name"] = .string(v) }
        if let v = present(fields["Developer Name"]) { o["developer"] = .string(v) }
        if let v = present(fields["Team Identifier"]) { o["teamID"] = .string(v) }
        if let v = present(fields["Identifier"]) { o["identifier"] = .string(withoutTypePrefix(v)) }
        if let v = present(fields["Bundle Identifier"]) { o["bundleID"] = .string(v) }
        if let v = present(fields["Parent Identifier"]) { o["parent"] = .string(withoutTypePrefix(v)) }
        if let v = present(fields["URL"]) {
            o["url"] = .string(v.hasPrefix("/") || parentURL == nil ? v : parentURL! + "/" + v)
        }
        if let v = present(fields["Executable Path"]) {
            o["executable"] = .string(v.hasPrefix("/") || parentURL == nil ? v : parentURL! + "/" + v)
        }
        return o
    }

    /// The words of `name (0x10)` or `[ legacy, managed ] (0x9)`: `["name"]`, `["legacy", "managed"]`.
    static func words(_ value: String?) -> [String] {
        guard let value else { return [] }
        if value.hasPrefix("["), let close = value.firstIndex(of: "]") {
            return value[value.index(after: value.startIndex)..<close]
                .split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        }
        let name = value.components(separatedBy: " (0x").first ?? value
        return [name.trimmingCharacters(in: .whitespaces)]
    }

    /// `16.dev.farrier.helper` → `dev.farrier.helper`: the number is the item's type.
    static func withoutTypePrefix(_ identifier: String) -> String {
        guard let dot = identifier.firstIndex(of: "."), identifier[..<dot].allSatisfy(\.isNumber), dot > identifier.startIndex
        else { return identifier }
        return String(identifier[identifier.index(after: dot)...])
    }

    static func present(_ value: String?) -> String? {
        guard let value, !value.isEmpty, value != "(null)" else { return nil }
        return value
    }
}
