import Foundation

/// `disks.unencryptedVolumes`: user APFS volumes that aren't encrypted, `{ internal: [..], external: [..] }`, each as
/// "Name (diskXsY)". User volumes are those without a role, and `Data` volumes other than the boot volume's (the
/// FileVault check covers that one). System volumes (Preboot, Recovery, VM, Update, the ISC container's xART and
/// Hardware) are never encrypted and are skipped, and so are disk images (simulator runtimes, cryptexes, mounted DMGs).
/// Any `diskutil` call that fails makes the fact unknown: a missing container could hide an unencrypted volume.
struct VolumeEncryptionCollector {
    static let fact = "disks.unencryptedVolumes"
    static let diskutil = "/usr/sbin/diskutil"

    /// Where a container's physical store lives.
    struct Store: Equatable {
        var isInternal: Bool
        var isDiskImage: Bool
    }

    let runner: CommandRunning

    func collect() -> (value: FactValue?, note: CollectionNote) {
        let source = "\(Self.diskutil) apfs list -plist"
        func failed(_ detail: String) -> (FactValue?, CollectionNote) {
            (nil, CollectionNote(fact: Self.fact, status: .failed, source: source, detail: detail))
        }
        guard let first = runner.run(Self.diskutil, ["apfs", "list", "-plist"], timeout: 30) else {
            return (nil, CollectionNote(fact: Self.fact, status: .unavailable, source: source, detail: "not found"))
        }
        guard !first.timedOut, first.status == 0, let list = Parsers.propertyList(Data(first.stdout.utf8))?.object else {
            return failed("cannot read the APFS containers")
        }
        guard let boot = plist(["info", "-plist", "/"])?["APFSContainerReference"]?.string else {
            return failed("cannot find the boot volume's container")
        }
        var stores: [String: Store] = [:]
        for container in list["Containers"]?.array ?? [] {
            guard let id = container.object?["DesignatedPhysicalStore"]?.string else { return failed("a container has no physical store") }
            guard let info = plist(["info", "-plist", id]) else { return failed("cannot read \(id)") }
            stores[id] = Store(isInternal: info["Internal"] == .bool(true), isDiskImage: info["BusProtocol"]?.string == "Disk Image")
        }
        guard let value = Self.unencrypted(list: list, stores: stores, bootContainer: boot) else {
            return failed("unexpected `diskutil apfs list` output")
        }
        return (value, CollectionNote(fact: Self.fact, status: .collected, source: source, detail: nil))
    }

    private func plist(_ arguments: [String]) -> [String: FactValue]? {
        guard let r = runner.run(Self.diskutil, arguments, timeout: 30), !r.timedOut, r.status == 0 else { return nil }
        return Parsers.propertyList(Data(r.stdout.utf8))?.object
    }

    /// The classification, from `diskutil apfs list -plist` and each container's store. Nil if the list isn't the
    /// expected shape or a store wasn't looked up.
    static func unencrypted(list: [String: FactValue], stores: [String: Store], bootContainer: String) -> FactValue? {
        guard let containers = list["Containers"]?.array else { return nil }
        var onInternal: [FactValue] = [], onExternal: [FactValue] = []
        for c in containers {
            guard let c = c.object, let ref = c["ContainerReference"]?.string,
                  let storeID = c["DesignatedPhysicalStore"]?.string, let store = stores[storeID] else { return nil }
            if store.isDiskImage { continue }
            for v in c["Volumes"]?.array ?? [] {
                guard let v = v.object, let id = v["DeviceIdentifier"]?.string else { return nil }
                let roles = (v["Roles"]?.array ?? []).compactMap(\.string)
                let userVolume = roles.isEmpty || (roles == ["Data"] && ref != bootContainer)
                guard userVolume else { continue }
                let encrypted = v["FileVault"] == .bool(true) || v["Encryption"] == .bool(true)
                guard !encrypted else { continue }
                let label = FactValue.string("\(v["Name"]?.string ?? "unnamed") (\(id))")
                if store.isInternal { onInternal.append(label) } else { onExternal.append(label) }
            }
        }
        return .object(["internal": .array(onInternal), "external": .array(onExternal)])
    }
}
