import Foundation
import Testing
@testable import FarrierCore

private func xml(_ d: [String: Any]) -> String {
    String(decoding: try! PropertyListSerialization.data(fromPropertyList: d, format: .xml, options: 0), as: UTF8.self)
}

private func volume(_ id: String, _ name: String, roles: [String] = [], fileVault: Bool = false, encryption: Bool = false) -> [String: Any] {
    ["DeviceIdentifier": id, "Name": name, "Roles": roles, "FileVault": fileVault, "Encryption": encryption]
}

private func container(_ ref: String, store: String, _ volumes: [[String: Any]]) -> [String: Any] {
    ["ContainerReference": ref, "DesignatedPhysicalStore": store, "Volumes": volumes]
}

/// A Mac with FileVault off, a second internal container, a USB disk and a simulator disk image.
private let apfsList = xml(["Containers": [
    container("disk2", store: "disk1s1", [volume("disk2s1", "xART", roles: ["xART"]), volume("disk2s2", "Hardware", roles: ["Hardware"])]),
    container("disk3", store: "disk1s2", [
        volume("disk3s1", "Macintosh HD", roles: ["System"]), volume("disk3s5", "Data", roles: ["Data"]),
        volume("disk3s6", "VM", roles: ["VM"]), volume("disk3s7", "Projects"), volume("disk3s8", "Vault", fileVault: true),
    ]),
    container("disk4", store: "disk1s3", [volume("disk4s1", "Other macOS - Data", roles: ["Data"])]),
    container("disk6", store: "disk5s2", [volume("disk6s1", "Backup"), volume("disk6s2", "Locked", encryption: true)]),
    container("disk8", store: "disk7s1", [volume("disk8s1", "iOS 27.0 Simulator")]),
]])

private func info(isInternal: Bool, bus: String) -> CommandResult {
    CommandResult(status: 0, stdout: xml(["Internal": isInternal, "BusProtocol": bus]))
}

private let runs: [String: CommandResult] = [
    "/usr/sbin/diskutil apfs list -plist": CommandResult(status: 0, stdout: apfsList),
    "/usr/sbin/diskutil info -plist /": CommandResult(status: 0, stdout: xml(["APFSContainerReference": "disk3"])),
    "/usr/sbin/diskutil info -plist disk1s1": info(isInternal: true, bus: "Apple Fabric"),
    "/usr/sbin/diskutil info -plist disk1s2": info(isInternal: true, bus: "Apple Fabric"),
    "/usr/sbin/diskutil info -plist disk1s3": info(isInternal: true, bus: "Apple Fabric"),
    "/usr/sbin/diskutil info -plist disk5s2": info(isInternal: false, bus: "USB"),
    "/usr/sbin/diskutil info -plist disk7s1": info(isInternal: false, bus: "Disk Image"),
]

@Suite("Volume encryption")
struct VolumeEncryptionTests {
    @Test func onlyUnencryptedUserVolumesAreListed() {
        let r = VolumeEncryptionCollector(runner: RecordedRunner(runs)).collect()
        // System roles, the boot Data volume, encrypted volumes and the disk image are left out.
        #expect(r.value == .object([
            "internal": .array([.string("Projects (disk3s7)"), .string("Other macOS - Data (disk4s1)")]),
            "external": .array([.string("Backup (disk6s1)")]),
        ]))
        #expect(r.note.status == .collected)
    }

    @Test func anyFailedLookupIsUnknown() {
        var missingStore = runs
        missingStore["/usr/sbin/diskutil info -plist disk5s2"] = CommandResult(status: 1, stdout: "", stderr: "Could not find disk")
        #expect(VolumeEncryptionCollector(runner: RecordedRunner(missingStore)).collect().value == nil)
        var noBoot = runs
        noBoot.removeValue(forKey: "/usr/sbin/diskutil info -plist /")
        #expect(VolumeEncryptionCollector(runner: RecordedRunner(noBoot)).collect().value == nil)
        let none = VolumeEncryptionCollector(runner: RecordedRunner([:])).collect()
        #expect(none.value == nil && none.note.status == .unavailable)
    }
}
