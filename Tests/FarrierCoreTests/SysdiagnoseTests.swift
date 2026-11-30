import Foundation
import MCP
import Testing
@testable import FarrierCore
@testable import FarrierMCP

private func write(_ path: String, _ text: String) {
    try! FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
    FileManager.default.createFile(atPath: path, contents: Data(text.utf8))
}

private func ips(_ header: [String: Any]) -> String {
    String(decoding: try! JSONSerialization.data(withJSONObject: header), as: UTF8.self) + "\n{}"
}

@Suite("Sysdiagnose summary")
struct SysdiagnoseTests {
    @Test func parsers() {
        let df = """
        Filesystem       Size   Used  Avail Capacity iused ifree %iused  Mounted on
        /dev/disk3s1s1  228Gi   10Gi   20Gi    34%  404k  209M    0%   /
        /dev/disk3s5    228Gi  200Gi   20Gi    91%  2.1M  209M    1%   /System/Volumes/Data
        /dev/disk3s6    228Gi   20Gi   20Gi    95%     3  209M    0%   /System/Volumes/VM
        /dev/disk5s1     30Gi   29Gi  0.5Gi    98%     1     0  100%   /Volumes/My Backup
        devfs           227Ki  227Ki    0Bi   100%   786     0  100%   /dev
        map auto_home     0Bi    0Bi    0Bi   100%     0     0     -   /System/Volumes/Data/home
        /dev/disk7s1     16Gi   15Gi  0.3Gi    98%   500   10k    5%   /private/var/run/com.apple.security.cryptexd/mnt/com.apple.iPhoneOS.SimulatorRuntime-v24
        """
        #expect(SysdiagnoseSummarizer.fullVolumes(df) == [.init(mount: "/System/Volumes/Data", capacityPercent: 91),
                                                          .init(mount: "/Volumes/My Backup", capacityPercent: 98)])
        let vm = SysdiagnoseSummarizer.vmStat("Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPageouts:   1234.\nSwapouts:     56.\n")
        #expect(vm.pageouts == 1234 && vm.swapouts == 56)
        let ps = """
        USER   PID  PPID %CPU %MEM      VSZ    RSS   TT  STAT STARTED      TIME COMMAND
        root     1     0  0.3  0.1 410000  12000   ??  Ss   Mon09AM   1:00.00 /sbin/launchd
        me     500     1 88.0  2.0 410000 120000   ??  R    Mon09AM  10:00.00 /Applications/Big App.app/Contents/MacOS/Big --token=SECRET
        me     501     1 12.5  1.0 410000  50000   ??  S    Mon09AM   1:00.00 /usr/bin/python3 /Users/me/private_script.py
        """
        let exists: (String) -> Bool = { ["/Applications/Big App.app/Contents/MacOS/Big", "/usr/bin/python3", "/sbin/launchd",
                                          "/Library/Developer/CoreSimulator/Volumes/iOS 18.0/usr/libexec/backboardd"].contains($0) }
        let top = SysdiagnoseSummarizer.topCPU(ps, count: 2, exists: exists)
        #expect(top.map(\.command) == ["Big", "python3"] && top[0].cpu == 88)
        // A path with spaces: the existing executable, not the first word ("iOS").
        let sim = SysdiagnoseSummarizer.topCPU(
            "USER PID %CPU COMMAND\nme 9 40.0 /Library/Developer/CoreSimulator/Volumes/iOS 18.0/usr/libexec/backboardd -arg\n", exists: exists)
        #expect(sim.map(\.command) == ["backboardd"])
        // Unknown on this Mac: the first word's name, still never arguments.
        #expect(SysdiagnoseSummarizer.topCPU("USER PID %CPU COMMAND\nme 9 1.0 /gone/tool --secret\n", exists: { _ in false }).map(\.command) == ["tool"])
        #expect(!top.contains { $0.command.contains("SECRET") || $0.command.contains("private") })   // never arguments
        let kexts = """
        Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
            1  150 0                  0          0          com.apple.kpi.bsd (24.0.0) 1234 <>
           70    0 0xffffff7f8c000000 0x10000    0x10000    com.vendor.driver.usb (1.2.3) ABCD <5 4 3>
           71    0 0xffffff7f8d000000 0x10000    0x10000    org.virtualbox.kext.VBoxDrv (7.0) EFGH <5>
        """
        #expect(SysdiagnoseSummarizer.thirdPartyKexts(kexts) == ["com.vendor.driver.usb", "org.virtualbox.kext.VBoxDrv"])
    }

    @Test func aFolderIsSummarised() {
        let home = FakeHome()
        let root = "\(home.root)/sysdiagnose_2026"
        write("\(root)/df.txt", "Filesystem Size Used Avail Capacity iused ifree %iused Mounted on\n/dev/a 1Gi 1Gi 0Gi 99% 1 1 50% /\n")
        write("\(root)/vm_stat.txt", "Pageouts: 7.\nSwapouts: 0.\n")
        write("\(root)/ps.txt", "USER PID %CPU COMMAND\nme 9 50.0 /usr/bin/yes\n")
        write("\(root)/crashes_and_spins/Editor-1.ips", ips(["app_name": "Editor", "bug_type": "309"]))
        write("\(root)/crashes_and_spins/Editor-2.ips", ips(["app_name": "Editor", "bug_type": "309"]))
        write("\(root)/crashes_and_spins/Mail_2026.spin", "not json")
        write("\(root)/sample-89745-highcpu.txt", "Analysis of sampling mds_stores (pid 89745) every 1 millisecond\nProcess:         mds_stores [89745]\nPath: /System/…\n")
        let s = SysdiagnoseSummarizer.summarize(root, seconds: 200)
        #expect(s.files == 7 && s.bytes > 0 && s.seconds == 200)
        #expect(s.reports.first == .init(process: "Editor", kind: "crash", count: 2))
        #expect(s.reports.contains(.init(process: "Mail", kind: "hang", count: 1)))
        #expect(s.fullVolumes == [.init(mount: "/", capacityPercent: 99)] && s.pageouts == 7 && s.swapouts == 0)
        #expect(s.highCPUSampled == ["mds_stores"])
        #expect(s.notes == ["no kernel extension list"])
        #expect(SysdiagnoseSummarizer.arguments(dir: "/d", name: "n") == ["-u", "-b", "-n", "-f", "/d", "-A", "n"])
    }

    @Test func mcpTool() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("farrier-ctx-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        var ctx = FarrierContext(
            collectFacts: { CollectionResult(facts: [:], notes: []) }, rulePaths: [],
            plans: PlanStore(directory: dir.appendingPathComponent("plans")),
            journal: Journal(url: dir.appendingPathComponent("j.jsonl")),
            host: { "H" }, applyThroughHelper: { _ in throw OperationError("none") }, actor: "mcp:test")
        var asked: [Bool] = []
        ctx.runSysdiagnose = { keep in
            asked.append(keep)
            return SysdiagnoseSummary(seconds: 1, files: 1, bytes: 1, reports: [], fullVolumes: [], pageouts: nil, swapouts: nil,
                                      topCPU: [], thirdPartyKexts: [], keptAt: keep ? "/private/var/tmp/x" : nil, notes: [])
        }
        let r = try ToolCatalog.call("sysdiagnose_summarize", arguments: ["keep": .bool(true)], context: ctx)
        #expect(r.isError != true && asked == [true])
        #expect(r.structuredContent?.objectValue?["keptAt"]?.stringValue == "/private/var/tmp/x")
        ctx.runSysdiagnose = { _ in throw OperationError("the helper isn't running") }
        #expect(try ToolCatalog.call("sysdiagnose_summarize", arguments: [:], context: ctx).isError == true)
    }
}
