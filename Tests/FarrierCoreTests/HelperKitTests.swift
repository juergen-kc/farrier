import Foundation
import Testing
@testable import FarrierCore
@testable import FarrierHelperKit

@Suite("Helper kit")
struct HelperKitTests {
    @Test func codeRequirementPinsIdentifierAndTeam() {
        let r = codeRequirement(identifier: HelperConstants.helperIdentifier, teamID: "E89Q3796E9")
        #expect(r == #"anchor apple generic and identifier "dev.farrier.helper" and certificate leaf[subject.OU] = "E89Q3796E9""#)
    }

    @Test func machServiceMatchesTheLaunchDaemonPlist() throws {
        // The helper listens on this name and the client connects to it; the plist must declare the same.
        let plist = try String(contentsOf: repoRoot.appendingPathComponent("Packaging/dev.farrier.helper.plist"), encoding: .utf8)
        #expect(plist.contains("<string>\(HelperConstants.machService)</string>"))
        #expect(plist.contains("<key>\(HelperConstants.machService)</key>"))
        #expect(plist.contains("<string>\(HelperConstants.appIdentifier)</string>"))
        #expect(plist.contains("Contents/MacOS/farrier-helper"))
    }

    @Test func handshakeCoversTheProtocol() {
        // A protocol change must restart a running helper even when the version string doesn't change.
        #expect(HelperConstants.handshakeVersion == "\(FarrierVersion.string)+p\(HelperConstants.protocolVersion)")
        #expect(HelperConstants.handshakeVersion != FarrierVersion.string)
    }

    @Test func privilegedFactsAreAnAllowlist() {
        #expect(PrivilegedFact(rawValue: "mdm.payloadTypes") == .mdmPayloadTypes)
        #expect(PrivilegedFact(rawValue: "network.listeningTCP") == .listeningTCP)
        #expect(PrivilegedFact(rawValue: "helper.fullDiskAccess") == .fullDiskAccess)
        #expect(PrivilegedFact(rawValue: "mdm.profiles") == .mdmProfiles)
        #expect(PrivilegedFact(rawValue: "tcc.grants") == .tccGrants)
        #expect(PrivilegedFact(rawValue: "sudo.settings") == .sudoSettings)
        #expect(PrivilegedFact(rawValue: "system.worldWritableFolders") == .systemWorldWritable)
        #expect(PrivilegedFact(rawValue: "launchd.btm") == .backgroundItems)
        #expect(PrivilegedFact.backgroundItems.rawValue == BackgroundItems.fact)
        #expect(PrivilegedFact(rawValue: "/etc/master.passwd") == nil)
        #expect(PrivilegedFact(rawValue: "../mdm.payloadTypes") == nil)
    }

    @Test func wireRoundTrip() throws {
        let reply = PrivilegedReply(fact: "mdm.payloadTypes", value: .array([.string("com.apple.security.firewall")]), error: nil)
        let back = try #require(HelperWire.decode(PrivilegedReply.self, HelperWire.encode(reply)))
        #expect(back.fact == reply.fact)
        #expect(back.value == reply.value)
        #expect(HelperWire.decode(HelperInfo.self, Data("not json".utf8)) == nil)
    }

    @Test func onlyPrivacyDataNeedsFullDiskAccess() {
        #expect(PrivilegedFact.allCases.filter(\.needsFullDiskAccess) == [.tccGrants])
    }

    @Test func olderRepliesWithoutTheFullDiskAccessFieldStillDecode() throws {
        let old = Data(#"{"fact":"tcc.grants","error":"boom"}"#.utf8)
        let reply = try #require(HelperWire.decode(PrivilegedReply.self, old))
        #expect(reply.needsFullDiskAccess == nil)
        let missing = PrivilegedReply(fact: "tcc.grants", value: nil, error: FullDiskAccess.missingHint, needsFullDiskAccess: true)
        #expect(HelperWire.decode(PrivilegedReply.self, HelperWire.encode(missing))?.needsFullDiskAccess == true)
    }
}

/// `launchctl print system/dev.farrier.helper`, trimmed, as seen on the macOS 27.2.1 VM.
@Suite("Helper kit: launchd's view of the helper")
struct HelperJobStateTests {
    static let refused = """
    system/dev.farrier.helper = {
    \tactive count = 0
    \tpath = (submitted by smd.98)
    \tstate = spawn scheduled
    \tprogram identifier = Contents/MacOS/farrier-helper (mode: 2)
    \tstderr path = /Library/Logs/farrier-helper.log
    \truns = 42
    \tlast exit code = 78: EX_CONFIG
    \tendpoints = {
    \t\t"dev.farrier.helper" = {
    \t\t\tstate = active
    \t\t}
    \t}
    \tjetsamproperties category = daemon
    \tjob state = spawn failed
    \tproperties = partial import | resolve program | needs LWCR update | has LWCR
    }
    """

    static let fresh = """
    system/dev.farrier.helper = {
    \tstate = not running
    \truns = 0
    \tlast exit code = (never exited)
    \tjetsamproperties category = daemon
    \tjob state = uninitialized
    \tproperties = partial import | resolve program | has LWCR
    }
    """

    @Test func launchRefusedAfterASignatureSwitch() throws {
        let s = try #require(HelperJobState.parse(Self.refused))
        #expect(s == HelperJobState(jobState: "spawn failed", lastExitCode: 78, runs: 42, needsConstraintUpdate: true))
        #expect(s.launchRefused)
        let d = try #require(s.diagnosis)
        #expect(d.contains("exit 78, its launch constraint is out of date, 42 tries"))
        #expect(d.contains("farrier helper unregister"))
        #expect(d.contains("Allow in the Background"))
    }

    @Test func aFreshOrHealthyJobHasNoDiagnosis() throws {
        let fresh = try #require(HelperJobState.parse(Self.fresh))
        #expect(fresh == HelperJobState(jobState: "uninitialized", lastExitCode: nil, runs: 0, needsConstraintUpdate: false))
        #expect(fresh.diagnosis == nil)
        // The helper's own failure (exit 1) isn't launchd refusing it: the general hint stays.
        let crashed = try #require(HelperJobState.parse("\truns = 3\n\tlast exit code = 1\n\tjob state = exited\n"))
        #expect(!crashed.launchRefused)
    }

    @Test func otherOutputIsNotAJob() {
        #expect(HelperJobState.parse("Bad request.\nCould not find service \"dev.farrier.helper\" in domain for system") == nil)
        #expect(HelperJobState.parse("") == nil)
    }
}
