import Foundation
import Testing
@testable import FarrierCore

/// `sfltool dumpbtm`, cut down and anonymised from a macOS 27.2 VM; the layout (sections, indentation, bracketed
/// flags, embedded identifiers, the MDM trailer) is as the tool prints it.
@Suite("Background items (sfltool dumpbtm)")
struct BackgroundItemsTests {
    static let dump = """
    ========================
     Records for UID -2 : FFFFEEEE-DDDD-CCCC-BBBB-AAAAFFFFFFFE
    ========================

     ServiceManagement migrated: true
     LaunchServices registered: false

     Items:

     #1:
                     UUID: 00000000-0000-0000-0000-000000000001
                     Name: Example MDM Inc.
           Developer Name: Example MDM Inc.
                     Type: developer (0x20)
                    Flags: [ managed ] (0x8)
              Disposition: [disabled, allowed, not notified] (0x2)
               Identifier: Example MDM Inc.
                      URL: (null)
               Generation: 2
      Embedded Item Identifiers:
        #1: 16.com.example.mdm-agent

     #2:
                     UUID: 00000000-0000-0000-0000-000000000002
                     Name: mdm-agent
           Developer Name: Example MDM Inc.
          Team Identifier: AAAAAAAAAA
                     Type: legacy daemon (0x10010)
                    Flags: [ legacy, managed ] (0x9)
              Disposition: [enabled, allowed, notified] (0xb)
               Identifier: 16.com.example.mdm-agent
                      URL: /Library/LaunchDaemons/com.example.mdm-agent.plist
          Executable Path: /opt/example/bin/mdm-agent
               Generation: 214
                 Last Use: 2026-12-13 08:15:32-07:00
        Parent Identifier: Example MDM Inc.

     #3:
                     UUID: 00000000-0000-0000-0000-000000000003
                     Name: Farrier
           Developer Name: Example Developer
          Team Identifier: E89Q3796E9
                     Type: app (0x2)
                    Flags: [  ] (0)
              Disposition: [disabled, allowed, notified] (pending authorization) (0x1a)
               Identifier: 2.dev.farrier.app
                      URL: /Applications/Farrier.app
               Generation: 0
        Bundle Identifier: dev.farrier.app
      Embedded Item Identifiers:
        #1: 16.dev.farrier.helper

     #4:
                     UUID: 00000000-0000-0000-0000-000000000004
                     Name: farrier-helper
           Developer Name: (null)
          Team Identifier: E89Q3796E9
                     Type: daemon (0x10)
                    Flags: [  ] (0)
              Disposition: [enabled, disallowed, not notified] (0x1)
               Identifier: 16.dev.farrier.helper
                      URL: Contents/Library/LaunchDaemons/dev.farrier.helper.plist
          Executable Path: Contents/MacOS/farrier-helper
               Generation: 5
        Assoc. Bundle IDs: [ dev.farrier.app ]
        Parent Identifier: 2.dev.farrier.app


    ========================
     Records for UID 0 : FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000
    ========================

     Items:

     #1:
                     UUID: 00000000-0000-0000-0000-000000000005
                     Name: mdm-agent
           Developer Name: Example MDM Inc.
          Team Identifier: AAAAAAAAAA
                     Type: legacy daemon (0x10010)
                    Flags: [ legacy, managed ] (0x9)
              Disposition: [enabled, allowed, notified] (0xb)
               Identifier: 16.com.example.mdm-agent
                      URL: /Library/LaunchDaemons/com.example.mdm-agent.plist
          Executable Path: /opt/example/bin/mdm-agent
               Generation: 214


    ========================
     Records for UID 501 : 11111111-2222-3333-4444-555555555555
    ========================

     Items:

     #1:
                     UUID: 00000000-0000-0000-0000-000000000006
                     Name: Example Chat
           Developer Name: Example Labs
          Team Identifier: BBBBBBBBBB
                     Type: app (0x2)
                    Flags: [  ] (0)
              Disposition: [enabled, allowed, notified] (0xb)
               Identifier: 2.com.example.chat
                      URL: /Applications/Example Chat.app
               Generation: 162
        Bundle Identifier: com.example.chat

     #2:
                     UUID: 00000000-0000-0000-0000-000000000007
                     Name: Example Chat - background tasks
           Developer Name: Example Labs
                     Type: background tasks (0x2000)
                    Flags: [  ] (0x1000000000000000)
              Disposition: [enabled, allowed, notified] (0xb)
               Identifier: 8192.com.example.chat
                      URL: (null)
               Generation: 4
        Parent Identifier: 2.com.example.chat

     #3:
                     UUID: 00000000-0000-0000-0000-000000000008
                     Name: ChatDockTile.docktileplugin
           Developer Name: Example Labs
          Team Identifier: BBBBBBBBBB
                     Type: dock tile (0x80)
                    Flags: [  ] (0)
              Disposition: [enabled, allowed, notified] (0xb)
               Identifier: 128.com.example.chat.dock-tile
                      URL: Contents/PlugIns/ChatDockTile.docktileplugin
               Generation: 1
        Parent Identifier: 2.com.example.chat

     #4:
                     UUID: 00000000-0000-0000-0000-000000000009
                     Name: ExampleUpdater
           Developer Name: Example Corp
          Team Identifier: CCCCCCCCCC
                     Type: legacy agent (0x10008)
                    Flags: [ legacy ] (0x1)
              Disposition: [enabled, allowed, notified] (0xb)
               Identifier: 8.com.example.updater.wake
                      URL: /Users/501/Library/LaunchAgents/com.example.updater.wake.plist
          Executable Path: /Users/501/Library/Application Support/Example/Updater.app/Contents/MacOS/Updater
               Generation: 11
        Parent Identifier: 2.com.example.updater


    ========================
     Records for UID 502 : 66666666-7777-8888-9999-000000000000
    ========================

     Items:

     #1:
                     UUID: 00000000-0000-0000-0000-000000000010
                     Name: SomeoneElsesAgent
           Developer Name: Other
                     Type: legacy agent (0x10008)
                    Flags: [ legacy ] (0x1)
              Disposition: [enabled, allowed, notified] (0xb)
               Identifier: 8.com.other.agent
                      URL: /Users/502/Library/LaunchAgents/com.other.agent.plist
               Generation: 1


    ========================

     MDM Payload UUIDs:

       1: 00000000-0000-0000-0000-00000000000a

    """

    func items(uid: Int = 501) throws -> [[String: FactValue]] {
        try #require(BackgroundItems.parse(Self.dump, uid: uid)?.array).compactMap(\.object)
    }

    @Test func keepsBackgroundWorkFromTheSystemAndTheCaller() throws {
        let names = try items().compactMap { $0["name"]?.string }
        // Developer folders, extensions and an app that only parents other items are left out; the duplicate in
        // root's section is listed once; another user's section is dropped.
        #expect(names == ["mdm-agent", "farrier-helper", "Example Chat", "Example Chat - background tasks", "ExampleUpdater"])
    }

    @Test func aManagedLegacyDaemon() throws {
        let agent = try #require(try items().first { $0["name"] == .string("mdm-agent") })
        #expect(agent == [
            "name": .string("mdm-agent"), "developer": .string("Example MDM Inc."), "teamID": .string("AAAAAAAAAA"),
            "type": .string("legacy daemon"), "scope": .string("system"), "enabled": .bool(true), "allowed": .bool(true),
            "managed": .bool(true), "legacy": .bool(true), "identifier": .string("com.example.mdm-agent"),
            "url": .string("/Library/LaunchDaemons/com.example.mdm-agent.plist"),
            "executable": .string("/opt/example/bin/mdm-agent"), "parent": .string("Example MDM Inc."),
        ])
    }

    @Test func anEmbeddedHelperThatIsNotAllowed() throws {
        // The VM after switching to a release build: registered (enabled) but not allowed in Login Items.
        let helper = try #require(try items().first { $0["name"] == .string("farrier-helper") })
        #expect(helper["enabled"] == .bool(true))
        #expect(helper["allowed"] == .bool(false))
        #expect(helper["identifier"] == .string("dev.farrier.helper"))
        #expect(helper["parent"] == .string("dev.farrier.app"))
        // Relative to the parent app.
        #expect(helper["url"] == .string("/Applications/Farrier.app/Contents/Library/LaunchDaemons/dev.farrier.helper.plist"))
        #expect(helper["executable"] == .string("/Applications/Farrier.app/Contents/MacOS/farrier-helper"))
        #expect(helper["developer"] == nil)  // "(null)"
    }

    @Test func theCallersOwnItems() throws {
        let mine = try items().filter { $0["scope"] == .string("user") }
        #expect(mine.compactMap { $0["type"]?.string } == ["app", "background tasks", "legacy agent"])
        #expect(mine.allSatisfy { $0["managed"] == nil })
        // Another user's ID sees their own section instead, never 501's.
        let theirs = try items(uid: 502).filter { $0["scope"] == .string("user") }
        #expect(theirs.compactMap { $0["name"]?.string } == ["SomeoneElsesAgent"])
    }

    @Test func notADump() {
        #expect(BackgroundItems.parse("", uid: 501) == nil)
        #expect(BackgroundItems.parse("sfltool: Operation not permitted", uid: 501) == nil)
    }

    @Test func helpers() {
        #expect(BackgroundItems.words("[ legacy, managed ] (0x9)") == ["legacy", "managed"])
        #expect(BackgroundItems.words("[  ] (0)") == [])
        #expect(BackgroundItems.words("background tasks (0x2000)") == ["background tasks"])
        #expect(BackgroundItems.withoutTypePrefix("8192.com.example.chat") == "com.example.chat")
        #expect(BackgroundItems.withoutTypePrefix("Example MDM Inc.") == "Example MDM Inc.")
    }
}
