# Writing a management adapter

A management adapter lets Farrier compare a Mac with what its management plane (JumpCloud, Jamf, Kandji, Intune,
Fleet, …) has on record. JumpCloud is the reference adapter. This guide covers how an adapter is built, the rules
it must follow, and how to test and submit one.

The rule behind all of it: **Farrier diagnoses, the management plane enforces.** An adapter reads the management
plane's record of this Mac and reports where it differs from the Mac itself. It doesn't change settings on the Mac,
and it changes nothing in the management plane without a T4 plan the user approves (see [Write-back](#write-back)).

## What an adapter provides

| Tool | CLI | What the adapter contributes |
| --- | --- | --- |
| `mgmt_status` | `farrier adapter status` | `detect()`, and a `deviceRecord` operation |
| `mgmt_compare` | `farrier adapter compare [--adapter ID]` | `compare(...)`, usually `DeviceComparison.standard` |
| `mgmt_report_plan` | `farrier plan report [--adapter ID]` | optional: `writeOperations` and `report(_:)` |

Both tools iterate over the registered adapters, so a new adapter shows up in them without changes to the tools,
the CLI or the MCP server.

## The two halves

```
 farrier / MCP client                       farrier-helper (root)
 ───────────────────                        ─────────────────────
 ManagementAdapter (FarrierCore)            PrivilegedAdapter (farrier-helper)
   detect()        no root, no network        hosts           allowed HTTPS hosts
   operations      fixed names                perform(op)     read root-only credentials,
   compare(...)    record vs local facts                      build and sign the request,
                                                              parse the reply into a DeviceRecord
        │                                            ▲
        └──── adapterRequest(adapter: id, op) ───────┘   (XPC, protocol 9)
```

1. **`ManagementAdapter`**, in `Sources/FarrierCore/Adapters/`. It runs in the CLI and the MCP server, and it is
   compiled and tested on Linux. Put everything that doesn't need root here: detection, parsing the agent's
   config, building the request (paths, headers, the string to sign), parsing the reply, and comparing.
2. **`PrivilegedAdapter`**, in `Sources/farrier-helper/AdapterRequest.swift`. It runs as root in the helper and does
   only what needs root: it reads the agent's credentials, signs the request and sends it. Keep it thin, because it
   is compiled only on macOS CI.

The client sends only an adapter id and an operation name. The helper looks both up in fixed tables, and it picks
the host, the path and the credentials itself. Nothing the client sends ends up in a URL.

## Rules

These rules come from the threat model (docs/THREAT_MODEL.md, boundary 5). A pull request that breaks one won't be
merged.

1. **Device identity, not admin keys.** Authenticate as the device, with credentials the management agent already
   has (JumpCloud signs with the agent's device key). Never ask the user for an admin API token, and never store one
   on the Mac. If a platform offers no way for a device to read its own record, it can't have an adapter yet.
2. **Fixed operations.** `operations` is a fixed set of names, such as `deviceRecord`. Each name maps to one
   request, built in code. There is no "pass-through" operation.
3. **Fixed hosts, HTTPS only.** List every host in `PrivilegedAdapter.hosts`. `get(_:)` refuses any other host and
   any URL that isn't HTTPS, and it doesn't follow redirects. If an identifier from the agent's config goes into a
   path, validate its format first: JumpCloud's `systemKey` must be 24 hex characters, so it can't add `../`.
4. **Parse, don't forward.** Return a `DeviceRecord` with the fields Farrier compares, and nothing more: no raw
   bodies, no tokens, no serial numbers or other identifiers it doesn't use. Strings are capped (JumpCloud keeps
   200 characters).
5. **Read-only first.** Adapters start with `deviceRecord`. Anything that writes to the management plane is a
   separate, T4 operation (see below).
6. **Detection is cheap.** `detect()` checks whether files exist, such as the agent's LaunchDaemon plist or its
   folder. It doesn't read root-only files, run commands, or use the network.
7. **Errors say what to do.** Say which file couldn't be read, whether the agent is enrolled, and which HTTP status
   came back (for example, "the device signature was refused" for a 401). Errors from the helper reach the user as
   they are.

## Step by step

The walkthrough uses a hypothetical adapter, `acme`. See `JumpCloud.swift` for a complete example.

### 1. The core half

`Sources/FarrierCore/Adapters/Acme.swift`:

```swift
import Foundation

public enum Acme: ManagementAdapter {
    public static let id = "acme"                 // short, lowercase, stable
    public static let displayName = "Acme MDM"
    public static let operations: Set<String> = ["deviceRecord"]
    public static let launchDaemon = "/Library/LaunchDaemons/com.acme.agent.plist"

    public static func detect() -> AdapterPresence { detect(fileExists: { FileManager.default.fileExists(atPath: $0) }) }

    /// Testable: the file check is injected.
    public static func detect(fileExists: (String) -> Bool) -> AdapterPresence {
        let installed = fileExists(launchDaemon)
        return AdapterPresence(adapter: id, installed: installed,
                               detail: installed ? nil : "the Acme agent isn't installed (no \(launchDaemon))")
    }

    /// Agent config → the device id, validated so it can't change the path.
    public static func parseConfig(_ data: Data) -> String? { … }

    /// The fixed path for each operation.
    public static func path(for op: String, deviceID: String) -> String? {
        op == "deviceRecord" ? "/v1/devices/\(deviceID)" : nil
    }

    /// The reply → the fields Farrier compares.
    public static func parseDevice(_ data: Data) -> DeviceRecord? { … }

    public static func compare(_ r: DeviceRecord, facts: [String: FactValue], hostnames: [String], now: Date) -> AdapterComparison {
        DeviceComparison.standard(r, adapter: id, name: displayName, facts: facts, hostnames: hostnames, now: now)
    }
}
```

`DeviceRecord` fields, all optional except `id`:

| Field | Meaning | Compared with |
| --- | --- | --- |
| `id` | The platform's id for this device | — |
| `displayName`, `hostname` | Names on record | `hostname`: the BSD hostname and the network name |
| `os`, `version` | OS name and version on record | `version`: `os.version` (`productVersion`) |
| `agentVersion` | The agent's version | shown as a note |
| `lastContact` | ISO 8601 time of the last check-in | stale after 24 hours (`staleAfterHours`) |
| `active` | Whether the platform considers the device active | a note when false |
| `fileVault`, `fileVaultKeyEscrowed` | FileVault on, and recovery key escrowed | `filevault.status` |

If the platform knows more that's worth checking, add those items after the standard ones in your `compare`. Name
each item's `check` the way a person would ("firewall"), and set `agree` to nil when either side is unknown. A
missing value is never a disagreement.

### 2. Register it

In `Sources/FarrierCore/Adapters/ManagementAdapter.swift`:

```swift
public static let all: [any ManagementAdapter.Type] = [JumpCloud.self, Acme.self]
```

### 3. The privileged half

In `Sources/farrier-helper/AdapterRequest.swift`, add a type and register it in `AdapterRequest.adapters`:

```swift
enum AcmeRequest: PrivilegedAdapter {
    typealias Core = Acme
    static let hosts: Set<String> = ["api.acme.example"]

    static func perform(_ op: String) throws -> DeviceRecord {
        // `op` is already known to be in Acme.operations, and the agent to be installed.
        guard let conf = FileManager.default.contents(atPath: "/opt/acme/agent.json"),
              let deviceID = Acme.parseConfig(conf),
              let path = Acme.path(for: op, deviceID: deviceID),
              let url = URL(string: "https://api.acme.example" + path) else { throw PlanError("…") }
        var req = URLRequest(url: url, timeoutInterval: 30)
        // … the device credential: a signature, or a client certificate the agent holds
        let (body, status) = try get(req)            // refuses other hosts, plain HTTP and redirects
        guard status == 200 else { throw PlanError("Acme MDM answered HTTP \(status)") }
        guard let record = Acme.parseDevice(body) else { throw PlanError("Acme MDM's reply had no device record") }
        return record
    }
}
```

```swift
static let adapters: [any PrivilegedAdapter.Type] = [JumpCloudRequest.self, AcmeRequest.self]
```

If the agent's credentials don't need root (rare), you still go through the helper, so all management-plane traffic
stays in one audited place.

### 4. Tests

Add `Tests/FarrierCoreTests/AcmeAdapterTests.swift`. Tests run on Linux with recorded data, so you need neither a
real Mac nor an account. Cover:

- config parsing, including a missing id and an id that tries to change the path (`../`)
- detection with injected `fileExists`
- the request: path per operation, an unknown operation returning nil, and the string to sign or the header, if the
  platform signs requests
- reply parsing, from a recorded reply with identifiers replaced, and an error reply
- the comparison: agree, disagree, unknown and stale
- the MCP tools, with `ctx.adapterPresences` and `ctx.adapterRecord` set (see `AdapterTests.swift`, `mcpTools()`)

`registry()` in `AdapterTests.swift` checks that ids are unique and lowercase, and that every adapter has
`deviceRecord`.

### 5. Documentation

- Add a section on your adapter below, under [Adapters](#adapters): what it reads, the host, how the device
  authenticates, and what you checked against a real account.
- `docs/TOOLS.md`: mention the adapter under the management tools.
- `docs/THREAT_MODEL.md`: if the platform's device credential works differently from JumpCloud's (a client
  certificate, a bearer token), say what an attacker who has root could do with it. They could do it anyway, but
  write it down.

### 6. Check against a real account

A maintainer can't test every platform. Your pull request should include the output of these commands on an
enrolled Mac, with identifiers redacted (`--redact` helps):

```bash
farrier adapter status
```

```bash
farrier adapter compare --adapter acme
```

## Building and running locally

```bash
swift build && swift test
```

The helper half builds only on macOS. To try the whole path, build and install Farrier.app as described in
README.md, then run `farrier helper register` and `farrier adapter status`. The helper's own output (`helperLog`)
goes to `/Library/Logs/farrier-helper.log`, not to the macOS log.

## Write-back

Write-back is optional. It records the posture result in the management plane's record of this Mac, so the
management plane's own groups and policies can act on it. For example, a dynamic group of failing Macs gets a fix
policy. Farrier still changes nothing on the Mac.

How it works:

1. `mgmt_report_plan` (`farrier plan report`) runs the posture check and makes a **T4 plan** with one
   `mgmt.report` item. The values to write are fixed in the plan as parameters: `posture` (pass or fail),
   `failCount`, `failing` (at most 40 sorted rule ids) and `checkedAt`. The approval prompt shows them.
2. `apply_plan` asks the user for Touch ID or their password. The helper verifies the approval (`applyPlan`),
   validates the parameters again (`MgmtReport.validate`), and only then calls the adapter's `report(_:)`. There is
   no XPC verb for writing: a write without a verified T4 approval has no way into the helper.
3. The adapter writes these attributes: `farrierPosture`, `farrierFailCount`, `farrierFailing` and
   `farrierCheckedAt`. It must keep every attribute whose name doesn't start with `farrier`. It must then read the
   record back and fail unless the values were stored, because a platform may accept a field it ignores.

To support it, an adapter adds the write operation to the core half:

```swift
public static let writeOperations: Set<String> = [MgmtReport.operation]
```

It also implements the write in the privileged half:

```swift
static func report(_ report: MgmtReport.Report) throws -> String {
    // read the record, replace only `report.attributes`, write, read back, compare
    // return what was written, for the journal, e.g. "farrierPosture=fail farrierFailCount=2 …"
}
```

Neither Farrier nor the adapter undoes a report. A later report overwrites it. Unknown findings don't count as
failing.

## Adapters

### JumpCloud (`jumpcloud`)

- **Detects:** `/Library/LaunchDaemons/com.jumpcloud.darwin-agent.plist` or `/opt/jc`.
- **Reads (root):**
  - `systemKey` from `/opt/jc/jcagent.conf`. It must be 24 hex characters. The EU console is used when the agent
    talks to `*.eu.jumpcloud.com`.
  - The agent key `/opt/jc/client.key`, PEM, PKCS#1 or PKCS#8.
- **Request:** `GET https://console.jumpcloud.com/api/systems/{systemKey}`, or `console.eu.jumpcloud.com`. It uses
  System Context Authorization: `Date`, plus
  `Authorization: Signature keyId="system/{systemKey}",headers="request-line date",algorithm="rsa-sha256",signature=…`,
  computed over `GET <path> HTTP/1.1\ndate: <date>`.
- **Record:** display name, hostname, OS and version, agent version, last contact, active, `fde.active` and
  `fde.keyPresent`.
- **Write-back:**
  1. `GET` the record.
  2. `PUT /api/systems/{systemKey}` with `{"attributes": [...]}`. The body holds the existing attributes, with
     Farrier's replaced. JumpCloud replaces the whole list, so the others must be sent again. The request is signed
     the same way, over `PUT <path> HTTP/1.1\ndate: <date>`.
  3. Read back the PUT reply, or failing that a fresh `GET`, to confirm the values were stored.

  If the record's attributes can't be read, nothing is written.
- **Checked:** against a JumpCloud account on macOS 27.2.1, agent 2.219.0, including write-back: System Context let
  the device write its own custom attributes, and the read-back confirmed them.
