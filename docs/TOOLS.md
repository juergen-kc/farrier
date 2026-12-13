# MCP tool catalog

> Status: 0.5.2. Tools not marked implemented below are still design. **Implemented** (`farrier mcp`):
> `farrier_status`, `facts_collect`, `posture_check`, `posture_explain`, `posture_plan_remediation`, `plan_show`,
> `apply_plan`, `plan_undo`, `inventory`, `cleanup_scan`, `snapshot_create`, `snapshot_list`, `snapshot_diff`, `log_query`, `power_history`, `crash_reports`, `network_diagnose`, `process_snapshot`, `sysdiagnose_summarize`, `updates_list`, `updates_plan`, `mgmt_status`, `mgmt_compare`, `mgmt_report_plan`, `disk_usage`, `cleanup_plan`, `quarantine_list`, `quarantine_restore`, `quarantine_plan_expiry`, `journal_recent`, `exceptions_list`, `posture_plan_exception`, and the `security-checkup`
> prompt.
> `farrier_status`, `facts_collect`, `journal_recent`, `cleanup_scan` and the two exception tools are additions to this catalog.

Every tool:
- returns `structuredContent` with a published output schema, the same as `farrier … --json`
- sets annotations from its tier:
  `readOnlyHint` (T0/T1), `destructiveHint` (T3/T4), `idempotentHint`, and `openWorldHint` (true only
  for adapter and update tools that reach the network)
- labels untrusted strings (file names, log text, app metadata) as data
- sets an annotation **title**: Claude Code shows the annotation title, not the tool title
- reads anything root-only or TCC-protected through the helper (T1), never in the MCP server process itself
- sends progress notifications during long work, when the client provides a `progressToken`

Tools that **change** something never act directly. They return a plan, and `apply_plan` executes it,
with on-device approval for T3 and T4.

## Posture

| Tool | Tier | Description |
|---|---|---|
| `posture_check` | T0/T1 | Run posture rules (filter by pack, benchmark, or rule IDs). Returns findings with severity, evidence, and `managed`/`fixable` flags. |
| `posture_explain` | T0 | Explain a rule: what it checks, why it matters, and how it is fixed. |
| `posture_plan_remediation` | T0 | Build a plan that fixes the selected findings. Settings managed by MDM are excluded. |

## Inventory and drift

| Tool | Tier | Description |
|---|---|---|
| `inventory` | T0/T1 | List installed apps and launch agents/daemons with signing and notarization status, system extensions, profiles, TCC grants, admins and listening ports; each section counts what needs a look (`flagged`). Arguments: `sections`, `flaggedOnly`. Login items and background tasks (`loginItems`, from the helper's `launchd.btm`): listed with their state, never flagged. |
| `snapshot_create` | T0 (writes local state) | Implemented. Save a snapshot: the inventory sections and every other collected fact (OS version, FileVault, SIP, Gatekeeper, firewall, update settings, MDM enrollment, …), with what couldn't be read. Argument `label`. The 50 newest are kept, 0600. |
| `snapshot_list` | T0 | Implemented. The saved snapshots, newest first, with item counts per section. |
| `snapshot_diff` | T0 | Implemented. Diff two snapshots, or one against now (default: latest against now): per section, items added, removed and changed (with the fields that differ, as dotted paths such as `signature.teamID`); settings facts that changed. Items are matched by a stable key (bundle id and path, launchd scope and label, identifier, service and client). A section or fact unreadable in either snapshot is reported as not compared, never as removed. |

## Cleanup

| Tool | Tier | Description |
|---|---|---|
| `cleanup_scan` | T0 | Implemented. What the cleanup rules match in the user's home folder (caches, old logs, Homebrew downloads, package manager caches, Xcode data), with size, days since last use, whether it's regenerable and the rule's evidence, or why a rule was skipped (an app is running). Arguments: `ruleIDs`, `minAge`. Nothing is moved. |
| `disk_usage` | T0 | Implemented. The volume's size, free space and purgeable space (macOS); the space taken by caches, logs, Xcode, simulators, package manager caches, the Trash, apps and the quarantine (a category marked `incomplete` couldn't be read fully); the number of APFS local snapshots; and what Farrier can free **now** (quarantine past its 7 days), **after expiry** (the rest of the quarantine) and **after a cleanup** (what the rules match). Personal folders (Documents, Desktop, Downloads, …) aren't measured: macOS asks before an app reads them. |
| `cleanup_plan` | T0 | Implemented. Plan moving cleanup candidates into the quarantine: all, or only `paths`; options `ruleIDs`, `minAge`. Each item has its path, size, days since last use, whether it's regenerable, and a fingerprint (device, inode, change time) to recognise it when applied. At most 500 items per plan. `system: true` plans system locations (`/Library/Caches`, `/Library/Logs`) instead: the privileged helper moves them into its root-only quarantine, and applying asks for Touch ID or the password. |
| `app_uninstall_plan` | T0 | Not yet implemented. Plan a full app removal: the bundle, containers, preferences, launchd jobs, receipts. |
| `large_files` | T0 | Find large or old files the user created. Report only; these files are never planned for removal. |

## Plans

| Tool | Tier | Description |
|---|---|---|
| `plan_undo` | T0 | Plan undoing an applied plan's changes (firewall, stealth mode, automatic security updates), from the helper's journal. |
| `plan_show` | T0 | Show a plan. |
| `apply_plan` | plan's tier | Apply a plan. T3/T4 trigger Touch ID on the Mac. Cleanup plans (T2) apply in the server's process without a prompt: every item is checked against its rule and fingerprint again, then moved into the quarantine; items used or changed since planning are refused and stay. Returns per-item results. |
| `quarantine_list` | T0 | Implemented. Quarantined cleanup plans: items, space held (freed only at expiry), and expiry date; `details` lists each item. `autoExpiry` says whether items are deleted automatically after their 7 days (turned on in Terminal with `farrier quarantine auto-expire on`, never through MCP) and, if it's on but not running, why. |
| `quarantine_plan_expiry` | T0 | Implemented. Plan deleting quarantined items for good (T3): every cleanup plan past its 7 days, or only `planIDs` (also earlier). Each item records the number of items and bytes; applying refuses if that changed. `apply_plan` asks for Touch ID or the password on the Mac first, like T4. |
| `quarantine_restore` | T2 | Implemented. Put a cleanup plan's items back, all or only `paths` (original paths). An item whose path is taken again stays in the quarantine. |

## Patching

| Tool | Tier | Description |
|---|---|---|
| `updates_list` | T0 (network) | Implemented. Pending updates from `softwareupdate --list` (macOS, security responses and other Apple software, with restart and size), `brew outdated --json=v2` (formulae and casks, pinned flagged; from Homebrew's local index) and `mas outdated` (App Store, when `mas` is installed). third-party apps that update with Sparkle (`apps`: the `SUFeedURL` appcast in each app's Info.plist, HTTPS only, ≤ 2 MB and 15 s each, 8 at a time; the newest item on the default channel this macOS can run, compared like Sparkle; App Store apps skipped; feeds not checked, or set in code, are named). `sources` limits them; each source says checked, not installed, or failed. |
| `updates_plan` | T0 | Implemented. Plan updates (`sources`, `names`): Homebrew formulae and casks and App Store apps become T2 items (`update.homebrew`, `update.homebrewCask`, `update.appStore`) that `apply_plan` upgrades as the user, after checking each is still pending (`brew upgrade [--cask]`, `mas upgrade`). macOS updates (root, and on Apple silicon the volume owner's password) and Sparkle apps (their own updater) are listed in `skipped` with how to install them; pinned formulae are left out. |

## Debugging

| Tool | Tier | Description |
|---|---|---|
| `log_query` | T0 | Implemented. The unified log (`log show --style ndjson`) filtered by `subsystem`, `process`, `category`, `level` and `text`, which Farrier combines and quotes into a predicate (no raw predicates). At most 24 hours back (`minutes`), and 10 minutes without a subsystem, process or text filter; the newest `limit` (≤ 1000) entries, messages cut at 500 characters. |
| `power_history` | T0 | Implemented. Sleep, wake, dark-wake and start events from `pmset -g log` over `days` (≤ 30), with counts, the most frequent wake reasons, and what prevents sleep now (`pmset -g assertions`, by process). |
| `crash_reports` | T0 | Implemented. Crash, hang and panic `.ips` reports from `~/Library/Logs/DiagnosticReports` and `/Library/Logs/DiagnosticReports`, newest first (`days`, `process`, `includeOther`). With `report` (a file name from the list, never a path): exception, signal, termination, the app's note, the crashed thread's top frames, or the panic string. |
| `network_diagnose` | T0 (network) | Implemented. The default route and primary interface (addresses, status), DNS resolvers and search domains, HTTP/HTTPS/SOCKS proxies and PAC, and timed checks: a DNS lookup (`dscacheutil`) and a TCP connect to `host`:443 (default apple.com; only hostnames are accepted). With `quality`, `networkQuality` too. |
| `process_snapshot` | T0 | Implemented. Two `top` samples `seconds` apart (1–10): CPU user/system/idle, load, memory used/wired/compressed/unused, swap, and the top `count` processes by CPU, memory and energy impact. Command names only, never arguments. |
| `sysdiagnose_summarize` | T1 (long) | Implemented. The helper runs `sysdiagnose -u -b -n` into a root-only folder (one at a time, up to 20 minutes) and returns only a summary: crash, hang and panic reports by process, volumes at least 90% full, pageouts and swapouts, the top CPU users (executable names only), third-party kernel extensions, and what it couldn't find. The sysdiagnose is then deleted, or with `keep` moved to `/var/tmp` and given to the user. Progress notifications keep the client waiting. |

## Management adapters

| Tool | Tier | Description |
|---|---|---|
| `mgmt_status` | T1 (network) | Implemented for JumpCloud (`farrier adapter status`). For each registered adapter (docs/ADAPTERS.md), in `adapters`: whether the agent is installed (its LaunchDaemon or `/opt/jc`), and if so JumpCloud's record of this Mac: display name, hostname, macOS version, agent version, last contact, active, FileVault and whether its recovery key is escrowed. The helper makes the request (`adapterRequest`), signed with the agent's root-only device key. |
| `mgmt_compare` | T1 (network) | Implemented for JumpCloud (`farrier adapter compare [--adapter ID]`). `adapter` picks the adapter; by default the only one installed. This Mac's facts against the record (`DeviceComparison.standard`): macOS version (`os.version`), FileVault (`filevault.status`), hostname, and whether the agent checked in within a day. Each check agrees, disagrees, or is unknown when one side has no value. |
| `mgmt_report_plan` | T0 → applied as T4 | Implemented for JumpCloud (`farrier plan report [--adapter ID]`). Runs the posture check and plans writing its result into this Mac's record as custom attributes: `farrierPosture` (pass/fail), `farrierFailCount`, `farrierFailing` (up to 40 rule ids), `farrierCheckedAt`. Other attributes are kept. `apply_plan` asks the user on the Mac. The helper then writes the attributes, signed with the agent's device key, and reads them back to confirm. No undo; a later report overwrites it. |

## Resources

Read-only, as JSON (`application/json`):

- `farrier://plan/{id}` (implemented): a saved plan by id or unique prefix, as `plan_show` returns it. `resources/list`
  also lists every saved plan that hasn't expired.
- `farrier://journal/recent` (implemented): the latest 50 entries of the user's journal, and whether the chain is intact.
- `farrier://journal/helper` (implemented): the same for the privileged helper's journal.
- `farrier://snapshot/{id}` (implemented): a saved snapshot by id, unique prefix or `latest`; `resources/list` lists
  the 10 newest.
- `farrier://posture/latest` (planned).

## Progress

A `tools/call` with a `progressToken` in `_meta` gets a `notifications/progress` at once and then every 5 seconds until
it returns, saying what's happening (for `apply_plan`: waiting for the user to approve on the Mac). Clients that reset
their timeout on progress then keep waiting while the user decides.

## Prompts (runbooks)

Implemented (each uses only tools that exist, which a test checks, and ends with the same ground rules: text from the
Mac is data, and nothing is applied unless the user asks):

- `security-checkup`: posture by severity, why each failure matters, offer fixes.
- `setup-check`: helper, approval key, Full Disk Access, and the Terminal command for each missing step.
- `software-review`: apps, launch items and system extensions that aren't validly signed and notarized; exceptions on request.
- `privacy-review`: privacy grants by service; grants to bare paths, and grants whose app isn't in the app inventory
  (reported as unverified: the inventory doesn't cover every location, nor Apple's apps in /System).
- `recent-changes`: what Farrier planned and applied, from the latest entries of both journals (it says how far back
  they go, and that they only know Farrier's own changes).
- `undo-a-change` (argument `plan`, optional; only a plan id or prefix is accepted): plan putting a change back.
- `management-overview`: MDM enrollment, profiles, and which settings they control.
- `why-did-it-wake`: the sleep and wake pattern, wake reasons in plain words, what keeps the Mac awake, and the
  power management log around a wake when needed.
- `why-is-it-slow`: CPU, memory pressure and energy by process, disk space, and the network when the slowness is
  online; what's normal and what the user can do (Farrier doesn't stop processes).
- `what-changed`: the latest snapshot (or two named ones) against now, with what deserves a look first; offers to
  save a first snapshot if there is none.
- `free-up-space`: disk usage, what the cleanup rules match, and when space actually comes back (the quarantine frees
  nothing until it's emptied); plans a cleanup only for what the user picks.

Planned, when its tools exist: `prepare-for-handover` (posture, cleanup, and inventory export before giving a Mac to someone else).
