# Fact catalog

Facts are what collectors read from the system and what posture rules check (`collect.fact` in a rule pack).
`farrier facts` shows every fact this Mac produces, and why any are missing.

Rules of the road:
- **Parsers never guess.** An output they don't recognise makes the fact *unknown* (`unparsed` in `farrier facts`).
  It never becomes a pass or a fail. Every parser has golden tests (`Tests/FarrierCoreTests/ParserTests.swift`). When a
  macOS version changes an output, add a case.
- **Commands run without a shell**, by absolute path, with fixed arguments, `LANG=C`, and a 10 s timeout.
- **Tier T0** facts are read by the CLI itself, unprivileged. **Tier T1** facts need root or Full Disk Access and
  come from the helper's `readPrivileged` (planned).
- A missing key inside an object fact (for example a software update setting that was never changed) is reported as
  *unknown* by the posture engine, not as a failure: Apple often omits a setting and uses its default.

## T0: collected today

| Fact | Source | Values |
|---|---|---|
| `os.version` | `/usr/bin/sw_vers` | `{ productName, productVersion, buildVersion }` |
| `filevault.status` | `/usr/bin/fdesetup status` | `On`, `Off`, `Encrypting`, `Decrypting` |
| `sip.status` | `/usr/bin/csrutil status` | `enabled`, `disabled`, `custom` |
| `gatekeeper.assessments` | `/usr/sbin/spctl --status` | `enabled`, `disabled` |
| `firewall.globalState` | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | `off`, `on`, `blockAll` |
| `mdm.enrollment` | `/usr/bin/profiles status -type enrollment` | `{ dep, mdm, userApproved }` (booleans) |
| `mdm.managedPreferences` | the plists in `/Library/Managed Preferences` (computer level; per-user subfolders aren't read yet) | `{ domain: [keys] }`: every preference domain a profile sets, with its keys; `{}` when the folder doesn't exist. A domain file that can't be read makes the whole fact `failed`, never partial |
| `mdm.declarationTypes` | derived from `mdm.enrollment`: declarations (Declarative Device Management) only come from an MDM server | `[]` on a Mac that isn't MDM-enrolled; left out (`unavailable`) on an enrolled Mac, where reading them isn't supported yet, or when enrollment is unknown |
| `softwareupdate.prefs` | `/Library/Preferences/com.apple.SoftwareUpdate.plist`, overridden by `/Library/Managed Preferences/com.apple.SoftwareUpdate.plist` | `{ AutomaticCheckEnabled, AutomaticDownload, CriticalUpdateInstall, ConfigDataInstall, AutomaticallyInstallMacOSUpdates, AutomaticallyInstallAppUpdates }`; only the keys that are set |
| `softwareupdate.managedKeys` | the managed preferences above | the keys a profile sets |
| `sip.authenticatedRoot` | `/usr/bin/csrutil authenticated-root status` | `enabled`, `disabled` (the sealed system volume) |
| `accounts.rootEnabled` | `/usr/bin/dscl . -read /Users/root AuthenticationAuthority` | `true` if the root account has an authentication authority that isn't disabled; `false` without one |
| `accounts.passwordHintCount` | `/usr/bin/dscl -plist . -readall /Users RecordName hint` | how many local accounts have a password hint; the hints and names aren't kept |
| `accounts.guestHomeFolder` | whether `/Users/Guest` exists | `true`, `false`; left out (`unavailable`) when `/Users` doesn't exist |
| `accounts.openHomeFolderCount` | `/usr/bin/find /Users -mindepth 1 -maxdepth 1 -type d ! ( -perm 700 -o -perm 711 )` | how many folders in /Users other users can open, not counting Shared and Guest; the names aren't kept |
| `apps.worldWritable` | `/usr/bin/find /Applications -type d -iname *.app -prune -perm -2 -print` | paths of app bundles in /Applications anyone may write to; apps inside other apps aren't checked |
| `screenlock` | `/usr/sbin/sysadminctl -screenLock status` (the current user) | `{ enabled, delaySeconds }`; `delaySeconds` 0 for "immediate" |
| `screensaver.idleTime` | `/Library/Managed Preferences/<user>/com.apple.screensaver.plist`, then `/Library/Managed Preferences/com.apple.screensaver.plist`, then `/usr/bin/defaults -currentHost read com.apple.screensaver idleTime` (the current user) | seconds before the screen saver starts, 0 for never; left out when not set anywhere |
| `smb.guestAccess` | `/usr/sbin/sysadminctl -smbGuestAccess status` | `true` if guests may open SMB shares, also while File Sharing is off |
| `sharing.internet` | `/Library/Preferences/SystemConfiguration/com.apple.nat.plist` (`NAT.Enabled`); a managed MCX `forceInternetSharingOff` wins | `true`, `false`; no plist is `false` (never turned on), unless the folder itself is missing (`unavailable`) |
| `sharing.bluetooth` | `/usr/bin/defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled` (the current user) | `true`, `false`; a missing key is `false`, the default |
| `amfi.enabled` | `/usr/sbin/nvram boot-args` | `false` if a boot argument `amfi_get_out_of_my_way` is set to anything but 0 (or given as a bare flag), otherwise `true`; no `boot-args` variable is `true`. The boot arguments themselves aren't kept |
| `time.syncDaemon` | `/bin/launchctl print system/com.apple.timed` | `true` if the time synchronisation daemon is loaded, `false` if launchd can't find it (unloaded or disabled) |
| `power.settings` | `/usr/bin/pmset -g custom` | `{ powernap, womp }`, each `true` if on for any power source; a setting no source lists is left out |
| `disks.unencryptedVolumes` | `/usr/sbin/diskutil apfs list -plist`, `diskutil info -plist` for `/` and each container's store | `{ internal, external }`: unencrypted user APFS volumes as "Name (diskXsY)". Skips system roles, the boot Data volume (see FileVault) and disk images; unknown if any `diskutil` call fails |
| `loginwindow.prefs` | `/Library/Preferences/com.apple.loginwindow.plist`, overridden by the managed preferences | `{ autoLogin, GuestEnabled, RetriesUntilHint, SHOWFULLNAME }`; `autoLogin` says whether `autoLoginUser` is set (the name isn't kept); the others only when set |
| `firewall.stealthMode` | `/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode` | `on`, `off` |
| `network.listeningTCP` | `/usr/sbin/netstat -anp tcp`. Unprivileged this works up to macOS 26; on macOS 27 a third-party process sees only its own sockets (netstat prints nothing, reported as `unavailable`), so the helper also collects it as root and its value wins | sorted TCP ports listening on a non-loopback address, e.g. `[22, 5900]` |
| `launchd.items` | the plists in `/Library/LaunchDaemons`, `/Library/LaunchAgents` and `~/Library/LaunchAgents`, and the code signature of each job's program (Security framework, in-process) | a list of `{ label, plist, scope, program, inspected, programExists, runAtLoad, keepAlive, disabled, script, inlineCommand, signature: { valid, notarized, appleSigned, adhoc, teamID, identifier, error }, error }` |

About `launchd.items`:
- `signature.notarized` is true for notarized code **and for Apple's own code** (which isn't notarized but is trusted
  the same way). It's missing when it couldn't be determined, which makes the rule *unknown*, never a pass.
- `signature.source` says it in Gatekeeper's words: `Apple`, `Notarized Developer ID`, `Unnotarized Developer ID`,
  `Ad hoc`, `Unsigned`, `Script`, `Missing program`, `Invalid signature` (checked against `spctl --assess` on a macOS 27.2.1 VM: Parallels Guest Tools'
  `prltoolsd` is an unnotarized Developer ID binary, GoogleUpdater a notarized one).
- A job whose program no longer exists is reported with `valid: false`: a leftover that should be reviewed.
- Plists launchd can't run (no `Program`, `ProgramArguments` or `BundleProgram`, such as the empty placeholders
  GoogleUpdater leaves for Keystone) aren't jobs: they're left out and counted in the collection note.
- When the program is an interpreter (`sh`, `python3`, `osascript`, …), the script it runs is in `script` (or
  `inlineCommand: true`). The signature is the interpreter's; scripts can't be signed. A rule for scripted jobs is
  planned. A script that launchd runs directly (through its `#!` line) is reported in `script` with `valid: false`
  and the reason, so it gets reviewed.
- Not checked yet, so their items carry an `error` and make the rule unknown: programs inside an app
  (`BundleProgram`), programs in privacy-protected folders (Desktop, Documents, Downloads, …; reading them could
  prompt), and plists that can't be read. Apps' embedded jobs registered with SMAppService live in the Background
  Task Management database instead and need the helper (planned).
- Only the executable and its signature are validated strictly, not every resource of an app bundle (which takes
  seconds for large apps).

## Inventory facts (T0, collected only by `farrier inventory`)

These take longer than the posture facts, so `farrier facts` and `farrier posture` don't collect them.

| Fact | Source | Values |
|---|---|---|
| `apps.installed` | `*.app` in `/Applications`, its sub-folders (e.g. Utilities) and `~/Applications`; `Contents/Info.plist`; the bundle's code signature (Security framework, as for launch jobs) | `[{ name, bundleID, version, path, signature, error }]`, sorted by path, symlinks resolved (each app once). An app whose Info.plist can't be read is listed with `error`; one reached through a privacy-protected folder (a link into Documents, a volume) is listed unchecked, never opened. No app folder: `unavailable`; `/Applications` unlistable: `failed`; a sub-folder unlistable: named in the note |
| `system.extensions` | `/usr/bin/systemextensionsctl list` | `[{ category, teamID, bundleID, version, name, state, enabled, active }]`; the "N extension(s)" count must match the rows, or the fact is `unparsed` |
| `accounts.admins` | `/usr/bin/dscl . -read /Groups/admin GroupMembership` | sorted member names |

**Gatekeeper's second opinion.** The signature checks run offline: the `notarized` requirement only sees tickets that
are stapled or cached, and the strict static check rejects some script-based bundles. When they say "not
notarized" or "invalid", Farrier asks Gatekeeper itself (`spctl --assess --type execute -vv`), which also looks tickets
up online, and records `gatekeeperAccepted` and `gatekeeperSource` in the signature. Code Gatekeeper accepts as
"Notarized Developer ID" counts as valid and notarized (macOS runs it); if the strict static check had rejected it,
`staticValid: false` and its `error` are kept. This applies to launch jobs too. On a CI runner, this changed Microsoft
Edge from "Unnotarized" and two IDLE apps from "Unsigned" to "Notarized Developer ID", matching `spctl`.

The inventory also shows `launchd.items`, `mdm.profiles`, `tcc.grants` and `network.listeningTCP`. An app or launch job
"needs a look" (`!`, `flagged`) when its signature is invalid or missing, it isn't notarized (and isn't Apple's), or
it couldn't be checked.

## T1: via the privileged helper

Collected when `farrier` runs from `Farrier.app`, the helper is enabled (`farrier helper register`), and the
caller is in the console session. Otherwise `farrier facts` lists them as `unavailable`, with the reason.

| Fact | Source (run by the helper as root) | Values |
|---|---|---|
| `network.listeningTCP` | `/usr/sbin/netstat -anp tcp` as root (see the T0 table) | as above |
| `mdm.payloadTypes` | `/usr/bin/profiles show -output stdout-xml` | sorted, unique `PayloadType`s of the computer-level profiles; `[]` when none are installed |
| `mdm.profiles` | the same output | the computer-level profiles: `[{ identifier, displayName, organization, payloadTypes, mdmServer }]`, sorted by identifier; `mdmServer` is the host of the MDM payload's `ServerURL` (enrollment profile only). No other payload contents |
| `helper.fullDiskAccess` | opens (doesn't read) the system `TCC.db`, or `com.apple.TimeMachine.plist` if that's missing: only Full Disk Access allows it, even for root | `true` / `false`; missing (with the reason) if neither file exists or the error is unexpected |
| `launchd.systemItems` | the plists in `/Library/LaunchDaemons` and `/Library/LaunchAgents`, read as root, and each program's code signature | the same items as `launchd.items`. Not reported on its own: each system item the CLI couldn't read ("cannot read the plist", e.g. an agent's root-only plist) is replaced by the helper's reading, marked `readByHelper: true`; an unreadable plist the helper doesn't list has no program and is dropped. The `launchd.items` note says how many |
| `launchd.btm` | `/usr/bin/sfltool dumpbtm` as root (the Background Task Management database) | `[{ name, type, scope, enabled, allowed, managed?, legacy?, pendingAuthorization?, developer?, teamID?, identifier?, bundleID?, parent?, url?, executable? }]`: login items and background tasks as System Settings → General → Login Items & Extensions lists them. `scope` is `system` (the dump's sections for user IDs -2 and 0) or `user` (the caller's own section); other users' sections are dropped. Developer folders, app extensions (dock tiles, Quick Look, Spotlight) and apps that only parent other items are left out, an item listed in several sections is kept once, and a path inside the parent app is made absolute. The inventory's `loginItems` section |
| `sudo.settings` | `/usr/bin/sudo -V` as root (`/etc/sudoers` is readable by root only) | `{ timeoutMinutes, timestampType, logAllowed }`: the authentication timestamp timeout, its record type (`tty`, `ppid`, `global` or `kernel`) and whether allowed commands are logged. Only these three values leave the helper, and an unrecognised output is reported with its exit status alone |
| `system.worldWritableFolders` | `/usr/bin/find /System/Volumes/Data/System -type d -perm -2 -print` as root | `{ count, paths, unreadable }`: the world-writable folders (the first 50 paths, sorted), leaving out folders named `locks` or `downloadDir` and what's in them (MobileAsset makes those world-writable), and how many folders find couldn't read. Some asset folders are closed even to root, so `unreadable` isn't always 0 |
| `tcc.grants` | the system `TCC.db` (`/Library/Application Support/com.apple.TCC/TCC.db`), read-only with SQLite; **needs Full Disk Access** | allowed grants for Full Disk Access, Accessibility, Screen Recording, Input Monitoring, sending events, Endpoint Security and Developer Tools: `[{service, client, clientType}]` (`service` is `fullDiskAccess`, `accessibility`, `screenRecording`, `inputMonitoring`, `postEvents`, `endpointSecurity` or `developerTools`; `clientType` is `bundle` or `path`), sorted |

**Full Disk Access.** Granted to `Farrier.app`, it covers only the helper (never the terminal or AI client that runs
`farrier`). Without it, facts that need it are `unavailable` with "Farrier.app doesn't have Full Disk Access", not
empty, so rules that use them come out **unknown**. `farrier helper full-disk-access` checks the grant, opens System
Settings → Privacy & Security → Full Disk Access (from macOS 27.3 the link reportedly stops at Privacy & Security, so
the instructions say to click Full Disk Access, and to choose full access, since a folder grant doesn't cover
`TCC.db`), shows `Farrier.app` in the Finder and waits until the grant is on;
`farrier helper status` and the MCP `farrier_status` tool show it too. Per-user grants (camera, microphone, …) are
in each user's own `TCC.db` and aren't collected yet.

### Planned

| Fact | Why privileged | Used by |
|---|---|---|
| `mdm.declarationTypes` (enrolled Macs) | Declarative Device Management state needs root | managed-setting detection |
| `launchd.btm` | apps' embedded launchd jobs and login items (Background Task Management, `sfltool dumpbtm` needs root) | inventory, `posture.core.unsigned-launch-items` |

**Until `mdm.payloadTypes` and `mdm.declarationTypes` are collected** (as valid lists of strings), the posture engine
can't rule out that a configuration profile or declaration owns a setting. Profiles can be installed by hand even on a
Mac that isn't MDM-enrolled, so `mdm.payloadTypes` always needs the helper. Declarations can't: an unenrolled Mac has
none. So a finding for a rule with `managedBy` is marked `managementUnknown` and is **never `fixable`** when the
helper isn't available, or, for rules a declaration could manage (such as automatic security updates), on an
MDM-enrolled Mac. The helper checks enrollment again itself before changing such a setting.

**Managed preferences.** Any profile can set a preference domain's keys (Custom Settings, not only a setting's own
payload), and the managed value overrides the local one. Rules list the keys that matter as `managedBy: preference`;
if one is in `mdm.managedPreferences`, the finding is `managed` (for example "managed preferences
com.apple.SoftwareUpdate (CriticalUpdateInstall)"), and each fix in the catalog has the helper check the same keys
again before changing anything. A managed finding names the profile that carries its payload when `mdm.profiles` is
known. `farrier posture` starts with a one-line summary of how the Mac is managed (`management` in the JSON and in
the MCP `posture_check` result).
