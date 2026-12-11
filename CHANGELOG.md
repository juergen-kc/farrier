# Changelog

Farrier follows [semantic versioning](https://semver.org). Until 1.0, a minor version can change commands, tool
schemas and file formats. Each section below is the text of its GitHub release.

## Unreleased

- Helper: when the helper doesn't answer, `farrier helper status` (and `farrier_status`) asks launchd why, without
  root. If launchd refuses to start it (exit 78, as after switching between a development build and a release, or
  when Farrier isn't allowed in the background), it says so and gives the fix: unregister and register the helper,
  and turn Farrier on under Login Items. Otherwise the general hint stays. When `farrier helper register` is refused
  ("Operation not permitted") because Farrier is turned off under Login Items, it says so and opens that pane.

- Inventory: login items and background tasks, as System Settings → General → Login Items & Extensions lists
  them, including apps' embedded jobs that the launch-item scan can't see. New helper fact `launchd.btm`, read with
  `sfltool dumpbtm` as root: the system-wide items and the caller's own (never other users'), each with its name,
  type, developer and team ID, whether it's on, allowed and managed by MDM, and its paths.

- Full Disk Access: `farrier helper full-disk-access` gives instructions that also work on macOS 27.3, where the
  System Settings link reportedly stops at Privacy & Security and dragging an app into the list no longer works. It
  says to click Full Disk Access, add Farrier with +, and choose full access rather than chosen folders, since a
  folder grant doesn't count. README, the `setup-check` runbook and the docs follow.

## 0.5.2

- Upgrading: `farrier posture` can report a new failure on a Mac that passed before: the sudo timeout check fails
  unless sudo asks for the password every time. Its guidance says how to set it. The sudo and system folder checks
  need the helper; without it they're unknown.
- Posture: six new checks from mSCP's CIS Level 1 rules, so `posture.core` has 45 (42 mapped to mSCP): the time
  synchronisation daemon `timed` is loaded (CIS 2.3.2.2); sudo asks for the password every time (5.4), again in each
  terminal (5.5), and logs the commands it allows (5.11); no folder in /System on the data volume is world-writable
  (5.1.6); and Apple Mobile File Integrity isn't turned off with a boot argument (5.1.3).
- Facts: `time.syncDaemon` and `amfi.enabled`, read without root. `sudo.settings`, read by the helper with `sudo -V`
  as root: the timeout, the timestamp type and whether allowed commands are logged, and nothing else from sudoers.
  `system.worldWritableFolders`, found by the helper as root.

## 0.5.1

- Upgrading: `farrier posture` can report new failures on a Mac that passed before, most often the home folder
  check (a home folder at mode 750 fails) and the screen saver check (Never fails). Each check's guidance says how to
  fix the setting.
- Posture: five new checks from mSCP's CIS Level 1 rules, so `posture.core` has 39 (36 mapped to mSCP): extra APFS
  volumes on internal disks (CIS 5.3.1) and APFS volumes on external disks (5.3.2) are encrypted; home folders are
  private to their owner, mode 700 or 711 (5.1.1); the screen saver starts within 15 minutes, not Never (2.11.1); and
  no app in /Applications is world-writable (5.1.5).
- Facts: `disks.unencryptedVolumes` lists unencrypted user volumes, leaving out system volumes, the startup volume
  (the FileVault check covers it) and disk images such as Xcode simulator runtimes. `accounts.openHomeFolderCount`
  counts the home folders others can open, without their names. `screensaver.idleTime` is the current user's screen
  saver delay, or a profile's. `apps.worldWritable` lists the app bundles anyone may write to.

## 0.5.0

- Upgrading: `farrier posture` can report new failures on a Mac that passed before, most often Power Nap, which
  is on by default on many Macs. Each new check's guidance says how to turn the setting off.
- Posture: nine new checks from mSCP's CIS Level 1 rules, so `posture.core` has 34 (31 mapped to mSCP):
  no web server on port 80 (CIS 4.2), the NFS server off (4.3), no user account with a password hint (2.12.1),
  no leftover `/Users/Guest` folder (5.9), SMB guest access off (2.13.2), Internet Sharing (2.3.3.7) and
  Bluetooth Sharing (2.3.3.10) off, and Power Nap (2.10.2) and Wake for network access (2.10.3) off. Six new facts:
  `accounts.passwordHintCount` (only the number of accounts with a hint, never the hint), `accounts.guestHomeFolder`,
  `smb.guestAccess`, `sharing.internet`, `sharing.bluetooth` and `power.settings`.
- Docs: `docs/MSCP_COMPARISON.md` compares each posture check with its mSCP rule.

## 0.4.6

- MCP: tools reject arguments they don't know instead of ignoring them, so a misspelt option (`flagedOnly`) is an
  error that names the accepted ones rather than a run with the default. Every tool schema already said
  `additionalProperties: false`; now the server enforces it.

## 0.4.5

- Posture and inventory: launch daemons and agents whose plist only root can read (the JumpCloud agent installs six)
  are now read by the privileged helper, so they're checked instead of keeping both launch-item checks at "unknown".
  The helper returns the same parsed fields as before, never the plist itself.
- Launch items whose program is a relative path (`bin/agent`) are resolved in the job's `WorkingDirectory`, as launchd
  does, instead of being reported as not found. A `WorkingDirectory` in a privacy-protected folder is never looked
  into.

## 0.4.4

- Homebrew cask: the note shown after installing says `farrier helper register` and `farrier setup` are for the first
  install only. Homebrew shows it after every upgrade too, and upgrades keep both.
- `farrier helper status` also shows the approval key (ready and how old, or what to do), not only with `--json`.
- Posture: benchmark mappings verified against mSCP (macOS 26, `tahoe` branch). 22 checks map to an mSCP rule, now
  with the CIS benchmark section and NIST 800-53r5 controls that mSCP cites. New: security updates (CIS 1.5) and App
  Store updates (CIS 1.4). Removed: the automatic update check's mSCP rule, which mSCP dropped for macOS 26.
  `scripts/check-mappings.py` re-checks the mappings against an mSCP checkout.

## 0.4.3

- Posture: checks of settings macOS leaves unset by default now use Apple's documented default instead of reporting
  "status unknown": checking for, downloading and installing security updates (default on), and password hints
  (default off). A failure says when the default was assumed. Rules declare this with `default:` in `expect`
  (docs/RULE_PACKS.md). Automatic installation of macOS and App Store updates stays unknown when unset: Setup
  Assistant asks about it, so its documented default isn't a safe guess.
  If the local update settings can't be read and a profile sets only some of them, the check is unknown rather than
  assuming defaults for the rest.
- Posture: a launch item that couldn't be inspected is named by its file and says why (for example "cannot read the
  plist"), instead of "item 0: inspected: value is not set".

## 0.4.2

- `brew upgrade` works: the cask's uninstall step ran Farrier's full uninstall script, which deleted the app before
  Homebrew could move it ("It seems the App source … is not there") and also removed the helper's registration and
  the approval key. Under Homebrew the script now does nothing on an upgrade or reinstall, and on `brew uninstall`
  removes only the helper registration and the approval key, leaving the app to Homebrew.
  **Upgrading from 0.4.0 or 0.4.1** still runs the old uninstall step once, so do it this way:
  `brew uninstall --cask --force juergen-kc/farrier/farrier && brew install --cask juergen-kc/farrier/farrier`,
  then `farrier helper register` and `farrier setup`.

## 0.4.1

Fixes found while installing 0.4.0.

- `farrier setup` and other commands no longer wait forever when macOS hasn't approved the helper yet (for example
  right after installing or updating Farrier). The handshake with the helper gives up after 15 seconds, and the
  message says to turn Farrier off and on in System Settings → General → Login Items. Collecting facts stops after
  that first failed handshake instead of trying again for each fact.
- The unsigned-launch-items check no longer points to `app_uninstall_plan`, a tool that doesn't exist yet.
- Homebrew cask: passes `brew style` again (install steps instead of Ruby `preflight`/`postflight`), and no longer
  shows a harmless `launchctl` error on a first install.

## 0.4.0

The first public release. Farrier is a CLI and an MCP server for keeping a Mac sound: posture, hygiene, patching and
debugging. Every change goes through **plan → approve → apply**. Changes to the system need your approval on the Mac
(Touch ID or your password), and are recorded in a hash-chained journal.

### Posture
- `farrier posture` / `posture_check`: 25 checks, including FileVault, SIP, the sealed system volume, Gatekeeper, the
  firewall, update settings, sharing services (screen sharing, remote login and management, file and printer sharing,
  AirPlay receiver), the root, guest and automatic-login accounts, the screen lock, and launch items with their
  signature and notarization. Each check carries a provisional mSCP / CIS mapping that hasn't been verified yet.
  Settings an MDM profile manages are reported, never changed.
- Fixes for the application firewall and its stealth mode, Gatekeeper, and automatic security updates
  (`farrier plan posture`). All except Gatekeeper can be undone (`farrier undo`).
- Exceptions for a vendor's validly signed items (`farrier exceptions`).

### Inventory and drift
- `farrier inventory`: apps, launch jobs, system extensions, profiles, privacy grants, admins and listening ports.
- `farrier snapshot create|list|diff|delete`: save a baseline and see what changed since.

### Cleanup
- `farrier cleanup scan` and `farrier disk-usage`: user caches and logs, Homebrew downloads, Xcode DerivedData, old
  archives, device support and unavailable simulators, and npm, Cargo and Gradle caches, from reviewable YAML rule
  packs.
- `farrier plan cleanup`: moves items into a quarantine on the same volume, where they can be restored for 7 days
  (`farrier restore`). `farrier plan expire` deletes them for good (T3), and `farrier quarantine auto-expire` can do
  that daily, under an approval you give once.
- System locations (`/Library/Caches`, `/Library/Logs`), handled by the privileged helper.

### Debugging
- `farrier debug logs|power|crashes|processes|network|sysdiagnose`: the unified log with filters, sleep and wake
  history, crash, hang and panic reports, CPU and memory use, network checks, and a sysdiagnose summary.

### Updates
- `farrier updates`: macOS, Homebrew, the App Store, and apps that update with Sparkle.
- `farrier plan updates`: installs Homebrew and App Store updates. For macOS and Sparkle apps it explains how to
  update instead.

### Management adapters
- JumpCloud, through System Context Authorization. Requests are signed with the agent's own device key, so no admin
  API key is involved.
  - `farrier adapter status|compare` reads the device record and compares it with the Mac.
  - `farrier plan report` writes the posture result to the record as custom attributes (T4).
- An adapter SDK and a contributor guide (docs/ADAPTERS.md).

### MCP
- `farrier mcp`: the same operations as typed tools, redacted by default, with prompts for common tasks such as
  `security-checkup`, `free-up-space` and `why-did-it-wake`.

### Known limits
- Tested on macOS VMs. Touch ID approval on a physical Mac, and Claude Desktop, are still to be confirmed.
- Requires macOS 14 or later. Apple silicon is the primary target.
