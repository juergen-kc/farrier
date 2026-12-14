# Farrier

**Keep your Mac sound, from the command line or from an AI agent.**

Farrier is an open-source macOS administration toolkit for system hygiene, cleanup,
security posture, drift detection, patching, and debugging. It ships as one signed CLI
(`farrier`), an MCP server (`farrier mcp`) for AI agents such as Claude Code, and a small
privileged helper for the parts that need root.

There is no GUI. You drive it by typing commands, or by asking an agent:

> "Why did my Mac wake up at 3am?"
> "Free 20 GB without touching anything I made myself."
> "Is this machine CIS level 1 compliant? Fix what's safe to fix."
> "What changed on this Mac since last Monday?"

> **Status:** 0.5.3. 0.4.0 was the first public release. It covers posture checks and fixes, cleanup with a quarantine,
> inventory and drift, debugging tools, updates, and a JumpCloud adapter, all as a CLI and an MCP server. It has been
> tested on macOS VMs. Touch ID approval on a physical Mac is still to be confirmed (see [Roadmap](docs/ROADMAP.md)).

---

## Why this exists

Existing "AI controls your Mac" servers give the model **hands**: clicks, keystrokes and a
raw shell. Their own READMEs say to use them only in a VM.

Farrier gives the model **knowledge**: a set of typed, scoped operations with known
blast radius. Every change is:

- **Planned before it runs.** Mutations return a plan that lists each item, its size,
  and why it is safe. Nothing runs until the plan is applied.
- **Approved by a human on the device.** Destructive and privileged plans need Touch ID
  (or the login password). An agent cannot fake this.
- **Reversible by default.** Deleted files go to quarantine first, with a retention window.
- **Journaled.** There is an append-only, hash-chained log of every change.

## What it does

| Area | Examples |
|---|---|
| **Hygiene and cleanup** | User and system caches and logs, Homebrew downloads, Xcode DerivedData, archives, device support and unavailable simulators, npm, Cargo and Gradle caches, all moved to a quarantine first. Disk usage explained, including APFS local snapshots. |
| **Posture** | FileVault, SIP, the sealed system volume, Gatekeeper, firewall, update settings, sharing services, accounts (root, guest, automatic login), screen lock, launch items with signature and notarization status. Inventory adds profiles, system extensions, privacy (TCC) grants and admins. Checks map to [mSCP](https://github.com/usnistgov/macos_security) rule IDs, with the CIS benchmark sections and NIST 800-53r5 controls mSCP cites (macOS 26 baseline). |
| **Inventory and drift** | Snapshot system state, then diff it later to find new launch agents, profiles, admins, extensions or listening ports |
| **Patching** | Pending macOS, Homebrew, Mac App Store and Sparkle app updates; Homebrew and App Store updates installed on approval |
| **Debugging** | Unified log queries, wake and sleep history, crash and panic reports, processes, network diagnostics, sysdiagnose summaries |
| **Management adapters** | Optional connectors to device-management platforms. JumpCloud (System Context API) is the reference adapter. |

## Design principles

1. **No generic shell.** Every operation is an allowlisted verb with a declared tier.
2. **Rules are data.** Cleanup targets and posture checks are YAML rule packs that anyone
   can review and contribute to without writing Swift.
3. **Respect the owner of a setting.** On MDM-managed Macs, settings enforced by a profile
   are reported, never changed.
4. **No telemetry.** Farrier sends nothing anywhere. (The AI client you connect is a separate matter. See
   [Privacy](docs/THREAT_MODEL.md#privacy-what-leaves-the-machine).)
5. **The CLI is the product.** MCP is a thin layer over it, and everything an agent can do,
   you can do in a terminal with `--json`.

## Install

```bash
brew install --cask juergen-kc/farrier/farrier
```

The app is signed with Developer ID and notarized. It has no window: it holds the `farrier` command and the
privileged helper. Homebrew also puts `farrier` on your PATH.

Or download `Farrier-0.5.3.zip` from [GitHub Releases](https://github.com/juergen-kc/farrier/releases) and check it
against `SHA256SUMS`. Install it owned by root, so nothing running as you can change the app or its helper:

```bash
cd ~/Downloads && ditto -x -k Farrier-0.5.3.zip . && sudo ditto Farrier.app /Applications/Farrier.app && sudo chown -R root:wheel /Applications/Farrier.app
```

Then add the `farrier` command. It must be a small wrapper script, not a symlink, because through a symlink the
binary can't find its bundle:

```bash
sudo mkdir -p /usr/local/bin && printf '#!/bin/sh\nexec /Applications/Farrier.app/Contents/MacOS/farrier "$@"\n' | sudo tee /usr/local/bin/farrier >/dev/null && sudo chmod 755 /usr/local/bin/farrier
```

Then set it up once:

```bash
farrier helper register
```

macOS asks you to allow Farrier's background item (System Settings → General → Login Items).

```bash
farrier setup
```

An admin dialog appears once, to enroll the approval key that changes to your Mac need.

```bash
farrier helper full-disk-access
```

This opens System Settings and waits until Farrier has Full Disk Access. On macOS 27.3 and later it stops at
Privacy & Security: click Full Disk Access, add Farrier with **+**, and choose full access rather than chosen
folders. Only the root helper uses that access, never your terminal or AI client. It's needed for the checks that
read privacy-protected data.

**Requirements:** macOS 14 Sonoma or later. Apple silicon is the primary target, and Intel is best-effort.

**From source:** you need Swift 6.1 or later. `swift run farrier posture` works without installing, and Linux works
too (`swift run farrier posture --facts examples/facts-sample.json`). The helper only works from a signed
`Farrier.app`:

```bash
SIGN_IDENTITY="Apple Development: …" ./scripts/build-app.sh
```

```bash
sudo ./scripts/install.sh
```

To remove everything, run `sudo /Applications/Farrier.app/Contents/Resources/uninstall.sh`. Add `--purge` to also
delete the journals, plans and exceptions. To switch between a development build and the Homebrew release on the same
Mac, see [docs/RELEASING.md](docs/RELEASING.md#testing-a-development-build-on-a-mac-with-the-release).

## Use it

Read-only, and safe to run any time:

```bash
farrier posture                       # security posture checks, mapped to mSCP / CIS
farrier inventory                     # apps, launch jobs (with signatures), extensions, profiles, admins, ports
farrier snapshot create               # save a baseline; later: farrier snapshot diff
farrier cleanup scan                  # what the cleanup rules match, and how much space
farrier disk-usage                    # how the disk is used, and what can be freed
farrier updates                       # macOS, Homebrew, App Store and Sparkle app updates
farrier debug power                   # sleep and wake history: why did it wake up?
farrier debug processes               # what's using CPU, memory and energy now
farrier debug crashes                 # crash, hang and panic reports
farrier debug logs --process kernel   # the unified log, filtered (unfiltered: the last 10 minutes at most)
farrier debug network                 # route, DNS, proxies, timed checks
farrier adapter compare               # this Mac against its JumpCloud record
```

Every change is **plan → apply**. A plan lists each item and why, and nothing changes until you apply it. Changes
to the system (settings, root-owned files, the management plane, deleting for good) also need your approval on the
Mac, with Touch ID or your password. Moving your own files into the quarantine, and Homebrew and App Store updates,
ask for a plain confirmation in the terminal instead:

```bash
farrier plan cleanup                  # move cleanup candidates to the quarantine (restorable for 7 days)
farrier plan posture                  # fix failing checks: firewall, stealth mode, Gatekeeper, security updates
farrier plan updates                  # Homebrew and App Store updates
farrier plan report                   # write the posture result to JumpCloud
farrier apply <plan-id>               # T3/T4 and system plans ask for Touch ID or your password
```

`farrier restore <plan-id>` puts a cleanup back from the quarantine. `farrier undo <plan-id>` plans reversing a
settings change. `farrier journal verify` checks the hash-chained record of everything that was changed. Settings an
MDM profile manages are reported, never changed.

Every command that reports something takes `--json`. Those that show this Mac's details also take `--redact`, which
replaces names, hosts, the hardware UUID, the MDM server and home folders with placeholders, for output you share.
`farrier facts` shows the raw facts, and the reason for any that are missing (see [docs/FACTS.md](docs/FACTS.md)).

## With an AI client

`farrier mcp` serves the same operations over MCP, with output redacted by default. For Claude Code:

```bash
claude mcp add --scope user farrier -- /Applications/Farrier.app/Contents/MacOS/farrier mcp
```

Then ask, for example, "check my Mac's security posture" or "why did my Mac wake up at 3am?". You can also use the
built-in prompts, such as `/mcp__farrier__security-checkup`. The agent can make plans and apply them. Changes to the
system need your approval on the Mac (Touch ID or your password), which an agent can't give. Plans that only move
your own files into the quarantine (restorable for 7 days), or that install Homebrew and App Store updates, can be
applied by the agent without that approval. The tools are listed in
[docs/TOOLS.md](docs/TOOLS.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md): components, the privileged helper, the plan and apply flow, quarantine
- [Threat model](docs/THREAT_MODEL.md): what we defend against, and what we don't
- [MCP tools](docs/TOOLS.md): the tool catalog, with tiers and annotations
- [Rule packs](docs/RULE_PACKS.md): format for cleanup and posture rules
- [Management adapters](docs/ADAPTERS.md): writing an adapter for a management plane
- [Roadmap](docs/ROADMAP.md)
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
