# Releasing Farrier

Releases are built, signed with **Developer ID**, **notarized** and published by
[`.github/workflows/release.yml`](../.github/workflows/release.yml) when a version tag is pushed. Pull requests that
change the pipeline (and a manual run with "dry run" ticked) run the same build and checks ad hoc signed, without
notarizing or publishing.

## One-time setup

You need a paid Apple Developer Program membership; the **Account Holder** creates the certificate.

1. **Developer ID Application certificate.** developer.apple.com → Certificates → "+" → *Developer ID Application*
   (G2 Sub-CA). Create the CSR in Keychain Access, download the certificate, double-click it. Then export it with its
   private key from Keychain Access (My Certificates → the certificate → Export → `.p12`, with a strong password).
2. **App Store Connect API key for notarization.** appstoreconnect.apple.com → Users and Access → Integrations →
   Team Keys → "+", role *Developer*. Download the `.p8` (only once), note the **Key ID** and the **Issuer ID**.
3. **A GitHub environment named `release`** (repository Settings → Environments): add yourself as a required
   reviewer and restrict deployments to tags matching `v*`. Then add these **environment secrets**:

   | Secret | Value |
   |---|---|
   | `DEVELOPER_ID_CERT_P12` | `base64 -i DeveloperID.p12` |
   | `DEVELOPER_ID_CERT_PASSWORD` | the `.p12` export password |
   | `NOTARY_API_KEY_P8` | `base64 -i AuthKey_XXXXXXXXXX.p8` |
   | `NOTARY_API_KEY_ID` | the key ID |
   | `NOTARY_API_ISSUER_ID` | the issuer ID |
   | `HOMEBREW_TAP_TOKEN` | optional: a fine-grained token with Contents read/write on the tap repository only (see Homebrew below) |

   Keeping them in the environment (not repository secrets) means only an approved release job can read them.

## Making a release

1. Set `FarrierVersion.string` in `Sources/FarrierCore/Version.swift` to `X.Y.Z` (no `-dev`), add a `## X.Y.Z`
   section to `CHANGELOG.md`, and merge both. The helper's version handshake uses the version string, so the tag must
   match it. The changelog section becomes the GitHub release's text. The workflow checks both.
2. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
3. Approve the `release` environment when GitHub asks. The workflow then:
   - runs the tests,
   - imports the certificate into a temporary keychain (deleted at the end),
   - builds `Farrier.app` with `scripts/build-app.sh` (hardened runtime, secure timestamp),
   - notarizes it with `notarytool` (waits up to 30 minutes) and staples the ticket,
   - checks that Gatekeeper says `source=Notarized Developer ID`,
   - publishes the GitHub release, with the changelog section as its text and `Farrier-X.Y.Z.zip`, `SHA256SUMS` and `farrier.rb` (the Homebrew cask,
     rendered by `scripts/render-cask.sh` with the version and the zip's SHA-256),
   - then, in a separate job, commits the release's `farrier.rb` to the Homebrew tap (if `HOMEBREW_TAP_TOKEN` is set).
     Tap updates run one at a time and never replace a newer cask with an older one; if that job fails, "Re-run
     failed jobs" retries only the tap update.
4. Set `FarrierVersion.string` to the next `-dev` version.

## Homebrew

Farrier is installed from its own tap, `juergen-kc/homebrew-farrier`:

```bash
brew install --cask juergen-kc/farrier/farrier
```

The release workflow commits each release's rendered `farrier.rb` to the tap's `Casks/` folder. That needs one more
**environment secret**, `HOMEBREW_TAP_TOKEN`: a fine-grained personal access token limited to the tap repository,
with *Contents: read and write* and nothing else. Without it the workflow only warns, and `farrier.rb` (attached to the
GitHub release) is copied to the tap by hand. A different tap can be set with the repository variable
`HOMEBREW_TAP_REPO` (`owner/name`).

The tap runs `brew style` and `brew audit` on every change (its own CI).

## Testing a development build on a Mac with the release

`scripts/install.sh` and the Homebrew cask install to the same places (`/Applications/Farrier.app` and the `farrier`
command in `/opt/homebrew/bin` or `/usr/local/bin`) but don't know about each other.

**Release → development build.** Install over it:

```bash
SIGN_IDENTITY="Apple Development: …" ./scripts/build-app.sh && sudo ./scripts/install.sh && farrier helper unregister && farrier helper register
```

`install.sh` replaces the app and writes its own `farrier` wrapper over Homebrew's link. Homebrew still lists the cask
as installed.

**Development build → release.** Homebrew won't overwrite a `farrier` it didn't create ("It seems there is already a
Binary at …"). Remove the development install's files first, then reinstall the cask. The wrapper is wherever
`install.sh` put it: `/opt/homebrew/bin` on Apple silicon, `/usr/local/bin` on Intel, or the `--prefix` you gave it.
`install.sh` also records it in `/Library/Application Support/Farrier/wrapper-path`. `command -v` finds the one on
your PATH, so both commands use the same file:

```bash
W=$(command -v farrier) && echo "$W" && head -3 "$W"    # should say "(scripts/install.sh)"; don't remove someone else's file
```

```bash
sudo rm -f "$W" && sudo rm -rf /Applications/Farrier.app
```

```bash
brew update && brew reinstall --cask juergen-kc/farrier/farrier && farrier helper unregister && farrier helper register
```

`brew update` first: `brew reinstall` doesn't refresh the tap, so without it Homebrew may install an older release.
Don't use `uninstall.sh` for this: it also unregisters the helper and deletes the approval key, which removing the
files leaves in place.

**Either way, the signature changes** (Apple Development ↔ Developer ID), and macOS ties two grants to it:

- The helper's launch constraint and its approval: when the helper is registered, launchd pins its signature,
  including whether it's a development or a Developer ID certificate, and the background-items database keeps a
  separate approval for it. After a switch, `farrier helper status` says `enabled` but the helper doesn't answer
  ("the helper didn't answer within 15 s"), and `sudo launchctl print system/dev.farrier.helper` shows
  `last exit code = 78: EX_CONFIG` and `needs LWCR update`. Fix both:
  1. `farrier helper unregister`, then `farrier helper register`: a new launchd job, with a constraint for the
     current signature. Turning Farrier off and on in Login Items alone doesn't do this.
  2. `sudo sfltool dumpbtm | grep -A12 16.dev.farrier.helper | grep Disposition` must say `allowed`. If it says
     `disallowed`, turn Farrier on in System Settings → General → Login Items & Extensions (Allow in the
     Background); macOS may not show a prompt. Then `sudo launchctl kickstart -k system/dev.farrier.helper`.
  3. If `register` fails with "Operation not permitted", `unregister` turned Farrier off in Login Items: turn it on
     there and register again. If launchd still says `needs LWCR update` after that, the background-items record
     kept the old signature requirement. On a test Mac, `sudo sfltool resetbtm` and a restart clear it, then
     `farrier helper register` and approve Farrier again. That resets the approval of every login item on the Mac.
- Full Disk Access: run `farrier helper full-disk-access` and grant it again.

The approval key stays (`farrier helper status` shows it), and so do the journals, plans and exceptions. Upgrades
between releases (`brew upgrade`) keep all of this; only switching between a development build and a release needs it.
