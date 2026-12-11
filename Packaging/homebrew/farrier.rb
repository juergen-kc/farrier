# Homebrew cask for Farrier. TEMPLATE: `version` and `sha256` are filled in by
# the release workflow.
cask "farrier" do
  version "0.5.2"
  sha256 :no_check

  url "https://github.com/juergen-kc/farrier/releases/download/v#{version}/Farrier-#{version}.zip"
  name "Farrier"
  desc "Keep your computer sound from the command-line and from AI agents (MCP)"
  homepage "https://github.com/juergen-kc/farrier"

  depends_on macos: :sonoma

  app "Farrier.app"
  binary "#{staged_path}/farrier.wrapper.sh", target: "farrier"

  # `farrier` must be a wrapper, not a symlink into the bundle: through a symlink the binary can't find its bundle.
  preflight_steps do
    write_file "farrier.wrapper.sh", "#!/bin/sh\nexec '{{appdir}}/Farrier.app/Contents/MacOS/farrier' \"$@\"\n",
               base: :staged_path
    set_permissions "farrier.wrapper.sh", "0755", base: :staged_path, recursive: false
  end

  # Root-owned, so nothing running as the user can modify the app or the helper inside it.
  postflight_steps do
    set_ownership "Farrier.app", user: "root", group: "wheel", base: :appdir
    # Restarts a running helper after an upgrade; on a first install there is none yet, so failure is expected.
    run "/bin/launchctl", args: ["kickstart", "-k", "system/dev.farrier.helper"], sudo: true, must_succeed: false,
                          print_stderr: false
  end

  # Unregisters the helper and deletes the approval key on `brew uninstall` only; on `brew upgrade` and
  # `brew reinstall` it does nothing (`--homebrew`). Homebrew itself removes the app and the wrapper.
  uninstall script: {
    executable: "#{appdir}/Farrier.app/Contents/Resources/uninstall.sh",
    args:       ["--homebrew"],
    sudo:       true,
  }

  # Homebrew runs `uninstall` (which removes the app) before `zap`, so zap names the remaining data directly.
  zap delete: [
        "/Library/Application Support/Farrier",
        "/Library/Logs/farrier-helper.log",
      ],
      trash:  [
        "~/.farrier",
        "~/Library/Application Support/Farrier",
        "~/Library/Logs/Farrier",
      ]

  # Homebrew shows this after every install and upgrade; upgrades keep the helper's registration and the approval key.
  caveats <<~EOS
    After the first install, as yourself:
      farrier helper register   # allow Farrier in System Settings → General → Login Items
      farrier setup             # the approval key (an admin dialog appears)
    Upgrades keep both; `farrier helper status` checks them.
  EOS
end
