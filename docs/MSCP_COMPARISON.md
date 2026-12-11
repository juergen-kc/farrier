# Farrier's posture checks compared with mSCP

This compares each check in `rules/posture/posture.core.yaml` with the
[mSCP](https://github.com/usnistgov/macos_security) rule it maps to. mSCP is the macOS Security Compliance Project.
The comparison uses the `tahoe` branch (macOS 26) at commit cf656e8, the same commit as the mappings. mSCP has no
macOS 27 branch yet. Re-run `scripts/check-mappings.py` when it has one, and review this page.

## The main difference: what is checked

mSCP checks the **preference key that its configuration profile sets**. Most of its checks read that key through
`NSUserDefaults`, for example `com.apple.security.firewall` / `EnableFirewall`. `NSUserDefaults` also returns a
value written locally, so these checks don't prove that a profile enforces the setting. They do fail when the key is
missing, which is the usual state of a setting someone turned on in System Settings. An unmanaged Mac with the
firewall turned on there fails mSCP's check, because macOS stores that state elsewhere.

Farrier checks the **setting as it is now**, whoever set it. It reads the effective state (`socketfilterfw`,
`spctl`, `fdesetup`, …), and `managedBy` names the payload that would enforce the setting. A Mac that passes Farrier is
configured correctly. It is not necessarily compliant with a baseline that requires the setting to be locked by MDM.
Neither tool proves enforcement. On a managed fleet, check that with the MDM, which knows which profiles are installed and
what they set. For JumpCloud, `farrier mgmt compare` compares what the MDM has with the Mac.

One check adds a profile condition on top of the state. For FileVault, mSCP also requires `com.apple.MCX` /
`dontAllowFDEDisable`. Farrier only checks that FileVault is on.

The "managed" and "state vs. profile" entries below mean the preference key mSCP reads, as set by its profile.

One difference affects remediation, not the check. mSCP's stealth mode profile also sets `EnableFirewall`, but its
check reads only `EnableStealthMode`. Farrier checks the firewall separately.

## Check by check

| Farrier check | mSCP rule | mSCP checks | Farrier checks | Same result? |
| --- | --- | --- | --- | --- |
| filevault | system_settings_filevault_enforce | `fdesetup status` is On **and** profile forbids disabling | `fdesetup status` is On | Farrier is laxer (no profile condition) |
| sip | os_sip_enable | `csrutil status` enabled | `csrutil status` enabled | Yes |
| gatekeeper | os_gatekeeper_enable | managed `EnableAssessment` true | `spctl --status` enabled | Same setting; state vs. profile |
| firewall | system_settings_firewall_enable | managed `EnableFirewall` true | firewall state on (or block all) | Same setting; state vs. profile |
| firewall-stealth | system_settings_firewall_stealth_mode_enable | managed `EnableStealthMode` true | stealth mode on | Same setting; state vs. profile |
| auto-security-updates | system_settings_critical_update_install_enforce, os_config_data_install_enforce | both keys explicitly true | both keys true, **unset counts as true** (Apple's default) | Farrier passes an unset key; mSCP fails it |
| update-download | system_settings_software_update_download_enforce | `AutomaticDownload` explicitly true | true, unset counts as true | As above |
| install-macos-updates | system_settings_install_macos_updates_enforce | `AutomaticallyInstallMacOSUpdates` true | same key true; unset is unknown | Yes, apart from unknown |
| app-store-updates | os_software_update_app_update_enforce | `AutomaticallyInstallAppUpdates` true | same key true, else `com.apple.commerce` `AutoUpdate` (managed, then local); unset is unknown | Farrier passes a commerce-only `AutoUpdate=true`; mSCP fails it |
| authenticated-root | os_authenticated_root_enable | `/` mounted `sealed` | `csrutil authenticated-root status` enabled | Yes in practice (both mean an intact sealed system volume) |
| root-account-disabled | os_root_disable | root has no `AuthenticationAuthority` | the same `dscl` read; one containing `DisabledUser` also counts as disabled | Farrier passes a `DisabledUser` authority; mSCP fails it |
| guest-account-off | system_settings_guest_account_disable | managed MCX `DisableGuestAccount` true, `EnableGuestAccount` false | `com.apple.loginwindow` `GuestEnabled` false | Same setting; state vs. profile |
| automatic-login-off | system_settings_automatic_login_disable | managed `DisableAutoLoginClient` true | no `autoLoginUser` | Same intent; state vs. profile |
| password-hints-off | system_settings_password_hints_disable | `RetriesUntilHint` explicitly 0 | 0, unset counts as 0 (no hints) | Farrier passes unset; mSCP fails it |
| screen-lock | system_settings_screensaver_password_enforce, system_settings_screensaver_ask_for_password_delay_enforce | `askForPassword` on; `askForPasswordDelay` ≤ 5 (CIS default) | password required, delay < 6 s | Yes (whole seconds) |
| remote-login-off | system_settings_ssh_disable | sshd not enabled or loaded in launchd | nothing listens on TCP 22 | Usually: launchd holds port 22 while Remote Login is on. An explicitly enabled but unloaded job fails mSCP only |
| screen-sharing-off | system_settings_screen_sharing_disable | screensharing not enabled or loaded | nothing listens on TCP 5900 | Usually, same launchd socket. An enabled but unloaded job fails mSCP only |
| file-sharing-off | system_settings_smbd_disable | smbd disabled in launchd | nothing listens on TCP 445 | Usually. Right after disabling, a job still loaded passes mSCP while Farrier still sees the listener until it's unloaded or the Mac restarts |
| remote-apple-events-off | system_settings_rae_disable | AEServer disabled in launchd | nothing listens on TCP 3031 | Usually; as for SMB |
| printer-sharing-off | system_settings_printer_sharing_disable | `cupsctl` `_share_printers=0` | CUPS not listening beyond loopback on 631 | Likely; see below |
| remote-management-off | system_settings_remote_management_disable | `mdmclient QuerySecurityInfo`: `RemoteDesktopEnabled = 0` | nothing listens on TCP 3283 | Yes: ARDAgent listens on TCP 3283 while it's on (checked on macOS 27.2.1) |
| airplay-receiver-off | system_settings_airplay_receiver_disable | managed `allowAirPlayIncomingRequests` false | nothing listens on TCP 7000 | Same setting; state vs. profile |
| web-server-off | os_httpd_disable | Apache (`org.apache.httpd`) not enabled or loaded | nothing listens on TCP 80 | Farrier also fails for any other server on port 80 (bound beyond loopback); mSCP only looks at Apache |
| nfs-server-off | os_nfsd_disable | `nfsd status` disabled and no `nfsd` process | nothing listens on TCP 2049 | Usually; mSCP also fails for an `nfsd` that runs without listening |
| account-password-hints | os_password_hint_remove | `dscl . -list /Users hint` lists no hint | the same attribute, read per account from `dscl -plist . -readall`, counted (hints aren't kept) | Yes |
| guest-folder-removed | os_guest_folder_removed | no `/Users` entry containing "Guest" | `/Users/Guest` doesn't exist | Yes for the Guest account's folder; mSCP also fails for any other name containing "Guest" |
| smb-guest-access-off | system_settings_guest_access_smb_disable | `sysadminctl -smbGuestAccess status` says disabled | the same command | Yes |
| internet-sharing-off | system_settings_internet_sharing_disable | MCX `forceInternetSharingOff` is true | `NAT.Enabled` in `com.apple.nat.plist`, off when the MCX key forces it | No: mSCP checks only the managed key and fails an unmanaged Mac whatever its state |
| bluetooth-sharing-off | system_settings_bluetooth_sharing_disable | `defaults -currentHost read com.apple.Bluetooth PrefKeyServicesEnabled` is 0 | the same, for the user running Farrier; a missing key counts as off | Mostly; mSCP fails a missing key |
| power-nap-off | os_power_nap_disable | `powernap` summed over `pmset -g custom` is 0 | the same output, off for every power source | Yes |
| wake-for-network-off | system_settings_wake_network_access_disable | `womp` summed over `pmset -g custom` is 0 | the same output, off for every power source | Yes |
| internal-volumes-encrypted | os_internal_apfs_volumes_encrypted | every internal APFS volume but Preboot, Recovery and VM has FileVault on | user volumes only (no role, or a Data volume that isn't the boot one) | Differs while FileVault is off: mSCP then also fails the startup volume (`Macintosh HD` and `Data`, on a macOS 27.2 Mac), which Farrier leaves to `filevault` |
| external-volumes-encrypted | os_external_apfs_hfs_volumes_encrypted | every APFS and HFS volume that `diskutil list external` shows has FileVault on | APFS user volumes on disks that aren't internal, skipping disk images | No: mSCP counts disk images as external disks and fails them (on a macOS 27.2 Mac with Xcode, both simulator runtimes); Farrier doesn't check HFS volumes |
| home-folders-private | os_home_folders_secure | no folder in /Users but those whose path contains "Shared" or "Guest" has a mode other than 700 or 711 | the same `find`; only /Users/Shared and /Users/Guest are left out | Yes, but for a home folder whose name contains "Shared" or "Guest", which mSCP skips |
| screensaver-idle-time | system_settings_screensaver_timeout_enforce | `idleTime` read through `NSUserDefaults` is at most the ODV (CIS: 900, mSCP: 1200) | the same key (profile first, then the user's ByHost value), between 1 and 900 | No for 0: `idleTime` 0 means Never, which mSCP's `<=` check passes and Farrier fails |
| amfi-on | os_mobile_file_integrity_enable | `nvram -p` doesn't contain `amfi_get_out_of_my_way=1` | `nvram boot-args` has no `amfi_get_out_of_my_way` argument set to anything but 0 | Mostly; Farrier also fails other values (`=0x1`) and the bare flag, which mSCP's exact match passes |
| time-sync-on | os_time_server_enabled | `launchctl print system` lists `com.apple.timed` | `launchctl print system/com.apple.timed` succeeds | Yes |
| sudo-timeout-zero | os_sudo_timeout_configure | `sudo -V` as root prints "Authentication timestamp timeout: 0.0 minutes" | the same line, read by the helper; the timeout is 0 | Yes |
| sudo-per-terminal | os_sudoers_timestamp_type_configure | `sudo -V` as root: the timestamp record type is `tty` | the same | Yes |
| sudo-logs-commands | os_sudo_log_enforce | `sudo -V` as root prints "Log when a command is allowed by sudoers" | the same | Yes |
| system-folders-not-world-writable | os_world_writable_system_folder_configure | `find /System/Volumes/Data/System -type d -perm -2`, leaving out lines that contain `downloadDir` or `locks` anywhere, counts 0 | the same search as root, through the helper, leaving out folders named `locks` or `downloadDir` and their contents | Mostly; mSCP also leaves out any path that merely contains "locks" (such as `…/blocks`), which Farrier would report |
| apps-not-world-writable | os_system_wide_applications_configure | no `*.app` folder under /Applications, at any depth, is world-writable | the same, but stopping at each bundle: apps inside other apps aren't checked | Yes for apps in /Applications and its folders; mSCP also checks apps nested in bundles, which takes seconds instead of milliseconds |

Checks with no mSCP counterpart: `unsigned-launch-items`, `scripted-launch-items`, and `update-check`. mSCP dropped
the automatic update check for macOS 26.

### Checked on a Mac

- **Remote Management** (macOS 27.2.1 VM). With Remote Management on, `netstat -anp tcp` lists `*.3283` (tcp46) and
  `*.5900` listening, and `mdmclient QuerySecurityInfo` reports `RemoteDesktopEnabled = 1`. The port check and mSCP's
  check agree. Remote Management also opens 5900, so `screen-sharing-off` fails too, as its guidance says.

### To verify on a Mac

- **Printer Sharing.** With sharing off (`cupsctl`: `_share_printers=0`), CUPS listens on 631 only on loopback
  (`127.0.0.1`, `::1`), which the check ignores, so it passes (macOS 27.2.1 VM). The VM has no printer, so sharing
  couldn't be turned on. Still to check on a Mac with a printer: that CUPS listens on `*.631` while sharing is on and
  the Mac is idle, not only while `cupsd` is running.

### Severity

Farrier's severities are its own. They follow the risk on a typical Mac rather than mSCP's STIG-derived values. The
largest gap is Remote Login: mSCP says high, Farrier low. Farrier treats SSH with keys as a normal developer setup, and
its guidance says to keep it if it's used.

## CIS Level 1 rules Farrier doesn't cover

mSCP tags 100 rules `cis_lvl1` for macOS 26. Farrier maps 44 of them. Most of the other 56 are profile-only
preferences (Apple Intelligence, Siri, Safari, diagnostics, password policy, login window text), the audit subsystem
(section 3), or manual. Those are better left to an MDM baseline.
