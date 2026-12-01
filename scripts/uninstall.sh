#!/usr/bin/env bash
# Removes Farrier completely. Also shipped as Farrier.app/Contents/Resources/uninstall.sh.
#
#   sudo ./scripts/uninstall.sh [--purge]
#
# Always: unregisters the helper, deletes the approval key (the user's keychain item and the enrolled public key),
# removes the helper's authorization right and Full Disk Access grant, the app, the `farrier` wrapper and the helper's log.
# --purge also removes the journals, saved plans and posture exceptions. Without it they stay, so a reinstall
# keeps its history and exceptions.
#
# --homebrew is how the Homebrew cask runs it (`uninstall script:`). Homebrew runs that stanza for `brew upgrade` and
# `brew reinstall` too, and removes the app and the wrapper itself. So with --homebrew this script removes neither,
# and does nothing at all unless the brew command that started it is an uninstall: an upgrade keeps the helper's
# registration and the approval key.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "run with sudo: sudo $0 $*" >&2; exit 1; }
PURGE=""
FORCE=""
HOMEBREW=""
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE="--purge" ;;
    --force) FORCE=1 ;;       # remove the app even if the user-side cleanup failed
    --homebrew) HOMEBREW=1 ;; # run by the Homebrew cask: see above
    *) echo "unknown option $arg" >&2; exit 2 ;;
  esac
done
# Under Homebrew: which brew command started this? Walk up the parent processes (sudo, then Homebrew's Ruby, whose
# arguments name the command). Only a clear uninstall counts; anything else, including not being able to tell, is
# treated as an upgrade, which leaves everything in place.
if [[ -n "$HOMEBREW" ]]; then
  BREW_ACTION=""
  pid=$PPID
  for _ in 1 2 3 4 5 6 7 8; do
    [[ -z "$pid" || "$pid" -le 1 ]] && break
    args=$(ps -o args= -p "$pid" 2>/dev/null || true)
    if [[ "$args" == *brew* ]]; then
      case " $args " in
        *" upgrade "*) BREW_ACTION=upgrading; break ;;
        *" reinstall "*) BREW_ACTION=reinstalling; break ;;
        *" uninstall "*|*" remove "*|*" rm "*) BREW_ACTION=uninstall; break ;;
      esac
    fi
    pid=$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ' || true)
  done
  if [[ "$BREW_ACTION" != uninstall ]]; then
    echo "Homebrew is ${BREW_ACTION:-changing} Farrier: keeping the helper's registration, the approval key and settings."
    exit 0
  fi
fi

# The bundle this script lives in (Contents/Resources/uninstall.sh), wherever it was installed (Homebrew's
# --appdir); /Applications/Farrier.app when it's run from a checkout.
HERE="$(cd "$(dirname "$0")" && pwd)"
if [[ "$HERE" == *.app/Contents/Resources ]]; then APP="${HERE%/Contents/Resources}"; else APP=/Applications/Farrier.app; fi
STATE="/Library/Application Support/Farrier"
USER_NAME="${SUDO_USER:-}"

# 1. The user's side, as the user (their keychain, their files, SMAppService unregistration from the app itself).
#    If it fails, stop before the app is gone: the app is what can retry it.
if [[ -x "$APP/Contents/MacOS/farrier" && -n "$USER_NAME" && "$USER_NAME" != "root" ]]; then
  if ! sudo -u "$USER_NAME" "$APP/Contents/MacOS/farrier" uninstall --yes $PURGE; then
    if [[ -z "$FORCE" ]]; then
      echo "the user-side cleanup failed (see above); nothing else was removed. Fix it and run this again," >&2
      echo "or add --force to remove the rest anyway." >&2
      exit 1
    fi
    echo "note: the user-side cleanup failed; continuing because of --force"
  fi
else
  echo "note: skipping the user-side cleanup (no app at $APP, or not run through sudo by a user)"
fi

# 2. Root's side.
launchctl bootout system/dev.farrier.helper 2>/dev/null || true
rm -f "$STATE/approval-key.pub"
WRAPPERS=(/opt/homebrew/bin/farrier /usr/local/bin/farrier)
[[ -f "$STATE/wrapper-path" ]] && WRAPPERS+=("$(head -n 1 "$STATE/wrapper-path")")
rm -f "$STATE/wrapper-path"
security authorizationdb remove dev.farrier.enroll-approval-key >/dev/null 2>&1 || true
# The Full Disk Access grant (System Settings keeps the entry otherwise, pointing at a removed app).
tccutil reset SystemPolicyAllFiles dev.farrier.app >/dev/null 2>&1 || true
if [[ -n "$PURGE" ]]; then
  rm -rf "$STATE"
else
  rmdir "$STATE" 2>/dev/null || true   # only if nothing (journal, exceptions) is left
fi
rm -f /Library/Logs/farrier-helper.log
if [[ -n "$HOMEBREW" ]]; then
  # Homebrew removes the app and its own `farrier` wrapper after this script.
  [[ -z "$PURGE" && -d "$STATE" ]] && echo "kept $STATE (journal, exceptions); \`brew uninstall --zap\` removes it"
  echo "Farrier's helper and approval key are removed; Homebrew removes the app next."
  exit 0
fi
for wrapper in "${WRAPPERS[@]}"; do
  # Only our wrapper, never someone else's `farrier`.
  if [[ -f "$wrapper" ]] && grep -q "Farrier.app/Contents/MacOS/farrier" "$wrapper"; then rm -f "$wrapper"; echo "removed $wrapper"; fi
done
rm -rf "$APP"
echo "removed $APP"
[[ -z "$PURGE" && -d "$STATE" ]] && echo "kept $STATE (journal, exceptions); remove it with --purge"
echo "Farrier is uninstalled."
