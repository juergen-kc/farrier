#!/usr/bin/env bash
# Prints a version's section of CHANGELOG.md (without its heading): the GitHub release's text.
#   scripts/release-notes.sh 0.4.0 > notes.md
set -euo pipefail
VERSION=${1:?version}
cd "$(dirname "$0")/.."
NOTES=$(awk -v v="## $VERSION" '$0 == v { on = 1; next } on && /^## / { exit } on { print }' CHANGELOG.md)
[[ -n "${NOTES//[[:space:]]/}" ]] || { echo "CHANGELOG.md has no section \"## $VERSION\"" >&2; exit 1; }
printf '%s\n' "$NOTES" | sed -e '/./,$!d'
