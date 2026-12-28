#!/bin/sh
# Prints the entry of a version from CHANGELOG.md: scripts/release-notes.sh 4.0.0
set -eu
cd "$(dirname "$0")/.."
awk -v heading="## ${1#v}" '
  /^## / { keep = $0 == heading || index($0, heading " ") == 1; next }
  keep
' CHANGELOG.md
