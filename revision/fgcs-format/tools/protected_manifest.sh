#!/usr/bin/env bash
# SHA-256 manifest of every repository file outside the formatting scope.
# Excluded: .git, cargo target dirs, the manuscript directory (being
# reformatted), revision/fgcs-format/ (this task's outputs), and
# revision/patches/04-manuscript-format.patch (filled by this task).
# Usage: protected_manifest.sh > manifest.txt   (run from the repository root)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
find . -path ./.git -prune -o -path '*/target' -prune -o -type f -print \
  | grep -v -E '^\./(EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/|revision/fgcs-format/|revision/patches/04-manuscript-format\.patch$)' \
  | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f"; done
