#!/usr/bin/env bash
# SHA-256 manifest of every repository file that the 16-page stage must not change.
# Excluded (this stage may write them): .git, cargo target dirs, the manuscript
# directory, revision/fgcs-16page/ (this stage), the submission export that the task
# says to update (revision/fgcs-format/export/, EQuack_FGCS.pdf, EQuack_FGCS_Source.zip),
# the two formatting-stage documents that get a pointer note (FORMATTING_REPORT.md,
# AUTHOR_ACTIONS.md), the formatting driver that gets a guard (tools/run_all.sh),
# and revision/patches/05-manuscript-16page.patch (this stage's patch).
# Patch 04, the pre-format snapshot, all code, tests, configurations and evidence
# are included. Usage: protected_manifest.sh > manifest.txt
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
find . -path ./.git -prune -o -path '*/target' -prune -o -type f -print \
  | grep -v -E '^\./(EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/|revision/fgcs-16page/|revision/fgcs-format/export/|revision/fgcs-format/EQuack_FGCS\.pdf$|revision/fgcs-format/EQuack_FGCS_Source\.zip$|revision/fgcs-format/FORMATTING_REPORT\.md$|revision/fgcs-format/AUTHOR_ACTIONS\.md$|revision/fgcs-format/tools/run_all\.sh$|revision/patches/05-manuscript-16page\.patch$)' \
  | LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f"; done
