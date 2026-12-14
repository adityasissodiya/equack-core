#!/usr/bin/env bash
# Resumes run_round3.sh after the disk-full stop of 2026-12-11 (see
# run_round3.log): steps 3-8, with the same commands, on the same frozen
# source (FROZEN_SOURCE_ID). Executed as:
#   bash revision_jisa/evidence/jisa-round3-1/run_round3_resume.sh
# from the repository root. /tmp/equack-jisa-target-r3 and
# /tmp/equack-jisa-target-r3-exp are symlinks to a build folder on another
# disk, so the build cannot fill /tmp again; the paths have no spaces.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
R=revision_jisa/evidence/jisa-round3-1
export CARGO_TARGET_DIR=/tmp/equack-jisa-target-r3 LC_ALL=C
step() {
  echo "== $(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$R/run_round3.log"
  "$@"
  echo "   exit=$? $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$R/run_round3.log"
}
check_source() {
  echo "   source $(bash revision_jisa/tools/source_manifest.sh --id) (frozen $(cat "$R/FROZEN_SOURCE_ID"))" >> "$R/run_round3.log"
}
check_source
# Test suites, traces, then the trust mutation check (it edits trustview.rs
# temporarily, so it runs last).
step bash revision_jisa/tools/run_tests.sh jisa "$R/tests-jisa"
step bash revision_jisa/tools/run_tests.sh maintenance "$R/tests-maintenance"
step bash revision_jisa/tools/run_tests.sh round3 "$R/tests-round3"
step bash revision_jisa/tools/run_traces.sh jisa-round3-1/traces revision_jisa/evidence/jisa-traces-1
step bash revision_round2/tools/mutation_check_trust.sh "$R/mutation"
check_source
echo "   trustview.rs $(sha256sum crates/core/src/trustview.rs | cut -d' ' -f1)" >> "$R/run_round3.log"
echo "== done $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$R/run_round3.log"
