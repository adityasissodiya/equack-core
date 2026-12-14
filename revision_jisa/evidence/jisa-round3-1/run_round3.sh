#!/usr/bin/env bash
# Round-3 runs on the frozen source (FROZEN_SOURCE_ID), in this order, one at
# a time. Executed as: bash revision_jisa/evidence/jisa-round3-1/run_round3.sh
# from the repository root. Each step's exit code goes to run_round3.log; a
# failed step does not stop the later ones.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
R=revision_jisa/evidence/jisa-round3-1
export CARGO_TARGET_DIR=/tmp/equack-jisa-target LC_ALL=C
step() {
  echo "== $(date -u +%Y-%m-%dT%H:%M:%SZ) $*" >> "$R/run_round3.log"
  "$@"
  echo "   exit=$? $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$R/run_round3.log"
}
check_source() {
  echo "   source $(bash revision_jisa/tools/source_manifest.sh --id) (frozen $(cat "$R/FROZEN_SOURCE_ID"))" >> "$R/run_round3.log"
}
check_source
# Timed runs first, on an otherwise idle machine (pinned, see environment.txt).
step bash revision_jisa/tools/run_experiments.sh jisa-round3-1/experiments
step bash revision_jisa/tools/run_before_after.sh "$R/before-after" 621f1b8 \
  27d886aa89439649db2f83cec181adb95b1fd51e2400ca84fe34356245434850 --sizes "10000 20000 50000 100000"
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
