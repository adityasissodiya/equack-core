#!/usr/bin/env bash
# Runs the tests behind the paper's results. For every cargo command it
# records the exit code and the numbers of passed, failed, and ignored tests.
#
# Usage (repository root):
#   bash revision_jisa/tools/run_tests.sh <suite> <new-output-dir>
#
# Suites:
#   jisa         full + attacks: every test suite of the paper except the
#                output files of the next two
#   maintenance  the two-issuer experiment of Table 2 (jisa_maintenance), its
#                audit check on the command line (jisa_maintenance_audit), and
#                the tests that they build on. The decisions go to
#                maintenance_observed.tsv and maintenance_audit_observed.tsv
#   round3       the propositions of Appendix A (jisa_round3; the EVIDENCE
#                lines go to round3_evidence.txt) and the tests of the bounded
#                ancestor search in replay (replay::tests)
#   attacks      only the attack traces and the 500 generated histories
#                (jisa_attacks, release profile) and the regression traces
#                (fgcs_regressions)
#   baseline     the workspace tests, then core, store, and cli once more with
#                the feature `audit`
#   full         baseline + the property tests, including the ignored ones
#   focused      a short list of rule, audit, and command-line tests
#
# Every cargo test command uses --no-fail-fast, so a failing test binary does
# not hide the results of later binaries.
#
# The output directory must not exist (no overwrite). Cargo build output goes
# to $CARGO_TARGET_DIR (default: ${TMPDIR:-/tmp}/equack-jisa-target), never to
# the repository. Exit status: 0 only if every command exited 0.
set -uo pipefail

SUITE="${1:?usage: run_tests.sh <baseline|focused|full|attacks|jisa|maintenance|round3> <new-output-dir>}"
OUT="${2:?usage: run_tests.sh <suite> <new-output-dir>}"
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
if [ -e "$OUT" ]; then
  echo "refusing to reuse existing output directory: $OUT" >&2
  exit 2
fi
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/equack-jisa-target}"
# zstd-sys/bindgen needs a C include directory with stddef.h. Discover it from
# the installed GCC instead of hardcoding a version.
if [ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]; then
  GCC_INC="$(gcc -print-file-name=include 2>/dev/null || true)"
  if [ -n "$GCC_INC" ] && [ -f "$GCC_INC/stddef.h" ]; then
    export BINDGEN_EXTRA_CLANG_ARGS="-I$GCC_INC"
  fi
fi

{
  echo "suite: $SUITE"
  echo "date: $(date -Iseconds)"
  echo "HEAD: $(git rev-parse HEAD) (branch $(git branch --show-current); dirty worktree)"
  echo "source manifest v3: $(bash revision_jisa/tools/source_manifest.sh --id 2>/dev/null || echo unavailable)"
  FROZEN_ID_FILE="$(. revision_jisa/tools/experiments.conf; echo "${FROZEN_ID_FILE:-revision_jisa/evidence/FROZEN_SOURCE_ID}")"
  if [ -f "$FROZEN_ID_FILE" ]; then
    echo "frozen source v3: $(cat "$FROZEN_ID_FILE") ($FROZEN_ID_FILE)"
  fi
  echo "rustc: $(rustc --version)"
  echo "cargo: $(cargo --version)"
  echo "CARGO_TARGET_DIR: $CARGO_TARGET_DIR"
  echo "BINDGEN_EXTRA_CLANG_ARGS: ${BINDGEN_EXTRA_CLANG_ARGS:-<unset>}"
} > "$OUT/environment.txt"

SUMMARY="$OUT/summary.tsv"
printf 'name\texit\tpassed\tfailed\tignored\tcommand\n' > "$SUMMARY"
FAILED=0

run() {
  local name="$1"; shift
  local log="$OUT/$name.log"
  echo "== $name: $*" | tee -a "$OUT/progress.txt"
  "$@" > "$log" 2>&1
  local code=$?
  local passed failed ignored
  passed=$(grep -E '^test result:' "$log" | sed -E 's/.* ([0-9]+) passed.*/\1/' | awk '{s+=$1} END {print s+0}')
  failed=$(grep -E '^test result:' "$log" | sed -E 's/.* ([0-9]+) failed.*/\1/' | awk '{s+=$1} END {print s+0}')
  ignored=$(grep -E '^test result:' "$log" | sed -E 's/.* ([0-9]+) ignored.*/\1/' | awk '{s+=$1} END {print s+0}')
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$code" "$passed" "$failed" "$ignored" "$*" >> "$SUMMARY"
  echo "   exit=$code passed=$passed failed=$failed ignored=$ignored" | tee -a "$OUT/progress.txt"
  if [ "$code" -ne 0 ]; then
    FAILED=1
    grep -E '^(test .* FAILED|error(\[|:)|---- )' "$log" | head -40 > "$OUT/$name.failures.txt" || true
  elif [ "$passed" -eq 0 ] && [ "$failed" -eq 0 ]; then
    # A suite whose filter matches no test would otherwise pass vacuously.
    FAILED=1
    echo "   ERROR: $name ran no tests (filter matches nothing?)" | tee -a "$OUT/progress.txt"
    echo "no tests ran" > "$OUT/$name.failures.txt"
  fi
}

baseline_suite() {
  run workspace cargo test --no-fail-fast --workspace --locked --offline
  run core_audit cargo test --no-fail-fast -p ecac-core --features audit --locked --offline
  run store_audit cargo test --no-fail-fast -p ecac-store --features audit --locked --offline
  run cli_audit cargo test --no-fail-fast -p ecac-cli --features audit --locked --offline
}

focused_suite() {
  run authority_unit cargo test --no-fail-fast -p ecac-core --lib authority::tests --locked --offline
  run trustview_unit cargo test --no-fail-fast -p ecac-core --lib trustview::tests --locked --offline
  run policy_unit cargo test --no-fail-fast -p ecac-core --lib policy::tests --locked --offline
  run fgcs_regressions cargo test --no-fail-fast -p ecac-core --test fgcs_regressions --features audit --locked --offline
  run round2_mode cargo test --no-fail-fast -p ecac-core --test round2_mode --features audit --locked --offline
  run round2_trust cargo test --no-fail-fast -p ecac-core --test round2_trust --locked --offline
  run audit_runs cargo test --no-fail-fast -p ecac-store --test audit_runs --features audit --locked --offline
  run round2_audit_mode cargo test --no-fail-fast -p ecac-store --test round2_audit_mode --features audit --locked --offline
  run fgcs_cli cargo test --no-fail-fast -p ecac-cli --test fgcs_cli --features audit --locked --offline
  run round2_cli_mode cargo test --no-fail-fast -p ecac-cli --test round2_cli_mode --features audit --locked --offline
}

full_suite() {
  baseline_suite
  run prop_topo cargo test --no-fail-fast -p ecac-store --features prop-topo --test prop_topo --locked --offline
  run props_include_ignored cargo test --no-fail-fast -p ecac-core --features audit \
    --test revision_props --test replay_policy_prop --locked --offline -- --include-ignored
}

attacks_suite() {
  run jisa_attacks cargo test --no-fail-fast --release -p ecac-core --test jisa_attacks --locked --offline \
    -- --include-ignored --nocapture --test-threads=1
  run fgcs_regressions_traces cargo test --no-fail-fast -p ecac-core --features audit --test fgcs_regressions \
    --locked --offline -- --nocapture --test-threads=1
  # cargo prints the first of these lines of a test after "test <name> ... "
  grep -ho 'EVIDENCE.*' "$OUT/jisa_attacks.log" > "$OUT/attack_evidence.txt" || true
}

maintenance_suite() {
  run attacks_regrant cargo test --no-fail-fast -p ecac-core --test jisa_attacks --locked --offline \
    concurrent_future_dated_regrant_does_not_reopen -- --exact
  run attacks_status cargo test --no-fail-fast -p ecac-core --test jisa_attacks --locked --offline \
    status_revocation_removes_every_write_of_the_credential -- --exact
  run round2_trust cargo test --no-fail-fast -p ecac-core --test round2_trust --locked --offline
  run audit_runs_lifecycle cargo test --no-fail-fast -p ecac-store --features audit --test audit_runs \
    --locked --offline record_verify_merge_stale_rerecord_verify -- --exact
  run fgcs_cli cargo test --no-fail-fast -p ecac-cli --features audit --test fgcs_cli --locked --offline
  run jisa_maintenance cargo test --no-fail-fast -p ecac-core --test jisa_maintenance --locked --offline \
    -- --nocapture --test-threads=1
  run jisa_maintenance_audit cargo test --no-fail-fast -p ecac-cli --features audit --test jisa_maintenance_audit \
    --locked --offline -- --nocapture
  grep -h $'^jisa\t' "$OUT/jisa_maintenance.log" > "$OUT/maintenance_observed.tsv" || true
  grep -h $'^jisa-audit\t' "$OUT/jisa_maintenance_audit.log" > "$OUT/maintenance_audit_observed.tsv" || true
}

round3_suite() {
  run jisa_round3 cargo test --no-fail-fast -p ecac-core --test jisa_round3 --locked --offline \
    -- --nocapture --test-threads=1
  run replay_ancestor_unit cargo test --no-fail-fast -p ecac-core --lib replay::tests --locked --offline
  grep -ho 'EVIDENCE.*' "$OUT/jisa_round3.log" > "$OUT/round3_evidence.txt" || true
}

case "$SUITE" in
  baseline) baseline_suite ;;
  maintenance) maintenance_suite ;;
  round3) round3_suite ;;
  focused) focused_suite ;;
  full) full_suite ;;
  attacks) attacks_suite ;;
  jisa) full_suite; attacks_suite ;;
  *) echo "unknown suite: $SUITE" >&2; exit 2 ;;
esac

# The source must not change while the suites run.
echo "source manifest v3 at end: $(bash revision_jisa/tools/source_manifest.sh --id 2>/dev/null || echo unavailable)" \
  >> "$OUT/environment.txt"
echo "summary: $SUMMARY"
column -t -s $'\t' "$SUMMARY" | cut -c1-160
exit "$FAILED"
