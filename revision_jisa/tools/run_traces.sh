#!/usr/bin/env bash
# JISA rerun (replay rules v4) of the correctness traces (E1-E7) on the
# frozen source, with the commands of the round-2 trace script, compared
# with the round-2 outputs (revision_round2/evidence/r2-traces-1).
# The round-2 script adapted revision/evidence/phase3/run_phase3.sh
# ("correctness") to the enforced-by-default mode:
#   - E1 (DATA-only concurrent workload) runs under an explicit
#     `mode = "legacy-compat"` configuration, and once more under the
#     enforced default (empty configuration) to record the changed default.
#   - E3/E4/E5 use the pinned configurations written by the generators
#     (no `mode` key = enforced).
# Round-1 and round-2 evidence is read, never written.
# This script is not a measurement input and is outside the v3 source
# manifest; the run records its SHA-256 and checks that the measured
# source equals the frozen source before and after. The frozen identifier
# is read from FROZEN_ID_FILE in experiments.conf (round 3); the JISA
# submission runs used revision_jisa/evidence/FROZEN_SOURCE_ID.
#
# Usage: CARGO_TARGET_DIR=<dir outside the repo> run_traces.sh <run-id> [<baseline-run>]
# <baseline-run> is the earlier trace run to compare with, relative to the
# repository root (default revision_round2/evidence/r2-traces-1; round 3
# compares with revision_jisa/evidence/jisa-traces-1).
set -euo pipefail

RUN_ID="${1:?usage: run_traces.sh <run-id> [<baseline-run>]}"
BASELINE="${2:-revision_round2/evidence/r2-traces-1}"
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
OUT="$ROOT/revision_jisa/evidence/$RUN_ID"
R1="$ROOT/revision/evidence/phase3"
R2="$ROOT/$BASELINE"
[ -d "$R2" ] || { echo "no baseline run $R2" >&2; exit 2; }
: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR to a directory outside the repository}"
case "$(realpath -m "$CARGO_TARGET_DIR")/" in
  "$ROOT"/*) echo "CARGO_TARGET_DIR is inside the repository" >&2; exit 2 ;;
esac
TEXP="${CARGO_TARGET_DIR%/}-exp"
REL="$CARGO_TARGET_DIR/release"
EXPREL="$TEXP/release"
[ -e "$OUT" ] && { echo "refusing to reuse $OUT" >&2; exit 2; }
mkdir -p "$OUT"
export BINDGEN_EXTRA_CLANG_ARGS="-I$(gcc -print-file-name=include)"
export TZ=UTC SOURCE_DATE_EPOCH=1 ECAC_TIME_MS=1000
unset ECAC_AUTHORITY ECAC_AUDIT_DIR ECAC_NODE_SK_HEX

fail() { echo "FAILED: $*" | tee -a "$OUT/STATUS"; exit 1; }
FROZEN_ID_FILE="$(. revision_jisa/tools/experiments.conf; echo "${FROZEN_ID_FILE:-revision_jisa/evidence/FROZEN_SOURCE_ID}")"
FROZEN="$(cat "$FROZEN_ID_FILE")"
check_source() {
  local id; id="$(bash revision_jisa/tools/source_manifest.sh --id)"
  echo "$1 source_id $id" >> "$OUT/source_check.txt"
  [ "$id" = "$FROZEN" ] || fail "source $id differs from the frozen source $FROZEN"
}
check_source start
echo "frozen source file: $FROZEN_ID_FILE" >> "$OUT/source_check.txt"
echo "$BASELINE" > "$OUT/baseline.txt"
sha256sum "revision_jisa/tools/run_traces.sh" "$R1/audit_lifecycle.sh" > "$OUT/scripts.sha256"
{ date -u +%Y-%m-%dT%H:%M:%SZ; uname -a; rustc -V; cargo -V; git rev-parse HEAD; } > "$OUT/environment.txt"
echo "TZ=$TZ SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH ECAC_TIME_MS=$ECAC_TIME_MS" >> "$OUT/environment.txt"

log() { printf '%s\n' "$*" >> "$OUT/commands.log"; }
# Builds (release; experiments are separate workspaces with their own lockfiles).
log "cargo build --release --locked --offline -p ecac-cli --features audit --bin ecac-cli"
cargo build --release --locked --offline -p ecac-cli --features audit --bin ecac-cli > "$OUT/build.log" 2>&1 || fail "build ecac-cli"
for e in replay_permute make_policy_logs partition_sim; do
  log "CARGO_TARGET_DIR=$TEXP cargo build --release --locked --offline --manifest-path experiments/$e/Cargo.toml"
  CARGO_TARGET_DIR="$TEXP" cargo build --release --locked --offline --manifest-path "experiments/$e/Cargo.toml" >> "$OUT/build.log" 2>&1 || fail "build $e"
done
sha256sum "$REL/ecac-cli" "$EXPREL/replay_permute" "$EXPREL/make_policy_logs" "$EXPREL/partition_sim" > "$OUT/binaries.sha256"

# E1: delivery-order independence (DATA-only, explicit legacy-compat).
printf '# Explicit compatibility mode for the DATA-only E1 workload.\nmode = "legacy-compat"\n' > "$OUT/e1-legacy.authority.toml"
log "ECAC_AUTHORITY=e1-legacy.authority.toml replay_permute --scenario concurrent --ops 10000 --peers 8 --trials 100 --seed 42"
ECAC_AUTHORITY="$OUT/e1-legacy.authority.toml" \
  "$EXPREL/replay_permute" --scenario concurrent --ops 10000 --peers 8 --trials 100 --seed 42 \
  > "$OUT/e1_convergence.txt" 2>&1 || fail "E1"
log "replay_permute --scenario concurrent --ops 10000 --peers 8 --trials 0 --seed 42   # enforced default"
"$EXPREL/replay_permute" --scenario concurrent --ops 10000 --peers 8 --trials 0 --seed 42 \
  > "$OUT/e1_default_enforced.txt" 2>&1 || fail "E1 default"

# E3/E4: policy logs with pinned configurations; E3 configuration variants.
log "make_policy_logs e3 e3-policy.cbor; make_policy_logs e4 e4-policy.cbor"
"$EXPREL/make_policy_logs" e3 "$OUT/e3-policy.cbor" > "$OUT/e3_generate.txt" 2>&1 || fail "E3 generate"
"$EXPREL/make_policy_logs" e4 "$OUT/e4-policy.cbor" > "$OUT/e4_generate.txt" 2>&1 || fail "E4 generate"
log "ECAC_AUTHORITY=e3-policy.cbor.authority.toml replay_permute e3-policy.cbor --trials 10 --seed 42 (same for e4)"
ECAC_AUTHORITY="$OUT/e3-policy.cbor.authority.toml" \
  "$EXPREL/replay_permute" "$OUT/e3-policy.cbor" --trials 10 --seed 42 > "$OUT/e3_outcomes.txt" 2>&1 || fail "E3"
ECAC_AUTHORITY="$OUT/e4-policy.cbor.authority.toml" \
  "$EXPREL/replay_permute" "$OUT/e4-policy.cbor" --trials 10 --seed 42 > "$OUT/e4_outcomes.txt" 2>&1 || fail "E4"
printf '# empty configuration: no control event is authorized\n' > "$OUT/e3-empty.authority.toml"
sed 's/^revoke = true$/revoke = false/' "$OUT/e3-policy.cbor.authority.toml" > "$OUT/e3-norevoke.authority.toml"
cmp -s "$OUT/e3-policy.cbor.authority.toml" "$OUT/e3-norevoke.authority.toml" && fail "no-revoke variant equals the pinned configuration"
log "ECAC_AUTHORITY=e3-empty.authority.toml|e3-norevoke.authority.toml replay_permute e3-policy.cbor --trials 0"
ECAC_AUTHORITY="$OUT/e3-empty.authority.toml" \
  "$EXPREL/replay_permute" "$OUT/e3-policy.cbor" --trials 0 > "$OUT/e3_outcomes_empty_config.txt" 2>&1 || fail "E3 empty"
ECAC_AUTHORITY="$OUT/e3-norevoke.authority.toml" \
  "$EXPREL/replay_permute" "$OUT/e3-policy.cbor" --trials 0 > "$OUT/e3_outcomes_norevoke_config.txt" 2>&1 || fail "E3 norevoke"

# E5: partition merge (the generator writes to ./docs/eval/out).
mkdir -p "$OUT/e5/docs/eval/out"
log "(cd e5 && partition_sim)"
(cd "$OUT/e5" && "$EXPREL/partition_sim") > "$OUT/e5_partition.csv" 2>&1 || fail "E5"

# E2, E6, E7: regression and audit tests (debug test profile, as in round 1).
run_test() {
  local out="$1"; shift
  log "cargo test --locked --offline $*"
  cargo test --locked --offline "$@" > "$OUT/$out" 2>&1 || fail "cargo test $* (see $out)"
}
run_test e2_fixture_test.txt -p ecac-core --test cross_platform_determinism -- --nocapture
run_test e6_regressions_core.txt -p ecac-core --features audit --test fgcs_regressions -- --nocapture --test-threads=1
run_test e7_audit_store_tests.txt -p ecac-store --features audit --test audit_chain --test audit_runs
run_test e6_e7_cli_tests.txt -p ecac-cli --features audit --test fgcs_cli

# E7 lifecycle transcript (round-1 script, executed read-only; it works in a
# temporary directory that it deletes, including the node key it creates).
log "bash revision/evidence/phase3/audit_lifecycle.sh <release ecac-cli>"
bash "$R1/audit_lifecycle.sh" "$REL/ecac-cli" > "$OUT/e7_audit_lifecycle.txt" 2>&1 || fail "E7 lifecycle"

check_source end

# Comparison with the baseline run (baseline.txt).
python3 -I - "$R2" "$OUT" > "$OUT/comparison.tsv" <<'PY' || fail "comparison"
import re, sys, pathlib
r1, r2 = (pathlib.Path(p) for p in sys.argv[1:3])
def text(d, f): return (d / f).read_text(errors="replace")
def digest(t):
    m = re.search(r"baseline digest: ([0-9a-f]{64})", t); return m.group(1) if m else "-"
def counts(t): return ";".join(f"{k}={v}" for k, v in re.findall(r"decisions (\w+): (\d+)", t)) or "-"
def perms(t):
    m = re.search(r"All (\d+) permutations matched", t)
    if m: return f"all {m.group(1)} matched"
    n = len(re.findall(r"^trial \d+: ok$", t, re.M)); bad = len(re.findall(r"^trial \d+: (?!ok$)", t, re.M))
    return f"{n} ok, {bad} not ok"
def authdig(t):
    m = re.search(r"authority digest: ([0-9a-f]{64})", t); return m.group(1) if m else "-"
def mode(t):
    m = re.search(r"authority mode: (\S+)", t); return m.group(1) if m else "(not printed)"
def exits(t): return " ".join(re.findall(r"^\[exit (\d+)\]$", t, re.M))
def results(t): return "; ".join(re.findall(r"test result: (\w+\. \d+ passed; \d+ failed; \d+ ignored)", t))
def traces(t): return str(len(re.findall(r"^TRACE", t, re.M)))
rows = []
def row(trace, item, a, b, compare=True):
    rows.append((trace, item, a, b, ("same" if a == b else "DIFFERS") if compare else "info"))
pairs = [("E1", "e1_convergence.txt", "e1_convergence.txt"),
         ("E3", "e3_outcomes.txt", "e3_outcomes.txt"),
         ("E3-empty", "e3_outcomes_empty_config.txt", "e3_outcomes_empty_config.txt"),
         ("E3-norevoke", "e3_outcomes_norevoke_config.txt", "e3_outcomes_norevoke_config.txt"),
         ("E4", "e4_outcomes.txt", "e4_outcomes.txt")]
for name, f1, f2 in pairs:
    a, b = text(r1, f1), text(r2, f2)
    row(name, "state digest", digest(a), digest(b))
    row(name, "decisions", counts(a), counts(b))
    row(name, "orders", perms(a), perms(b))
    row(name, "authority digest (V2 domain binds the mode)", authdig(a), authdig(b), compare=False)
    row(name, "mode", mode(a), mode(b), compare=False)
d = text(r2, "e1_default_enforced.txt")
d1 = text(r1, "e1_default_enforced.txt")
row("E1-enforced-default", "decisions (no configuration)", counts(d1), counts(d))
row("E1-enforced-default", "state digest", digest(d1), digest(d))
def csv_rows(t): return [l for l in t.splitlines() if re.match(r"^(A|B|merged),", l)] + [l for l in t.splitlines() if l.startswith("merge order")]
a, b = text(r1, "e5_partition.csv"), text(r2, "e5_partition.csv")
for la, lb in zip(csv_rows(a), csv_rows(b)): row("E5", la.split(",")[0], la, lb)
row("E5", "row count", str(len(csv_rows(a))), str(len(csv_rows(b))))
row("E6", "core tests", results(text(r1, "e6_regressions_core.txt")), results(text(r2, "e6_regressions_core.txt")))
row("E6", "TRACE lines", traces(text(r1, "e6_regressions_core.txt")), traces(text(r2, "e6_regressions_core.txt")))
row("E6/E7", "CLI tests", results(text(r1, "e6_e7_cli_tests.txt")), results(text(r2, "e6_e7_cli_tests.txt")))
row("E7", "store tests", results(text(r1, "e7_audit_store_tests.txt")), results(text(r2, "e7_audit_store_tests.txt")))
row("E7", "lifecycle exit codes", exits(text(r1, "e7_audit_lifecycle.txt")), exits(text(r2, "e7_audit_lifecycle.txt")))
row("E2", "fixture test", results(text(r1, "e2_fixture_test.txt")), results(text(r2, "e2_fixture_test.txt")))
print("trace\titem\tbaseline\tthis_run\tcomparison")
for r in rows: print("\t".join(r))
PY
echo OK > "$OUT/STATUS"
grep -c 'DIFFERS' "$OUT/comparison.tsv" > "$OUT/differs_count.txt" || true
echo "traces written to $OUT (differences: $(cat "$OUT/differs_count.txt"))"
