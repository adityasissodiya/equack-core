#!/usr/bin/env bash
# Phase 3 evidence refresh for the FGCS revision.
#
# Usage (from the repository root):
#   revision/evidence/phase3/run_phase3.sh correctness   # traces, a few minutes
#   revision/evidence/phase3/run_phase3.sh performance   # E6/E8/E9/E12, ~10 minutes
#
# Raw outputs are written next to this script. Nothing outside this directory
# and $CARGO_TARGET_DIR is written. Seeds and environment are fixed.
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
OUT="$ROOT/revision/evidence/phase3"
mkdir -p "$OUT"

export TZ=UTC SOURCE_DATE_EPOCH=1 ECAC_TIME_MS=1000
export BINDGEN_EXTRA_CLANG_ARGS="${BINDGEN_EXTRA_CLANG_ARGS:--I/usr/lib/gcc/x86_64-linux-gnu/13/include}"
T="${CARGO_TARGET_DIR:-$ROOT/target}"
TEXP="${T}-exp"
REL="$T/release"
EXPREL="$TEXP/release"

record_platform() {
  {
    echo "date: $(date -Iseconds)"
    echo "uname: $(uname -srm)"
    lscpu | grep -E '^(Model name|CPU\(s\)|Thread\(s\) per core)' | sed 's/  */ /g'
    echo "memory: $(free -g | awk '/Mem:/ {print $2 " GiB"}')"
    echo "rustc: $(rustc --version)"
    echo "git HEAD: $(git rev-parse HEAD) (plus uncommitted revision changes)"
    echo "source digest (sha256 over crates/, experiments/*/src, Cargo.*): $(revision/tools/source_digest.sh)"
  } > "$OUT/platform-$1.txt"
}

build_all() {
  cargo build --release --locked --offline -p ecac-cli --features audit --bin ecac-cli
  cargo build --release --locked --offline -p ecac-core --bin bench_replay --bin bench_memory --bin bench_sync
  cargo build --release --locked --offline -p ecac-store --bin bench_storage
  for e in replay_permute make_policy_logs partition_sim; do
    CARGO_TARGET_DIR="$TEXP" cargo build --release --offline --manifest-path "experiments/$e/Cargo.toml"
  done
}

correctness() {
  record_platform correctness
  build_all

  # E1: delivery-order independence, concurrent workload (no GRANT/REVOKE:
  # compatibility mode), 100 random topological delivery orders.
  "$EXPREL/replay_permute" --scenario concurrent --ops 10000 --peers 8 --trials 100 --seed 42 \
    > "$OUT/e1_convergence.txt"

  # E3/E4: policy logs with their pinned authority files.
  "$EXPREL/make_policy_logs" e3 "$OUT/e3-policy.cbor" > "$OUT/e3_generate.txt"
  "$EXPREL/make_policy_logs" e4 "$OUT/e4-policy.cbor" > "$OUT/e4_generate.txt"
  ECAC_AUTHORITY="$OUT/e3-policy.cbor.authority.toml" \
    "$EXPREL/replay_permute" "$OUT/e3-policy.cbor" --trials 10 --seed 42 > "$OUT/e3_outcomes.txt"
  ECAC_AUTHORITY="$OUT/e4-policy.cbor.authority.toml" \
    "$EXPREL/replay_permute" "$OUT/e4-policy.cbor" --trials 10 --seed 42 > "$OUT/e4_outcomes.txt"

  # Authority rejection at log level: the same E3 log under (a) an empty
  # configuration and (b) a configuration without the revoke right.
  printf '# empty configuration: no control event is authorized\n' > "$OUT/e3-empty.authority.toml"
  sed 's/^revoke = true$/revoke = false/' "$OUT/e3-policy.cbor.authority.toml" > "$OUT/e3-norevoke.authority.toml"
  ECAC_AUTHORITY="$OUT/e3-empty.authority.toml" \
    "$EXPREL/replay_permute" "$OUT/e3-policy.cbor" --trials 0 > "$OUT/e3_outcomes_empty_config.txt"
  ECAC_AUTHORITY="$OUT/e3-norevoke.authority.toml" \
    "$EXPREL/replay_permute" "$OUT/e3-policy.cbor" --trials 0 > "$OUT/e3_outcomes_norevoke_config.txt"

  # E5: partition merge. The generator writes to ./docs/eval/out relative
  # to its working directory, so run it inside the evidence directory.
  mkdir -p "$OUT/e5/docs/eval/out"
  (cd "$OUT/e5" && "$EXPREL/partition_sim") > "$OUT/e5_partition.csv"

  # Regression traces (concurrency, authority, status isolation,
  # reconciliation) for E6, audit chain and audit-run lifecycle for E7.
  cargo test --locked --offline -p ecac-core --features audit --test fgcs_regressions -- --nocapture --test-threads=1 \
    > "$OUT/e6_regressions_core.txt" 2>&1
  cargo test --locked --offline -p ecac-store --features audit --test audit_chain --test audit_runs \
    > "$OUT/e7_audit_store_tests.txt" 2>&1
  cargo test --locked --offline -p ecac-cli --features audit --test fgcs_cli \
    > "$OUT/e6_e7_cli_tests.txt" 2>&1

  # Human-readable CLI transcript of the audit lifecycle on fixture K2.
  "$OUT/audit_lifecycle.sh" "$REL/ecac-cli" > "$OUT/e7_audit_lifecycle.txt" 2>&1
}

performance() {
  record_platform performance
  build_all
  # E9: full replay vs log size (hb-chain, DATA only), 5 trials per size.
  "$REL/bench_replay" --sizes 10000,20000,50000,100000,250000,500000 --trials 5 \
    --out "$OUT/e9_replay.csv" > "$OUT/e9_replay.log" 2>&1
  # E11: peak RSS. One process per size, so VmHWM belongs to that size only.
  : > "$OUT/e11_memory.csv"
  for n in 20000 100000 250000; do
    "$REL/bench_memory" --sizes "$n" --out "$OUT/e11_memory_$n.csv" >> "$OUT/e11_memory.log" 2>&1
  done
  { head -1 "$OUT/e11_memory_20000.csv"; for n in 20000 100000 250000; do tail -n +2 "$OUT/e11_memory_$n.csv"; done; } \
    > "$OUT/e11_memory.csv"
  # E10: storage growth (RocksDB store in a temporary directory).
  "$REL/bench_storage" --sizes 10000,50000,100000,500000 \
    --out "$OUT/e10_storage.csv" > "$OUT/e10_storage.log" 2>&1
  # E8: in-process three-node sync (transfer and convergence).
  "$REL/bench_sync" --out "$OUT/e8_sync_x86_64.csv" > "$OUT/e8_sync.log" 2>&1
}

case "${1:-}" in
  correctness) correctness ;;
  performance) performance ;;
  *) echo "usage: $0 correctness|performance" >&2; exit 2 ;;
esac
