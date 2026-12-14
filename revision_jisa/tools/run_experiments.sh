#!/usr/bin/env bash
# JISA measurement driver (replay rules v4). Adapted from
# revision_round2/tools/run_experiments.sh: new paths, scheme-v3 source
# manifest, and Part D (bench_adversarial, self-checking attack scenarios).
#
# Writes one NEW run directory revision_jisa/evidence/<run-id>/ and never
# touches earlier runs or historical evidence. Steps:
#   1. source identity: v3 source manifest (source_manifest.sh), Git HEAD,
#      worktree status
#   2. environment: CPU, frequency control, kernel, toolchain, memory,
#      filesystem of the run directory
#   3. release build (--locked --offline, external CARGO_TARGET_DIR) and
#      binary SHA-256 values; the source identifier is re-checked afterwards
#   4. Part A: fixtures (generated outside the repository), one
#      bench_policy_replay process per case; hb-chain digest cross-check
#      against bench_replay
#   5. Part B: bench_sync partition scenario (in-process)
#   6. Part C: alternating audit-disabled / audited processes with a fresh
#      audit directory each, then a CLI cross-check (audit-record followed by
#      audit-verify-full, which must exit 0)
#   7. Part D: bench_adversarial (forged and stale evidence; panics if an
#      expectation fails)
#   8. aggregation (aggregate.py) into <run-dir>/summary/
# Any failed step stops the run with exit status 1 and STATUS=FAILED; the
# outputs written so far are kept. Cases run serially; do not run builds or
# other benchmarks at the same time.
#
# Round 3 (2026-12-11): every benchmark process of parts A-D runs under
# `taskset -c <PIN_CPU>`, one hardware thread of a performance core
# (experiments.conf); environment.txt records the affinity, the governor and
# the frequency limits of that CPU. Final runs compare the source with the
# frozen identifier in FROZEN_ID_FILE (experiments.conf). A run id may name a
# folder inside an existing run folder (for example jisa-round3-1/experiments).
# `run_experiments.sh --pin-cpu` prints the CPU that the runs use and exits.
#
# Usage (repository root):
#   bash revision_jisa/tools/run_experiments.sh <run-id> [--parts A,B,C,D]
#   bash revision_jisa/tools/run_experiments.sh <run-id> --pilot \
#       [--sizes "N ..."] [--shapes "..."] [--trials N] [--audit-trials N] [--parts A,B,C,D]
# Overrides of experiments.conf are accepted only with --pilot; pilot runs
# are marked PILOT and are not final measurements.
#
# Environment: CARGO_TARGET_DIR (default ${TMPDIR:-/tmp}/equack-jisa-target),
# EQUACK_JISA_FIXTURE_ROOT (default ${TMPDIR:-/tmp}/equack-jisa-fixtures).
set -uo pipefail

RUN_ID="${1:?usage: run_experiments.sh <run-id> [--pilot] [--parts A,B,C,D] ...}"
shift
case "$RUN_ID" in
  /*|*..*|.*|*/|*//*|"") echo "run-id must be a relative name without '..'" >&2; exit 2 ;;
esac

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
# shellcheck source=experiments.conf
source revision_jisa/tools/experiments.conf

# ------------------------------------------------------------ pinning
# expand_cpus "0-3,8" prints "0 1 2 3 8".
expand_cpus() {
  local part out=()
  local -a parts
  IFS=',' read -ra parts <<< "$1"
  for part in "${parts[@]}"; do
    if [[ "$part" == *-* ]]; then
      for ((c = ${part%-*}; c <= ${part#*-}; c++)); do out+=("$c"); done
    elif [ -n "$part" ]; then
      out+=("$part")
    fi
  done
  echo "${out[@]}"
}
PCORE_FILE=/sys/devices/cpu_core/cpus
PCORES="$(cat "$PCORE_FILE" 2>/dev/null || true)"
if [ "$PIN_CPU" = "auto" ]; then
  [ -n "$PCORES" ] || { echo "no $PCORE_FILE: set PIN_CPU in experiments.conf" >&2; exit 2; }
  SIBLINGS0=" $(expand_cpus "$(cat /sys/devices/system/cpu/cpu0/topology/thread_siblings_list 2>/dev/null || echo 0)") "
  PIN_CPU=""
  for c in $(expand_cpus "$PCORES"); do
    case "$SIBLINGS0" in *" $c "*) continue ;; esac
    PIN_CPU="$c"
    break
  done
  [ -n "$PIN_CPU" ] || PIN_CPU="$(expand_cpus "$PCORES" | cut -d' ' -f1)"
fi
if [ -n "$PCORES" ]; then
  case " $(expand_cpus "$PCORES") " in
    *" $PIN_CPU "*) ;;
    *) echo "PIN_CPU=$PIN_CPU is not a performance core ($PCORE_FILE: $PCORES)" >&2; exit 2 ;;
  esac
fi
PIN=(taskset -c "$PIN_CPU")
if [ "$RUN_ID" = "--pin-cpu" ]; then
  echo "$PIN_CPU"
  exit 0
fi

PILOT=0
PARTS="A,B,C,D"
OVERRIDES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --pilot) PILOT=1 ;;
    --parts) PARTS="$2"; shift ;;
    --sizes) SIZES="$2"; OVERRIDES+=("sizes=$2"); shift ;;
    --shapes) SHAPES="$2"; OVERRIDES+=("shapes=$2"); shift ;;
    --trials) TRIALS="$2"; OVERRIDES+=("trials=$2"); shift ;;
    --audit-trials) AUDIT_TRIALS="$2"; OVERRIDES+=("audit_trials=$2"); shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [ "${#OVERRIDES[@]}" -gt 0 ] && [ "$PILOT" -ne 1 ]; then
  echo "configuration overrides need --pilot (final runs use experiments.conf)" >&2
  exit 2
fi

RUN_DIR="$ROOT/revision_jisa/evidence/$RUN_ID"
if [ -e "$RUN_DIR" ]; then
  echo "refusing to reuse existing run directory: $RUN_DIR" >&2
  exit 2
fi
FIXTURE_ROOT="${EQUACK_JISA_FIXTURE_ROOT:-${TMPDIR:-/tmp}/equack-jisa-fixtures}/$RUN_ID"
if [ -e "$FIXTURE_ROOT" ]; then
  echo "refusing to reuse existing fixture directory: $FIXTURE_ROOT" >&2
  exit 2
fi
mkdir -p "$RUN_DIR" "$FIXTURE_ROOT"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/equack-jisa-target}"
if [ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]; then
  GCC_INC="$(gcc -print-file-name=include 2>/dev/null || true)"
  if [ -n "$GCC_INC" ] && [ -f "$GCC_INC/stddef.h" ]; then
    export BINDGEN_EXTRA_CLANG_ARGS="-I$GCC_INC"
  fi
fi
REL="$CARGO_TARGET_DIR/release"

LOG="$RUN_DIR/commands.log"
log() { printf '%s\n' "$*" | tee -a "$LOG"; }
fail() {
  log "FAILED: $*"
  echo "FAILED" > "$RUN_DIR/STATUS"
  exit 1
}
# run_to <output-file> <description> <command...>: log the command, run it
# with stdout and stderr in <output-file>, require exit 0.
run_to() {
  local outf="$1" what="$2"; shift 2
  log "+ $(printf '%q ' "$@")> $(printf '%q' "$outf") 2>&1"
  "$@" > "$outf" 2>&1
  local code=$?
  log "  exit=$code ($what)"
  [ "$code" -eq 0 ] || fail "$what (exit $code; see $outf)"
}
has_part() { case ",$PARTS," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

echo "RUNNING" > "$RUN_DIR/STATUS"
if [ "$PILOT" -eq 1 ]; then
  {
    echo "PILOT EVIDENCE: harness smoke/pilot run, not a final measurement."
    echo "overrides: ${OVERRIDES[*]:-none}"
  } > "$RUN_DIR/PILOT.txt"
fi
log "# run $RUN_ID started $(date -u +%Y-%m-%dT%H:%M:%SZ) pilot=$PILOT parts=$PARTS"
log "# config: SEED=$SEED SIZES='$SIZES' SHAPES='$SHAPES' KINDS='$KINDS' TRIALS=$TRIALS WARMUP=$WARMUP SYNC_SEED=$SYNC_SEED AUDIT_DATA=$AUDIT_DATA AUDIT_TRIALS=$AUDIT_TRIALS PIN_CPU=$PIN_CPU FROZEN_ID_FILE=${FROZEN_ID_FILE:-}"
cp revision_jisa/tools/experiments.conf "$RUN_DIR/experiments.conf"

# ------------------------------------------------------------ 1. source identity
bash revision_jisa/tools/source_manifest.sh --out "$RUN_DIR/source_manifest_v3.txt" > "$RUN_DIR/source_id.txt" \
  || fail "source manifest"
SOURCE_ID="$(cat "$RUN_DIR/source_id.txt")"
# Final runs must measure the frozen source (FROZEN_ID_FILE, experiments.conf).
FROZEN_FILE="$ROOT/${FROZEN_ID_FILE:-revision_jisa/evidence/FROZEN_SOURCE_ID}"
if [ "$PILOT" -ne 1 ]; then
  [ -f "$FROZEN_FILE" ] || fail "no frozen source identifier ($FROZEN_FILE); final runs need a frozen source"
  [ "$(cat "$FROZEN_FILE")" = "$SOURCE_ID" ] || fail "source $SOURCE_ID differs from the frozen source $(cat "$FROZEN_FILE")"
fi
git rev-parse HEAD > "$RUN_DIR/git_head.txt"
git status --porcelain=v1 --untracked-files=all > "$RUN_DIR/git_status.txt"
log "# source_id v3: $SOURCE_ID (HEAD $(cat "$RUN_DIR/git_head.txt"))"

# ------------------------------------------------------------ 2. environment
{
  echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel: $(uname -srvm)"
  echo "--- lscpu"
  lscpu 2>/dev/null | grep -E '^(Model name|Architecture|CPU\(s\)|Thread|Core|Socket|CPU max MHz|CPU min MHz)' || true
  echo "--- frequency control"
  echo "scaling_driver: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_driver 2>/dev/null || echo n/a)"
  echo "governors (count per value):"
  cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null | sort | uniq -c || echo "  n/a"
  echo "energy_performance_preference (count per value):"
  cat /sys/devices/system/cpu/cpu*/cpufreq/energy_performance_preference 2>/dev/null | sort | uniq -c || echo "  n/a"
  echo "intel_pstate/no_turbo: $(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo n/a) (0 = turbo enabled)"
  echo "cpufreq/boost: $(cat /sys/devices/system/cpu/cpufreq/boost 2>/dev/null || echo n/a)"
  echo "--- pinning"
  echo "performance cores ($PCORE_FILE): ${PCORES:-n/a}"
  echo "efficiency cores (/sys/devices/cpu_atom/cpus): $(cat /sys/devices/cpu_atom/cpus 2>/dev/null || echo n/a)"
  echo "pinned CPU: $PIN_CPU (every benchmark process of parts A-D runs under: ${PIN[*]})"
  echo "thread siblings of CPU $PIN_CPU: $(cat /sys/devices/system/cpu/cpu$PIN_CPU/topology/thread_siblings_list 2>/dev/null || echo n/a)"
  echo "affinity seen by a pinned process: $("${PIN[@]}" grep Cpus_allowed_list /proc/self/status | awk '{print $2}')"
  CF="/sys/devices/system/cpu/cpu$PIN_CPU/cpufreq"
  echo "CPU $PIN_CPU governor: $(cat "$CF/scaling_governor" 2>/dev/null || echo n/a)"
  echo "CPU $PIN_CPU energy_performance_preference: $(cat "$CF/energy_performance_preference" 2>/dev/null || echo n/a)"
  echo "CPU $PIN_CPU scaling_min_freq/scaling_max_freq kHz: $(cat "$CF/scaling_min_freq" 2>/dev/null || echo n/a)/$(cat "$CF/scaling_max_freq" 2>/dev/null || echo n/a)"
  echo "CPU $PIN_CPU cpuinfo_min_freq/cpuinfo_max_freq kHz: $(cat "$CF/cpuinfo_min_freq" 2>/dev/null || echo n/a)/$(cat "$CF/cpuinfo_max_freq" 2>/dev/null || echo n/a)"
  echo "uid: $(id -u)"
  if [ "$(id -u)" -ne 0 ]; then
    echo "note: changing the governor or the frequency limits needs root; this run used them as found (governor and EPP above, turbo as above)."
  fi
  echo "note: the CPU frequency was not fixed; results include its variance. Other processes were not excluded from CPU $PIN_CPU or its sibling."
  echo "--- memory"
  free -b 2>/dev/null | head -2 || true
  echo "--- toolchain"
  rustc -vV 2>/dev/null
  cargo -V 2>/dev/null
  echo "--- run directory filesystem"
  findmnt -no SOURCE,FSTYPE,OPTIONS --target "$RUN_DIR" 2>/dev/null || true
  echo "--- fixture directory filesystem"
  findmnt -no SOURCE,FSTYPE,OPTIONS --target "$FIXTURE_ROOT" 2>/dev/null || true
  echo "--- block devices"
  lsblk -dno NAME,MODEL,ROTA,TRAN 2>/dev/null | grep -v '^loop' || true
  echo "--- load before measurements"
  cat /proc/loadavg
} > "$RUN_DIR/environment.txt" 2>&1

# ------------------------------------------------------------ 3. build
BUILD_LOG="$RUN_DIR/build.log"
log "+ cargo build --release --locked --offline (core, store+audit, cli+audit) > build.log"
cargo build --release --locked --offline -p ecac-core \
  --bin gen_policy_fixture --bin bench_policy_replay --bin bench_sync --bin bench_replay \
  --bin bench_adversarial > "$BUILD_LOG" 2>&1 \
  || fail "build ecac-core binaries (see build.log)"
cargo build --release --locked --offline -p ecac-store --features audit --bin bench_audit_cost >> "$BUILD_LOG" 2>&1 \
  || fail "build bench_audit_cost (see build.log)"
cargo build --release --locked --offline -p ecac-cli --features audit >> "$BUILD_LOG" 2>&1 \
  || fail "build ecac-cli (see build.log)"
(cd "$REL" && sha256sum gen_policy_fixture bench_policy_replay bench_sync bench_replay bench_adversarial \
  bench_audit_cost ecac-cli) \
  > "$RUN_DIR/binaries.sha256" || fail "hash binaries"
[ "$(bash revision_jisa/tools/source_manifest.sh --id)" = "$SOURCE_ID" ] || fail "source changed during the build"

# ------------------------------------------------------------ 4. Part A
if has_part A; then
  mkdir -p "$RUN_DIR/A/fixtures"
  gen() { # gen <kind> <shape> <size>
    local name="$1-$2-$3"
    run_to "$RUN_DIR/A/fixtures/$name.gen.txt" "generate $name" "${PIN[@]}" "$REL/gen_policy_fixture" --kind "$1" \
      --shape "$2" --data "$3" --seed "$SEED" --out "$FIXTURE_ROOT/$name"
    cp "$FIXTURE_ROOT/$name/manifest.json" "$RUN_DIR/A/fixtures/$name.manifest.json"
    (cd "$FIXTURE_ROOT/$name" && sha256sum ops.cbor authority.toml expected.tsv manifest.json) \
      > "$RUN_DIR/A/fixtures/$name.sha256"
  }
  measure() { # measure <kind> <shape> <size>
    local name="$1-$2-$3"
    run_to "$RUN_DIR/A/$name.log" "replay $name" "${PIN[@]}" "$REL/bench_policy_replay" --fixture "$FIXTURE_ROOT/$name" \
      --case "$name" --trials "$TRIALS" --warmup "$WARMUP" --out-dir "$RUN_DIR/A/$name"
  }
  for size in $SIZES; do
    for shape in $SHAPES; do
      for kind in $KINDS; do
        gen "$kind" "$shape" "$size"
        measure "$kind" "$shape" "$size"
      done
    done
    gen hb-chain chain "$size"
    measure hb-chain chain "$size"
    # The hb-chain fixture must be bench_replay's historical workload.
    run_to "$RUN_DIR/A/bench_replay_crosscheck_$size.log" "bench_replay cross-check $size" \
      "${PIN[@]}" "$REL/bench_replay" --sizes "$size" --trials 1 --out "$RUN_DIR/A/bench_replay_crosscheck_$size.csv"
    want="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"]["state_digest"])' \
      "$RUN_DIR/A/hb-chain-chain-$size/validation.json")"
    got="$(tail -n 1 "$RUN_DIR/A/bench_replay_crosscheck_$size.csv" | cut -d, -f5)"
    if [ -n "$want" ] && [ "$want" = "$got" ]; then
      log "# hb-chain $size state digest equals bench_replay: $got"
    else
      fail "hb-chain $size digest '$want' differs from bench_replay '$got'"
    fi
  done
  cat /proc/loadavg > "$RUN_DIR/A/loadavg_after.txt"
fi

# ------------------------------------------------------------ 5. Part B
if has_part B; then
  run_to "$RUN_DIR/B.log" "bench_sync" "${PIN[@]}" "$REL/bench_sync" --out-dir "$RUN_DIR/B" --seed "$SYNC_SEED"
fi

# ------------------------------------------------------------ 6. Part C
if has_part C; then
  mkdir -p "$RUN_DIR/C/fixtures"
  CF="$FIXTURE_ROOT/audit-policy-chain-$AUDIT_DATA"
  run_to "$RUN_DIR/C/fixtures/audit-policy-chain-$AUDIT_DATA.gen.txt" "generate audit fixture" \
    "${PIN[@]}" "$REL/gen_policy_fixture" --kind policy --shape chain --data "$AUDIT_DATA" --seed "$SEED" --out "$CF"
  cp "$CF/manifest.json" "$RUN_DIR/C/fixtures/audit-policy-chain-$AUDIT_DATA.manifest.json"
  for t in $(seq 1 "$AUDIT_TRIALS"); do
    sync
    run_to "$RUN_DIR/C/disabled-$t.log" "audit disabled trial $t" "${PIN[@]}" "$REL/bench_audit_cost" --fixture "$CF" \
      --variant disabled --trial "$t" --out "$RUN_DIR/C/disabled-$t.json"
    sync
    run_to "$RUN_DIR/C/audited-$t.log" "audit persistent trial $t" "${PIN[@]}" "$REL/bench_audit_cost" --fixture "$CF" \
      --variant audited --trial "$t" --audit-dir "$RUN_DIR/C/audit/trial-$t" --out "$RUN_DIR/C/audited-$t.json"
  done
  # CLI cross-check in a scratch directory outside the run directory: the
  # CLI sink stores a generated node private key in its audit directory,
  # which must not enter the evidence.
  W="$FIXTURE_ROOT/cli-check"
  mkdir -p "$W"
  run_to "$RUN_DIR/C/cli_op_append.log" "cli op-append" "${PIN[@]}" "$REL/ecac-cli" op-append --db "$W/db" "$CF/ops.cbor"
  run_to "$RUN_DIR/C/cli_audit_record.log" "cli audit-record" "${PIN[@]}" env ECAC_AUTHORITY="$CF/authority.toml" \
    ECAC_AUDIT_DIR="$W/audit" "$REL/ecac-cli" audit-record --db "$W/db"
  run_to "$RUN_DIR/C/cli_audit_verify.log" "cli audit-verify-full" "${PIN[@]}" env ECAC_AUTHORITY="$CF/authority.toml" \
    ECAC_AUDIT_DIR="$W/audit" "$REL/ecac-cli" audit-verify-full --db "$W/db"
  # The CLI run must use enforced mode and reach the harness's state digest.
  cli_state="$(grep -o 'state=[0-9a-f]\{64\}' "$RUN_DIR/C/cli_audit_record.log" | tail -n 1 | cut -d= -f2)"
  harness_state="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["result"]["state_digest"])' \
    "$RUN_DIR/C/disabled-1.json")"
  grep -q 'mode=enforced' "$RUN_DIR/C/cli_audit_record.log" || fail "CLI audit-record did not use enforced mode"
  grep -q '^OK: latest run' "$RUN_DIR/C/cli_audit_verify.log" || fail "CLI audit-verify-full did not verify"
  if [ -n "$cli_state" ] && [ "$cli_state" = "$harness_state" ]; then
    log "# CLI audit-record state digest equals the harness: $cli_state"
  else
    fail "CLI state digest '$cli_state' differs from harness '$harness_state'"
  fi
fi

# ------------------------------------------------------------ 7. Part D
if has_part D; then
  mkdir -p "$RUN_DIR/D"
  run_to "$RUN_DIR/D/bench_adversarial.log" "bench_adversarial" "${PIN[@]}" "$REL/bench_adversarial" \
    --out "$RUN_DIR/D/adversarial.csv"
fi

# ------------------------------------------------------------ 8. aggregate
[ "$(bash revision_jisa/tools/source_manifest.sh --id)" = "$SOURCE_ID" ] || fail "source changed during the run"
run_to "$RUN_DIR/aggregate.log" "aggregate" python3 -I revision_jisa/tools/aggregate.py "$RUN_DIR"
log "# run $RUN_ID finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "OK" > "$RUN_DIR/STATUS"
