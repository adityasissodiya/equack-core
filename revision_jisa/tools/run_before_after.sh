#!/usr/bin/env bash
# Round 3 (JISA referee comment 7): DATA-only replay cost before and after
# the bounded ancestor check of the CRDT step. The response to the referee
# reports this comparison; the paper's cost table does not use it. This
# script is outside the v3 source manifest.
#
# Builds gen_policy_fixture and bench_policy_replay twice (release, --locked,
# --offline):
#   before  from <before-commit>, exported with `git archive` into a
#           temporary directory; its v3 source identifier, computed there by
#           its own source_manifest.sh, must equal <before-source-id>;
#   after   from the working tree; its identifier must equal the frozen
#           source named by FROZEN_ID_FILE in experiments.conf.
# For each size (--sizes, default SIZES of experiments.conf) and each shape
# of experiments.conf, both generators write the DATA-only fixture
# (explicit legacy-compat mode), and the two fixtures must be identical.
# The before harness and then the after harness time it, one process each,
# with TRIALS timed trials after WARMUP warm-ups (experiments.conf). Both
# must reach the same state and decision digests. Every generator and
# harness process runs under `taskset -c <cpu>`, the CPU that
# `run_experiments.sh --pin-cpu` names.
#
# Usage (repository root):
#   bash revision_jisa/tools/run_before_after.sh <new-output-dir> <before-commit> <before-source-id> [--sizes "N ..."]
# Environment: CARGO_TARGET_DIR (default ${TMPDIR:-/tmp}/equack-jisa-target)
# for the after build; the before build uses a temporary target directory.
set -uo pipefail

OUT="${1:?usage: run_before_after.sh <new-output-dir> <before-commit> <before-source-id> [--sizes \"N ...\"]}"
BEFORE_COMMIT="${2:?missing <before-commit>}"
BEFORE_ID="${3:?missing <before-source-id>}"
shift 3
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
# shellcheck source=experiments.conf
source revision_jisa/tools/experiments.conf
while [ $# -gt 0 ]; do
  case "$1" in
    --sizes) SIZES="$2"; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
if [ -e "$OUT" ]; then
  echo "refusing to reuse existing output directory: $OUT" >&2
  exit 2
fi
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
LOG="$OUT/commands.log"
log() { printf '%s\n' "$*" | tee -a "$LOG"; }
fail() {
  log "FAILED: $*"
  echo "FAILED" > "$OUT/STATUS"
  exit 1
}
echo "RUNNING" > "$OUT/STATUS"

PIN_CPU="$(bash revision_jisa/tools/run_experiments.sh --pin-cpu)" || fail "pin CPU"
PIN=(taskset -c "$PIN_CPU")
FROZEN_FILE="$ROOT/${FROZEN_ID_FILE:-revision_jisa/evidence/FROZEN_SOURCE_ID}"
AFTER_ID="$(bash revision_jisa/tools/source_manifest.sh --id)"
[ -f "$FROZEN_FILE" ] && [ "$(cat "$FROZEN_FILE")" = "$AFTER_ID" ] \
  || fail "working-tree source $AFTER_ID is not the frozen source ($FROZEN_FILE)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/equack-before-after.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/src"
git archive "$BEFORE_COMMIT" Cargo.toml Cargo.lock rust-toolchain.toml crates experiments revision_jisa/tools \
  | tar -x -C "$WORK/src" || fail "export $BEFORE_COMMIT"
GOT_BEFORE_ID="$(cd "$WORK/src" && git init -q && LC_ALL=C bash revision_jisa/tools/source_manifest.sh --id)"
[ "$GOT_BEFORE_ID" = "$BEFORE_ID" ] || fail "before source $GOT_BEFORE_ID differs from $BEFORE_ID"
{
  echo "before: commit $(git rev-parse "$BEFORE_COMMIT") source_id v3 $GOT_BEFORE_ID"
  echo "after: working tree (HEAD $(git rev-parse HEAD)) source_id v3 $AFTER_ID (frozen: $FROZEN_FILE)"
} > "$OUT/sources.txt"
{
  echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "kernel: $(uname -srvm)"
  lscpu 2>/dev/null | grep -E '^(Model name|CPU\(s\))' || true
  echo "pinned CPU: $PIN_CPU (${PIN[*]}); affinity seen: $("${PIN[@]}" grep Cpus_allowed_list /proc/self/status | awk '{print $2}')"
  CF="/sys/devices/system/cpu/cpu$PIN_CPU/cpufreq"
  echo "CPU $PIN_CPU governor: $(cat "$CF/scaling_governor" 2>/dev/null || echo n/a); EPP: $(cat "$CF/energy_performance_preference" 2>/dev/null || echo n/a)"
  echo "CPU $PIN_CPU scaling_min/max kHz: $(cat "$CF/scaling_min_freq" 2>/dev/null || echo n/a)/$(cat "$CF/scaling_max_freq" 2>/dev/null || echo n/a)"
  echo "intel_pstate/no_turbo: $(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo n/a) (0 = turbo enabled)"
  echo "note: governor and frequency limits as found (changing them needs root)"
  echo "config: SEED=$SEED SIZES='$SIZES' SHAPES='$SHAPES' TRIALS=$TRIALS WARMUP=$WARMUP"
  rustc -V; cargo -V
  echo "load before: $(cat /proc/loadavg)"
} > "$OUT/environment.txt" 2>&1

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/equack-jisa-target}"
if [ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]; then
  GCC_INC="$(gcc -print-file-name=include 2>/dev/null || true)"
  [ -n "$GCC_INC" ] && [ -f "$GCC_INC/stddef.h" ] && export BINDGEN_EXTRA_CLANG_ARGS="-I$GCC_INC"
fi
AREL="$CARGO_TARGET_DIR/release"
BREL="$WORK/target-before/release"
log "+ cargo build (before, $BEFORE_COMMIT) and cargo build (after, working tree) > build.log"
(cd "$WORK/src" && CARGO_TARGET_DIR="$WORK/target-before" cargo build --release --locked --offline -p ecac-core \
  --bin gen_policy_fixture --bin bench_policy_replay) > "$OUT/build.log" 2>&1 || fail "before build"
cargo build --release --locked --offline -p ecac-core --bin gen_policy_fixture --bin bench_policy_replay \
  >> "$OUT/build.log" 2>&1 || fail "after build"
{
  (cd "$BREL" && sha256sum gen_policy_fixture bench_policy_replay | sed 's/$/ (before)/')
  (cd "$AREL" && sha256sum gen_policy_fixture bench_policy_replay | sed 's/$/ (after)/')
} > "$OUT/binaries.sha256"

mkdir -p "$OUT/fixtures"
for size in $SIZES; do
  for shape in $SHAPES; do
    name="data-only-$shape-$size"
    for side in before after; do
      rel="$BREL"; [ "$side" = after ] && rel="$AREL"
      log "+ ${PIN[*]} gen_policy_fixture ($side) --kind data-only --shape $shape --data $size --seed $SEED"
      "${PIN[@]}" "$rel/gen_policy_fixture" --kind data-only --shape "$shape" --data "$size" --seed "$SEED" \
        --out "$WORK/fx-$side/$name" > /dev/null 2>&1 || fail "generate $name ($side)"
    done
    for f in ops.cbor authority.toml expected.tsv manifest.json; do
      cmp -s "$WORK/fx-before/$name/$f" "$WORK/fx-after/$name/$f" || fail "$name: $f differs between the generators"
    done
    (cd "$WORK/fx-after/$name" && sha256sum ops.cbor authority.toml expected.tsv manifest.json) > "$OUT/fixtures/$name.sha256"
    for side in before after; do
      rel="$BREL"; [ "$side" = after ] && rel="$AREL"
      mkdir -p "$OUT/$side"
      log "+ ${PIN[*]} bench_policy_replay ($side) --case $name --trials $TRIALS --warmup $WARMUP"
      "${PIN[@]}" "$rel/bench_policy_replay" --fixture "$WORK/fx-after/$name" --case "$name" \
        --trials "$TRIALS" --warmup "$WARMUP" --out-dir "$OUT/$side/$name" > "$OUT/$side/$name.log" 2>&1 \
        || fail "replay $name ($side)"
      log "  exit=0"
    done
    rm -rf "$WORK/fx-before/$name" "$WORK/fx-after/$name"
  done
done

python3 -I - "$OUT" > "$OUT/summary.md" <<'PY' || fail "summary"
import csv, statistics, sys, pathlib
out = pathlib.Path(sys.argv[1])
rows = []
def load(side, name):
    with (out / side / name / "trials.csv").open() as f:
        return list(csv.DictReader(f))
names = sorted({p.name for p in (out / "after").iterdir() if p.is_dir()},
               key=lambda n: (n.split("-")[2], int(n.split("-")[3])))
print("# DATA-only replay before and after the bounded ancestor check\n")
print((out / "sources.txt").read_text())
print("Each cell: median of the timed trials, with the minimum and maximum, in ms. "
      "Growth: median divided by the median at the smallest size of the same shape and side.\n")
print("| shape | DATA | before ms (min-max) | after ms (min-max) | before/after | before growth | after growth | digests equal |")
print("|---|---:|---:|---:|---:|---:|---:|---|")
base = {}
lines = []
for n in names:
    shape, size = n.split("-")[2], int(n.split("-")[3])
    b, a = load("before", n), load("after", n)
    bm = [int(t["replay_us"]) / 1000 for t in b]
    am = [int(t["replay_us"]) / 1000 for t in a]
    same = {(t["state_digest"], t["decisions_digest"]) for t in b} == {(t["state_digest"], t["decisions_digest"]) for t in a}
    if not same:
        print(f"DIGESTS DIFFER for {n}", file=sys.stderr)
        sys.exit(1)
    mb, ma = statistics.median(bm), statistics.median(am)
    base.setdefault(shape, (mb, ma))
    print(f"| {shape} | {size} | {mb:.1f} ({min(bm):.1f}-{max(bm):.1f}) | {ma:.1f} ({min(am):.1f}-{max(am):.1f}) | "
          f"{mb / ma:.2f} | {mb / base[shape][0]:.2f} | {ma / base[shape][1]:.2f} | {same} |")
    lines.append([shape, size, f"{mb:.3f}", f"{min(bm):.3f}", f"{max(bm):.3f}", f"{ma:.3f}", f"{min(am):.3f}",
                  f"{max(am):.3f}", b[0]["state_digest"], b[0]["decisions_digest"]])
with (out / "before_after.csv").open("w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["shape", "data_events", "before_ms_median", "before_ms_min", "before_ms_max", "after_ms_median",
                "after_ms_min", "after_ms_max", "state_digest", "decisions_digest"])
    w.writerows(lines)
PY
log "# finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "OK" > "$OUT/STATUS"
