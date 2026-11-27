#!/usr/bin/env bash
# Mutation check for the Phase 2 trust specification tests
# (crates/core/tests/round2_trust.rs).
#
# For each mutation, the script temporarily changes ONE trust rule in
# crates/core/src/trustview.rs, runs the trust tests, and records which tests
# fail. A useful specification test must fail under the mutation of the rule
# it names. The original file is restored after every mutation and on any
# exit, and its SHA-256 is checked at the end.
#
# Usage (repository root):
#   bash revision_round2/tools/mutation_check_trust.sh <new-output-dir>
#
# The script never commits and never touches files other than trustview.rs
# (temporarily) and the output directory. Build output goes to
# $CARGO_TARGET_DIR (default ${TMPDIR:-/tmp}/equack-r2-target).
set -uo pipefail

OUT="${1:?usage: mutation_check_trust.sh <new-output-dir>}"
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
if [ -e "$OUT" ]; then
  echo "refusing to reuse existing output directory: $OUT" >&2
  exit 2
fi
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/equack-r2-target}"
if [ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ]; then
  GCC_INC="$(gcc -print-file-name=include 2>/dev/null || true)"
  if [ -n "$GCC_INC" ] && [ -f "$GCC_INC/stddef.h" ]; then
    export BINDGEN_EXTRA_CLANG_ARGS="-I$GCC_INC"
  fi
fi

SRC="crates/core/src/trustview.rs"
BACKUP="$OUT/trustview.rs.orig"
cp "$SRC" "$BACKUP"
ORIG_SHA="$(sha256sum "$SRC" | cut -d' ' -f1)"
echo "original $SRC sha256 $ORIG_SHA" > "$OUT/summary.txt"

restore() {
  cp "$BACKUP" "$SRC"
}
trap restore EXIT

# apply <id>: replace exactly one occurrence of OLD by NEW (from the python
# table below); fails if OLD does not occur exactly once.
apply() {
  python3 - "$SRC" "$1" <<'PY'
import sys
path, mid = sys.argv[1], sys.argv[2]
M = {
 "M1_issuer_key_last_wins": (
  "if let Some(existing) = by_kid.get(key_id) {",
  "if let Some(existing) = by_kid.get(key_id).filter(|_| false) {"),
 "M2_lowest_complete_version": (
  "status_lists.insert((iss, list_id), sl);",
  "status_lists.entry((iss, list_id)).or_insert(sl);"),
 "M3_key_selection_min": (
  ".max_by(|a, b| match a.activated_at_ms.cmp(&b.activated_at_ms) {",
  ".min_by(|a, b| match a.activated_at_ms.cmp(&b.activated_at_ms) {"),
 "M4_missing_chunk_is_revoked": (
  "        let chunk = match sl.chunks.get(&(chunk_idx as u32)) {\n            Some(c) => c,\n            None => return false,\n        };",
  "        let chunk = match sl.chunks.get(&(chunk_idx as u32)) {\n            Some(c) => c,\n            None => return true,\n        };"),
 "M5_first_chunk_kept": (
  "entry.chunks.insert(*chunk_index, chunk_bytes.clone());",
  "entry.chunks.entry(*chunk_index).or_insert_with(|| chunk_bytes.clone());"),
 "M6_digest_conflict_accepted": (
  "if entry.bitset_sha256 != *bitset_sha256 {",
  "if false && entry.bitset_sha256 != *bitset_sha256 {"),
 "M7_trust_right_not_checked": (
  "if !op.verify() || !authority.may_publish_trust(&op.header.author_pk, issuer_id) {",
  "if !op.verify() || (false && !authority.may_publish_trust(&op.header.author_pk, issuer_id)) {"),
}
old, new = M[mid]
s = open(path).read()
n = s.count(old)
if n != 1:
    sys.exit(f"{mid}: pattern occurs {n} times, expected 1")
open(path, "w").write(s.replace(old, new, 1))
PY
}

printf 'mutation\texit\tfailed_tests\n' > "$OUT/summary.tsv"
ALL_OK=1
for M in M1_issuer_key_last_wins M2_lowest_complete_version M3_key_selection_min \
         M4_missing_chunk_is_revoked M5_first_chunk_kept M6_digest_conflict_accepted \
         M7_trust_right_not_checked; do
  restore
  if ! apply "$M"; then
    echo "could not apply $M" | tee -a "$OUT/summary.txt"
    ALL_OK=0
    continue
  fi
  cargo test --no-fail-fast -p ecac-core --test round2_trust --locked --offline \
    > "$OUT/$M.log" 2>&1
  code=$?
  failed="$(grep -E '^test .* FAILED$' "$OUT/$M.log" | sed -E 's/^test (.*) \.\.\. FAILED$/\1/' | sort | paste -sd, -)"
  printf '%s\t%s\t%s\n' "$M" "$code" "${failed:-<none>}" >> "$OUT/summary.tsv"
  echo "$M exit=$code failed=${failed:-<none>}"
  # A mutation that compiles but is not detected is a finding, not an error
  # of this script; a compile failure (no test lines) is an error.
  if ! grep -qE '^test result:' "$OUT/$M.log"; then
    echo "$M: no test result (compile error?)" | tee -a "$OUT/summary.txt"
    ALL_OK=0
  fi
done

restore
trap - EXIT
NOW_SHA="$(sha256sum "$SRC" | cut -d' ' -f1)"
echo "restored $SRC sha256 $NOW_SHA" >> "$OUT/summary.txt"
if [ "$NOW_SHA" != "$ORIG_SHA" ]; then
  echo "ERROR: $SRC not restored" | tee -a "$OUT/summary.txt"
  exit 1
fi
# Unmodified control run.
cargo test --no-fail-fast -p ecac-core --test round2_trust --locked --offline > "$OUT/control.log" 2>&1
code=$?
echo "control (unmodified) exit=$code" | tee -a "$OUT/summary.txt"
[ "$code" -eq 0 ] || ALL_OK=0
[ "$ALL_OK" -eq 1 ]
