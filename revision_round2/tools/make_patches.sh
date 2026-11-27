#!/usr/bin/env bash
# Round-2 patches against the preserved round-2 baseline, with verification.
#
# Baseline tree = `git archive <HEAD>` minus the 6 tracked deletions in
# revision_round2/baseline/deleted_tracked.txt, overlaid with
# revision_round2/baseline/worktree_snapshot.tar.gz (verified against
# snapshot_manifest.sha256). Current tree = the working tree (tracked and
# untracked, not ignored). Paths are grouped:
#   01-round2-code-tests.patch  crates/, experiments/ (sources and manifests),
#                               Cargo.toml, Cargo.lock, rust-toolchain.toml
#   02-round2-docs.patch        README.md, docs/
# Paths under revision_round2/ are delivered as files, not as patches. The
# tracked build outputs under experiments/*/target/ are excluded. The
# manuscript patch is made separately (Phase 6).
#
# Verification: each patch is applied with `git apply` to a fresh copy of
# the baseline, and the resulting files of its group must equal the working
# tree byte for byte (SHA-256), including new and deleted files.
#
# Usage: make_patches.sh <new-output-dir> <scratch-dir>
set -euo pipefail
OUT="${1:?usage: make_patches.sh <new-output-dir> <scratch-dir>}"
SCR="${2:?usage: make_patches.sh <new-output-dir> <scratch-dir>}"
OUT="$(realpath -m -- "$OUT")"
SCR="$(realpath -m -- "$SCR")"
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
B="$ROOT/revision_round2/baseline"
[ -e "$OUT" ] && { echo "refusing to reuse $OUT" >&2; exit 2; }
[ -e "$SCR" ] && { echo "refusing to reuse $SCR" >&2; exit 2; }
case "$(realpath -m "$SCR")/" in "$ROOT"/*) echo "scratch dir must be outside the repository" >&2; exit 2 ;; esac
mkdir -p "$OUT" "$SCR"
HEAD_ID="$(awk '/^HEAD:/{print $2}' "$B/HEAD.txt")"
git cat-file -e "$HEAD_ID^{commit}"

make_baseline() {
  local dir="$1"
  mkdir -p "$dir"
  git archive "$HEAD_ID" | tar -x -C "$dir"
  while IFS= read -r f; do [ -n "$f" ] && rm -f -- "$dir/$f"; done < "$B/deleted_tracked.txt"
  tar -xzf "$B/worktree_snapshot.tar.gz" -C "$dir"
  (cd "$dir" && sha256sum --quiet -c "$B/snapshot_manifest.sha256")
}

# A Git repository in scratch holding baseline (commit) and current (index).
W="$SCR/work"
make_baseline "$W"
git -C "$W" init -q
git -C "$W" -c user.name=baseline -c user.email=baseline@invalid add -A -f
git -C "$W" -c user.name=baseline -c user.email=baseline@invalid commit -q -m baseline

in_scope() { grep -E '^(crates/|experiments/|Cargo\.toml$|Cargo\.lock$|rust-toolchain\.toml$|README\.md$|docs/)' | grep -Ev '(^|/)target/'; }
# Current files in scope, from the working tree.
git ls-files -co --exclude-standard | in_scope | LC_ALL=C sort -u > "$SCR/current_files.txt"
# Baseline files in scope (to detect deletions).
git -C "$W" ls-files | in_scope | LC_ALL=C sort -u > "$SCR/baseline_files.txt"
# Replace the in-scope part of the work tree with the current files.
while IFS= read -r f; do rm -f -- "$W/$f"; done < "$SCR/baseline_files.txt"
while IFS= read -r f; do
  [ -f "$f" ] || continue
  mkdir -p "$W/$(dirname "$f")"; cp -p -- "$f" "$W/$f"
done < "$SCR/current_files.txt"
git -C "$W" add -A -f

group_paths() {
  case "$1" in
    01) echo "crates experiments Cargo.toml Cargo.lock rust-toolchain.toml" ;;
    02) echo "README.md docs" ;;
  esac
}
declare -A NAME=([01]="01-round2-code-tests.patch" [02]="02-round2-docs.patch")
for g in 01 02; do
  # shellcheck disable=SC2046
  git -C "$W" diff --cached --binary --full-index -M -- $(group_paths $g) \
    ':(exclude,glob)experiments/*/target/**' > "$OUT/${NAME[$g]}"
  git -C "$W" diff --cached --stat=200 -M -- $(group_paths $g) \
    ':(exclude,glob)experiments/*/target/**' > "$OUT/${NAME[$g]%.patch}.stat"
done

# Verify: apply each patch to a fresh baseline and compare its group.
V="$SCR/verify"
make_baseline "$V"
for g in 01 02; do
  (cd "$V" && git apply --whitespace=nowarn "$OUT/${NAME[$g]}")
done
fails=0
while IFS= read -r f; do
  [ -f "$f" ] || continue
  if ! cmp -s -- "$f" "$V/$f"; then echo "MISMATCH $f" >&2; fails=$((fails+1)); fi
done < "$SCR/current_files.txt"
while IFS= read -r f; do
  if ! grep -qxF -- "$f" "$SCR/current_files.txt" && [ -e "$V/$f" ]; then
    echo "NOT DELETED $f" >&2; fails=$((fails+1))
  fi
done < "$SCR/baseline_files.txt"
[ "$fails" -eq 0 ] || { echo "verification failed: $fails" >&2; exit 1; }

sha256sum "$OUT"/*.patch > "$OUT/patches.sha256"
{
  echo "baseline_head $HEAD_ID"
  echo "baseline_snapshot_sha256 $(cut -d' ' -f1 < "$B/worktree_snapshot.tar.gz.sha256")"
  echo "verified $(date -u +%Y-%m-%dT%H:%M:%SZ): each patch applied to a fresh baseline; all in-scope files equal the working tree; deleted files absent"
} > "$OUT/verification.txt"
echo "patches written to $OUT"
