#!/usr/bin/env bash
# Round-2 baseline capture (Phase 0). Records the starting state of the dirty
# worktree and stores the bytes of every modified-tracked and untracked file in
# a recoverable tar snapshot with a per-file SHA-256 manifest.
#
# Usage (repository root):  bash revision_round2/tools/capture_baseline.sh
# Writes only under revision_round2/baseline/. Refuses to overwrite an
# existing snapshot. Does not change Git configuration, the index or HEAD.
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"
OUT="revision_round2/baseline"
mkdir -p "$OUT"
if [ -e "$OUT/worktree_snapshot.tar.gz" ]; then
  echo "refusing to overwrite $OUT/worktree_snapshot.tar.gz" >&2
  exit 1
fi
export LC_ALL=C

# 1. Identity of HEAD and branch.
{
  echo "HEAD: $(git rev-parse HEAD)"
  echo "subject: $(git log -1 --format=%s HEAD)"
  echo "branch at capture: $(git branch --show-current)"
  echo "captured: $(date -Iseconds)"
} > "$OUT/HEAD.txt"

# 2. Worktree status (two views: default and content-only).
git status --porcelain=v1 --untracked-files=all -- . ':(exclude)revision_round2' > "$OUT/status_porcelain.txt"
git -c core.fileMode=false status --porcelain=v1 --untracked-files=all -- . ':(exclude)revision_round2' > "$OUT/status_porcelain_nofilemode.txt"
git diff --summary HEAD | grep -c 'mode change' > "$OUT/mode_change_count.txt" || true

# 3. Tracked-content diff (worktree vs HEAD, binary-safe) and staged diff.
git diff --binary HEAD > "$OUT/tracked_vs_HEAD.diff"
git diff --cached --binary > "$OUT/staged.diff"
git diff --stat HEAD > "$OUT/tracked_vs_HEAD.stat"

# 4. File inventories.
git ls-files -m > "$OUT/modified_tracked.txt"
git ls-files -d > "$OUT/deleted_tracked.txt"
git ls-files --others --exclude-standard -- . ':(exclude)revision_round2' > "$OUT/untracked.txt"
git ls-files | grep '/target/' > "$OUT/tracked_build_outputs.txt" || true

# 5. Snapshot of modified (non-deleted) tracked files plus untracked files.
grep -vxF -f "$OUT/deleted_tracked.txt" "$OUT/modified_tracked.txt" > "$OUT/.mod_present.txt" || true
cat "$OUT/.mod_present.txt" "$OUT/untracked.txt" | sort -u > "$OUT/snapshot_filelist.txt"
rm -f "$OUT/.mod_present.txt"
tr '\n' '\0' < "$OUT/snapshot_filelist.txt" | xargs -0 sha256sum > "$OUT/snapshot_manifest.sha256"
tar --null -T <(tr '\n' '\0' < "$OUT/snapshot_filelist.txt") -czf "$OUT/worktree_snapshot.tar.gz"
sha256sum "$OUT/worktree_snapshot.tar.gz" > "$OUT/worktree_snapshot.tar.gz.sha256"
sha256sum "$OUT/snapshot_manifest.sha256" > "$OUT/snapshot_manifest.sha256.sha256"

# 6. Historical evidence source digest (definition unchanged).
bash revision/tools/source_digest.sh > "$OUT/source_digest_v1.txt"

# 7. Manuscript hashes.
find EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay -type f -print0 \
  | sort -z | xargs -0 sha256sum > "$OUT/manuscript_files.sha256"

# 8. Ignored-test inventory (#[ignore] attributes in workspace and experiments).
grep -rn --include='*.rs' -A3 '#\[ignore' crates experiments 2>/dev/null \
  | grep -v '/target/' > "$OUT/ignored_tests.txt" || true

# 9. Toolchain and platform.
{
  echo "uname: $(uname -srm)"
  lscpu | grep -E '^(Model name|CPU\(s\)|Thread\(s\) per core|CPU max MHz|CPU min MHz)' | sed 's/  */ /g'
  echo "memory: $(free -g | awk '/Mem:/ {print $2 " GiB"}')"
  echo "scaling_governor(cpu0): $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
  echo "intel_pstate no_turbo: $(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || echo n/a)"
  echo "rustc: $(rustc --version)"
  echo "cargo: $(cargo --version)"
  echo "rust-toolchain.toml: $(tr '\n' ' ' < rust-toolchain.toml)"
  echo "gcc include dir: $(gcc -print-file-name=include 2>/dev/null || echo n/a)"
  echo "libclang: $(ls /usr/lib/llvm-*/lib/libclang.so.1 2>/dev/null | tr '\n' ' ')"
  echo "pdflatex: $(pdflatex --version 2>/dev/null | head -1)"
  echo "bibtex: $(bibtex --version 2>/dev/null | head -1)"
  echo "python3: $(python3 --version 2>&1)"
} > "$OUT/toolchain.txt"

echo "baseline captured under $OUT"
