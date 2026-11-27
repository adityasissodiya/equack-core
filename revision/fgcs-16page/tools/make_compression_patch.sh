#!/usr/bin/env bash
# Write revision/patches/05-manuscript-16page.patch (16-page stage only) and verify it,
# together with the chain of patches 04 and 05. Patches 01-04 are not changed.
#
# Base:   revision/fgcs-16page/pre-compression/manuscript/ (the 17-page FGCS-formatted
#         manuscript at the start of the 16-page task)
# Target: the working manuscript directory. equack.pdf (build output) is excluded.
#
# Verification: (1) base + 05 == working manuscript;
#               (2) `git apply --check -R` against the working tree;
#               (3) pre-format snapshot + 04 == base, so 04 then 05 lead from the
#                   IEEE manuscript to the working manuscript.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
M=EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay
PRE=revision/fgcs-16page/pre-compression/manuscript
FMT=revision/fgcs-format/pre-format/manuscript
OUT=revision/patches/05-manuscript-16page.patch
tmp=$(mktemp -d "${TMPDIR:-/tmp}/p05.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/old" "$tmp/new"
rsync -a --exclude equack.pdf "$PRE/" "$tmp/old/$M/"
rsync -a --exclude equack.pdf "$M/" "$tmp/new/$M/"
status=0
(cd "$tmp" && git -c core.quotepath=false diff --no-index --binary --no-renames --full-index old new) \
  > "$tmp/raw.patch" || status=$?
[ "$status" -eq 1 ] || { echo "git diff failed or found no change (status $status)" >&2; exit 1; }

{
  cat <<'EOF'
Stage 05: reduce the FGCS manuscript from 17 to 16 pages (layout and one redundant figure).

Base: revision/fgcs-16page/pre-compression/manuscript/, the 17-page FGCS-formatted
manuscript at the start of the 16-page task (2026-11-20), i.e. the result of
patch 04. equack.pdf (build output) is not part of this patch.

Apply from the repository root on top of that base:  git apply 05-manuscript-16page.patch
Steps (revision/fgcs-16page/CHANGELOG.md): biography macro column breaks; no
float-only columns for Tables 10-13 and Figures 3-4 ([!htbp] -> [!htb]); removal
A of the former Figure 3 (user-facing journey), which restated Figure 2. Removals
B, C and D were not needed. The removed figure is kept in the base snapshot.

EOF
  sed -e '/^diff --git /s#^diff --git a/\(old\|new\)/#diff --git a/#' \
      -e '/^diff --git /s# b/\(old\|new\)/# b/#' \
      -e 's#^--- a/\(old\|new\)/#--- a/#' \
      -e 's#^+++ b/\(old\|new\)/#+++ b/#' "$tmp/raw.patch"
} > "$OUT"

# (1) base + 05 == working manuscript
mkdir -p "$tmp/v1"
rsync -a --exclude equack.pdf "$PRE/" "$tmp/v1/$M/"
(cd "$tmp/v1" && git apply --whitespace=nowarn "$OLDPWD/$OUT")
diff -r "$tmp/v1/$M" "$tmp/new/$M"
echo "verified: pre-compression + 05 == working manuscript (equack.pdf excluded)"

# (2) the patch is exactly the difference present in the working tree
git apply --check -R --whitespace=nowarn "$OUT"
echo "verified: 05 reverse-applies cleanly to the working tree"

# (3) chain: pre-format + 04 == pre-compression base
mkdir -p "$tmp/v2"
rsync -a --exclude equack.pdf "$FMT/" "$tmp/v2/$M/"
(cd "$tmp/v2" && git apply --whitespace=nowarn "$OLDPWD/revision/patches/04-manuscript-format.patch")
diff -r "$tmp/v2/$M" "$tmp/old/$M"
echo "verified: pre-format + 04 == pre-compression base, so 04 then 05 reproduce the working manuscript"

echo "files in patch:"
grep '^diff --git ' "$OUT" | sed 's#^diff --git a/\(.*\) b/.*#  \1#'
echo "size: $(wc -c < "$OUT") bytes, sha256 $(sha256sum "$OUT" | cut -c1-16)..."
