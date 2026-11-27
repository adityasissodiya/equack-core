#!/usr/bin/env bash
# Write revision/patches/04-manuscript-format.patch (formatting stage only) and
# verify it. Patches 01-03 are not touched.
#
# Base:   revision/fgcs-format/pre-format/manuscript/  (the working manuscript at
#         the start of the formatting task; its equack.tex and equack.bib are the
#         output of patches 01-03)
# Target: the formatted working manuscript directory.
# equack.pdf (build output) is excluded from both sides. Binary files (the three
#         composite PDFs) are in git binary-patch form, so `git apply` recreates them.
#
# Verification: (1) apply to a copy of the base and compare with the target;
#               (2) `git apply --check -R` against the working tree.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
M=EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay
PRE=revision/fgcs-format/pre-format/manuscript
OUT=revision/patches/04-manuscript-format.patch
tmp=$(mktemp -d "${TMPDIR:-/tmp}/fmtpatch.XXXXXX")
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
Stage 04: IEEEtran -> elsarticle formatting for FGCS (formatting only).

Base: revision/fgcs-format/pre-format/manuscript/, the working manuscript at the
start of the formatting task (2026-11-20). Its equack.tex and equack.bib are the
output of patches 01-03; its diagram PDFs are the redacted ones of the technical
stage. equack.pdf (build output) is not part of this patch.

Apply from the repository root on top of that base:  git apply 04-manuscript-format.patch
New binary files (three composite PDFs) are in git binary form. The three
composites can also be rebuilt from the added diagrams/*-composite.tex files.
Details: revision/fgcs-format/FORMATTING_REPORT.md

EOF
  # git diff --no-index names both sides "a/new/..." for an added file.
  sed -e '/^diff --git /s#^diff --git a/\(old\|new\)/#diff --git a/#' \
      -e '/^diff --git /s# b/\(old\|new\)/# b/#' \
      -e 's#^--- a/\(old\|new\)/#--- a/#' \
      -e 's#^+++ b/\(old\|new\)/#+++ b/#' "$tmp/raw.patch"
} > "$OUT"

# (1) apply to a fresh copy of the base and compare with the target
mkdir -p "$tmp/verify"
rsync -a --exclude equack.pdf "$PRE/" "$tmp/verify/$M/"
(cd "$tmp/verify" && git apply --whitespace=nowarn "$OLDPWD/$OUT")
diff -r "$tmp/verify/$M" "$tmp/new/$M"
echo "verified: base + 04 patch == formatted manuscript (equack.pdf excluded)"

# (2) the patch is exactly the difference present in the working tree
git apply --check -R --whitespace=nowarn "$OUT"
echo "verified: patch reverse-applies cleanly to the working tree"

echo "files in patch:"
grep '^diff --git ' "$OUT" | sed 's#^diff --git a/\(.*\) b/.*#  \1#'
echo "size: $(wc -c < "$OUT") bytes, sha256 $(sha256sum "$OUT" | cut -c1-16)..."
