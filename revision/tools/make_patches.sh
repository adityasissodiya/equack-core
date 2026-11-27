#!/usr/bin/env bash
# Write reviewable patches for the revision without touching the git index.
#   revision/patches/01-code-tests-docs.patch   tracked changes + new code/test/fixture files
#   revision/patches/02-manuscript-technical.patch  baseline -> snapshots/equack.technical.tex (+ bib)
#   revision/patches/03-manuscript-ste.patch        technical -> snapshots/equack.ste.tex
#   revision/patches/04-manuscript-format.patch     ste -> current equack.tex
# Stages whose snapshot does not exist yet are skipped.
set -euo pipefail
ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
cd "$ROOT"
P=revision/patches
S=revision/snapshots
M=EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay
B=revision/baseline/manuscript
mkdir -p "$P"

# 01: code, tests, docs, experiments, fixtures.
{
  git diff --binary HEAD -- . ":(exclude)$M" ":(exclude)revision"
  git ls-files --others --exclude-standard -- crates experiments results tools docs \
    | LC_ALL=C sort | while IFS= read -r f; do
        git diff --binary --no-index /dev/null "$f" || true
      done
} > "$P/01-code-tests-docs.patch"

stage() { # name from to
  if [ -f "$2" ] && [ -f "$3" ]; then
    (diff -u --label "a/$M/equack.tex" --label "b/$M/equack.tex" "$2" "$3" || true) > "$P/$1"
  fi
}
stage 02-manuscript-technical.patch "$B/equack.tex" "$S/equack.technical.tex"
if [ -f "$S/equack.technical.bib" ]; then
  (diff -u --label "a/$M/equack.bib" --label "b/$M/equack.bib" "$B/equack.bib" "$S/equack.technical.bib" || true) >> "$P/02-manuscript-technical.patch"
fi
stage 03-manuscript-ste.patch "$S/equack.technical.tex" "$S/equack.ste.tex"
stage 04-manuscript-format.patch "$S/equack.ste.tex" "$M/equack.tex"
ls -l "$P"
