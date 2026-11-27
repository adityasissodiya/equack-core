#!/usr/bin/env bash
# Build the FGCS (elsarticle) manuscript in a fresh copy and summarize the log.
#
# usage: build.sh SOURCE_DIR BUILD_DIR [MAIN]
#   SOURCE_DIR  directory that holds MAIN.tex and its files (not modified)
#   BUILD_DIR   created fresh; the build runs there
#   MAIN        TeX job name, default "equack"
#
# Sequence: pdflatex, bibtex, pdflatex, pdflatex. If SOURCE_DIR already holds
# MAIN.bbl and no MAIN.bib, bibtex is skipped (the case of the flat export).
# SOURCE_DATE_EPOCH and FORCE_SOURCE_DATE make the PDF reproducible.
set -euo pipefail
src=$(cd "$1" && pwd)
out=$2
main=${3:-equack}
rm -rf "$out"
mkdir -p "$out"
cp -a "$src"/. "$out"/
cd "$out"
rm -f "$main.pdf" "$main.aux" "$main.log" "$main.out" "$main.spl" "$main.blg"

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1795132800}   # 2026-11-20T00:00:00Z
export FORCE_SOURCE_DATE=1
latex() { pdflatex -interaction=nonstopmode -halt-on-error "$main.tex" >"pdflatex-$1.out" 2>&1; }

latex 1
if [ -f "$main.bib" ]; then
  bibtex "$main" >bibtex.out 2>&1
fi
latex 2
latex 3

log=$main.log
echo "pages:                    $(pdfinfo "$main.pdf" | awk '/^Pages/{print $2}')"
echo "errors:                   $(grep -c '^!' "$log" || true)"
echo "undefined refs/citations: $(grep -c -E 'LaTeX Warning: (Reference|Citation) .* undefined' "$log" || true)"
echo "multiply defined labels:  $(grep -c 'multiply defined' "$log" || true)"
echo "missing files:            $(grep -c -E 'File .* not found|Missing file' "$log" || true)"
echo "overfull boxes:           $(grep -c '^Overfull' "$log" || true)"
echo "underfull boxes:          $(grep -c '^Underfull' "$log" || true)"
echo "rerun requests:           $(grep -c -E 'Rerun to get|Label\(s\) may have changed' "$log" || true)"
if [ -f "$main.blg" ]; then
  echo "bibtex warnings:          $(grep -c 'Warning--' "$main.blg" || true)"
fi
echo "fonts not embedded:       $(pdffonts "$main.pdf" | awk 'NR>2 && $(NF-4)=="no"' | wc -l)"
echo "LaTeX/package/class warnings:"
grep -E '^(LaTeX|Package|Class) [A-Za-z]* ?Warning|^LaTeX Font Warning' "$log" \
  | sed -E 's/ on input line [0-9]+\.?//' | sort | uniq -c | sort -rn || true
