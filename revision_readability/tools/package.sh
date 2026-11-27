#!/usr/bin/env bash
# Build the authoritative manuscript, package it for Overleaf, and rebuild the
# package in a fresh directory. Usage: tools/package.sh <scratch-dir>
# Reads revision_jisa/manuscript/work (never modifies study code or evidence).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$ROOT/revision_jisa/manuscript/work"
OUT="$ROOT/revision_readability/output"
SCRATCH="${1:?scratch dir}"
NAME="EQuack_JISA_Overleaf_2026-11-25_readability"
PDFNAME="EQuack_JISA_2026-11-25_readability.pdf"
# Figure 5 is TikZ since 2026-11-27; vc-validation-trustview-composite.pdf is no longer used.
FILES=(equack.tex equack.bib elsarticle.cls elsarticle-num.bst highlights.txt
       dag-set-union.drawio.pdf gossip-sync.drawio.pdf graphical-abstract.drawio.pdf
       topo-linearization.drawio.pdf userFacingJourney-composite.pdf
       AUTHOR_BIOGRAPHIES.tex aditya-bio.jpg eric-bio.jpg johan-bio.png ulf-bio.jpg)

# 1. Fresh build of the working copy (pdfLaTeX + BibTeX, no stale .bbl).
B="$SCRATCH/pkg-build"; rm -rf "$B"; mkdir -p "$B"
for f in "${FILES[@]}"; do cp "$WORK/$f" "$B/"; done
(cd "$B" && latexmk -pdf -interaction=nonstopmode -halt-on-error equack.tex > latexmk.out 2>&1)
cp "$B/equack.pdf" "$WORK/equack.pdf"; cp "$B/equack.bbl" "$WORK/equack.bbl"

# 2. Package: project files at the ZIP root, fresh .bbl, compiled PDF.
P="$SCRATCH/pkg/$NAME"; rm -rf "$SCRATCH/pkg"; mkdir -p "$P"
for f in "${FILES[@]}"; do cp "$WORK/$f" "$P/"; done
cp "$B/equack.bbl" "$P/"; cp "$B/equack.pdf" "$P/$PDFNAME"
mkdir -p "$OUT"; rm -f "$OUT/$NAME.zip"
(cd "$P" && zip -q -X -r "$OUT/$NAME.zip" .)

# 3. Unpack into a fresh directory and rebuild without the working directory.
U="$SCRATCH/pkg-unzip"; rm -rf "$U"; mkdir -p "$U"
(cd "$U" && unzip -q "$OUT/$NAME.zip" && rm -f equack.bbl &&
 latexmk -pdf -interaction=nonstopmode -halt-on-error equack.tex > latexmk.out 2>&1)
echo "zip:      $OUT/$NAME.zip ($(sha256sum "$OUT/$NAME.zip" | cut -c1-16))"
echo "pages:    $(pdfinfo "$U/equack.pdf" | awk '/^Pages/{print $2}') (clean-room rebuild)"
echo "warnings: $(grep -c -E 'LaTeX Warning|Overfull|Underfull' "$U/equack.log" || true) LaTeX; bibtex: $(grep -c -i 'warning--' "$U/equack.blg" || true)"
cmp -s <(pdftotext "$U/equack.pdf" -) <(pdftotext "$B/equack.pdf" -) && echo "text:     clean-room PDF text identical to packaged PDF" || echo "text:     DIFFERS from packaged PDF"
