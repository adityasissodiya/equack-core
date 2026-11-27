#!/usr/bin/env bash
# Reproduce the 16-page stage end to end and record the evidence in
# revision/fgcs-16page/checks/. Run from anywhere inside the repository.
#
#  1. regenerate equack.tex from the 17-page snapshot (compress.py, retained steps)
#  2. build the working manuscript; install equack.pdf next to it; one extra
#     pdflatex pass must not change the text (stable references and floats)
#  3. build the pre-compression snapshot (reference for the checks)
#  4. content check (check_compression.py)
#  5. update the submission export (revision/fgcs-format/export/, PATH_MAP.tsv,
#     EQuack_FGCS_Source.zip); clean-room builds from the ZIP with and without
#     BibTeX; text and pixel comparison; the clean-room PDF becomes
#     revision/fgcs-format/EQuack_FGCS.pdf
#  6. revision/patches/05-manuscript-16page.patch with verification of 04 and 05
#
# Code, configurations, tests, experiment inputs and evidence are not touched (check
# with protected_manifest.sh). Nothing is committed.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
M=EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay
S=revision/fgcs-16page
F=revision/fgcs-format
T=$S/tools
C=$S/checks
B=$F/tools/build.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/fgcs-16page.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$C"
export SOURCE_DATE_EPOCH=1795132800 FORCE_SOURCE_DATE=1   # 2026-11-20T00:00:00Z

echo "== 1. compress"
python3 "$T/compress.py"

echo "== 2. build working manuscript"
"$B" "$M" "$work/repo" | tee "$C/build-working.txt"
cp "$work/repo/equack.pdf" "$M/equack.pdf"
cp "$work/repo/equack.log" "$C/equack-working.log"
cp "$work/repo/equack.blg" "$C/equack-working.blg"
pdffonts "$M/equack.pdf" > "$C/fonts.txt"
pdfinfo "$M/equack.pdf" > "$C/pdfinfo.txt"
{
  echo "independent page counts: pdfinfo $(awk '/^Pages/{print $2}' "$C/pdfinfo.txt"), qpdf $(qpdf --show-npages "$M/equack.pdf")"
  rsync -a "$work/repo/" "$work/extra/"
  (cd "$work/extra" && pdflatex -interaction=nonstopmode -halt-on-error equack.tex > /dev/null)
  echo "extra pdflatex pass: pages $(pdfinfo "$work/extra/equack.pdf" | awk '/^Pages/{print $2}'), text unchanged: $(cmp -s <(pdftotext -layout "$work/extra/equack.pdf" -) <(pdftotext -layout "$work/repo/equack.pdf" -) && echo yes || echo NO)"
} | tee "$C/stability.txt"

echo "== 3. build pre-compression snapshot"
"$B" "$S/pre-compression/manuscript" "$work/pre" > "$work/pre.summary"
echo "pre-compression rebuild reproduces its PDF text: $(cmp -s <(pdftotext -layout "$work/pre/equack.pdf" -) <(pdftotext -layout "$S/pre-compression/manuscript/equack.pdf" -) && echo yes || echo NO)"

echo "== 4. content check"
python3 "$T/check_compression.py" "$S/pre-compression/manuscript" "$M" "$work/repo" "$work/pre" | tee "$C/compression-check.txt"

echo "== 5. export"
python3 "$F/tools/export_flat.py" "$M" "$work/repo/equack.bbl" "$F/export/EQuack_FGCS_Source" "$F/export/PATH_MAP.tsv"
rm -f "$F/EQuack_FGCS_Source.zip"
(cd "$F/export/EQuack_FGCS_Source" && TZ=UTC touch -d "@$SOURCE_DATE_EPOCH" -- * \
  && LC_ALL=C ls -1 | TZ=UTC zip -X -D -q ../../EQuack_FGCS_Source.zip -@)
mkdir -p "$work/zip/unzipped"
unzip -q "$F/EQuack_FGCS_Source.zip" -d "$work/zip/unzipped"
[ "$(find "$work/zip/unzipped" -mindepth 1 -type d | wc -l)" -eq 0 ]
rsync -a "$work/zip/unzipped/" "$work/zip/bblonly-src/"
rm "$work/zip/bblonly-src/equack.bib"
{
  echo "archive: $F/EQuack_FGCS_Source.zip  sha256 $(sha256sum "$F/EQuack_FGCS_Source.zip" | cut -d' ' -f1)"
  unzip -l "$F/EQuack_FGCS_Source.zip"
  for v in unzipped:full bblonly-src:bblonly; do
    s=${v%%:*}; d=${v##*:}
    echo "-- clean-room build '$d' (openin_any=p, openout_any=p, no TEXINPUTS)"
    env -u TEXINPUTS -u BIBINPUTS -u BSTINPUTS openin_any=p openout_any=p \
      "$B" "$work/zip/$s" "$work/zip/$d"
    echo "independent page count (qpdf): $(qpdf --show-npages "$work/zip/$d/equack.pdf")"
    echo "text identical to working build: $(cmp -s <(pdftotext -layout "$work/zip/$d/equack.pdf" -) \
      <(pdftotext -layout "$work/repo/equack.pdf" -) && echo yes || echo NO)"
    mkdir -p "$work/px-$d"
    pdftoppm -r 100 -png "$work/zip/$d/equack.pdf" "$work/px-$d/e"
    pdftoppm -r 100 -png "$work/repo/equack.pdf" "$work/px-$d/r"
    tot=0
    for f in "$work/px-$d"/e-*.png; do
      b=$(basename "$f")
      n=$(compare -metric AE "$f" "$work/px-$d/r-${b#e-}" null: 2>&1 || true)
      n=${n%% *}; tot=$((tot + ${n%%.*}))
    done
    echo "pixels differing from working build (all pages, 100 dpi): $tot"
  done
  cmp "$work/zip/full/equack.bbl" "$work/zip/unzipped/equack.bbl" && echo "BibTeX regenerates the shipped .bbl byte for byte"
} | tee "$C/export-cleanroom.txt"
cp "$work/zip/full/equack.pdf" "$F/EQuack_FGCS.pdf"

echo "== 6. patch 05"
"$T/make_compression_patch.sh" | tee "$C/patch05.txt"

echo "done: $F/EQuack_FGCS.pdf ($(qpdf --show-npages "$F/EQuack_FGCS.pdf") pages), $F/EQuack_FGCS_Source.zip"
