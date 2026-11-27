#!/usr/bin/env bash
# Reproduce the FGCS formatting stage end to end and record the evidence in
# revision/fgcs-format/checks/. Run from anywhere inside the repository.
#
#  1. build the three figure composites (byte-reproducible)
#  2. regenerate equack.tex from the pre-format snapshot (convert_to_elsarticle.py)
#  3. build the working manuscript; install equack.pdf next to it
#  4. diagnostic builds with the author's \hbadness/\vbadness/\vfuzz lines removed
#     (pre-format IEEE manuscript and formatted manuscript), to show what they hide
#  5. content-preservation check
#  6. flat export, ZIP, clean-room builds from the ZIP (with and without BibTeX,
#     paranoid file access), text and pixel comparison with the working build;
#     the clean-room PDF becomes EQuack_FGCS.pdf
#  7. revision/patches/04-manuscript-format.patch, with verification
#
# Experiment code, inputs, configurations and evidence are not touched; check with
# protected_manifest.sh. Nothing is committed.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
cd "$root"
# The 16-page stage (revision/fgcs-16page/) builds on this stage's output. This script
# regenerates the 17-page equack.tex and export, so it stops unless asked explicitly.
if [ -d revision/fgcs-16page/pre-compression ] && [ "${FGCS_FORMAT_STAGE_ONLY:-0}" != 1 ]; then
  echo "revision/fgcs-16page/ exists: run revision/fgcs-16page/tools/run_all.sh instead." >&2
  echo "Set FGCS_FORMAT_STAGE_ONLY=1 to rebuild the 17-page formatting stage on purpose." >&2
  exit 1
fi
M=EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay
F=revision/fgcs-format
T=$F/tools
C=$F/checks
work=$(mktemp -d "${TMPDIR:-/tmp}/fgcs-format.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$C"
export SOURCE_DATE_EPOCH=1795132800 FORCE_SOURCE_DATE=1   # 2026-11-20T00:00:00Z

echo "== 1. composites"
"$T/build_composites.sh" "$M" | tee "$C/composites.txt"

echo "== 2. convert"
python3 "$T/convert_to_elsarticle.py"

echo "== 3. build working manuscript"
"$T/build.sh" "$M" "$work/repo" | tee "$C/build-working.txt"
cp "$work/repo/equack.pdf" "$M/equack.pdf"
cp "$work/repo/equack.log" "$C/equack-working.log"
cp "$work/repo/equack.blg" "$C/equack-working.blg"
pdffonts "$M/equack.pdf" > "$C/fonts.txt"
pdfinfo "$M/equack.pdf" > "$C/pdfinfo.txt"

echo "== 4. diagnostic builds (badness reporting restored)"
diag() {   # $1 source dir, $2 name
  rsync -a --exclude equack.pdf "$1/" "$work/$2-src/"
  sed -i -e 's/^\\hbadness=10000$/% diagnostic: default \\hbadness/' \
         -e 's/^\\vbadness=10000$/% diagnostic: default \\vbadness/' \
         -e 's/^\\vfuzz=2pt$/% diagnostic: default \\vfuzz/' "$work/$2-src/equack.tex"
  [ "$(grep -c '^% diagnostic: default' "$work/$2-src/equack.tex")" -eq 3 ]
  "$T/build.sh" "$work/$2-src" "$work/$2" > "$work/$2.summary"
  python3 - "$work/$2/equack.log" "$2" <<'EOF'
import re, sys
log = open(sys.argv[1], encoding="latin-1").read()
bad = [int(b) for b in re.findall(r"Underfull \\hbox \(badness (\d+)\)", log)]
print(f"{sys.argv[2]}: underfull hbox lines={len(bad)} (badness 10000: {sum(1 for b in bad if b >= 10000)}), "
      f"underfull vbox={len(re.findall(r'Underfull .vbox', log))}, "
      f"overfull={len(re.findall(r'^Overfull', log, re.M))}")
EOF
}
{ diag "$F/pre-format/manuscript" ieee-preformat; diag "$M" elsarticle-formatted; } | tee "$C/diagnostic-badness.txt"

echo "== 5. content preservation"
python3 "$T/check_preservation.py" "$F/pre-format/manuscript" "$M" "$work/repo" | tee "$C/preservation.txt"

echo "== 6. export"
python3 "$T/export_flat.py" "$M" "$work/repo/equack.bbl" "$F/export/EQuack_FGCS_Source" "$F/export/PATH_MAP.tsv"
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
      "$T/build.sh" "$work/zip/$s" "$work/zip/$d"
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
    echo "byte differences (qpdf-normalized strings):"
    qpdf --qdf --object-streams=disable --static-id "$work/zip/$d/equack.pdf" "$work/a.pdf"
    qpdf --qdf --object-streams=disable --static-id "$work/repo/equack.pdf" "$work/b.pdf"
    diff <(strings "$work/a.pdf") <(strings "$work/b.pdf") | grep '^[<>]' | sed -E 's/[^[:print:]]//g' \
      | awk '/^[<>] [0-9]{10} [0-9]{5} [nf] *$/ {x++; next}
             /^[<>] [0-9]+ *$/ {s++; next}
             {sub(/\/PTEX\.FileName \(.*\)/, "/PTEX.FileName (embedded image path)"); o[$0]++}
             END {printf "  xref offset lines: %d; startxref lines: %d\n", x, s;
                  for (k in o) printf "  %d x %s\n", o[k], k}' | sort || true
  done
  cmp "$work/zip/full/equack.bbl" "$work/zip/unzipped/equack.bbl" && echo "BibTeX regenerates the shipped .bbl byte for byte"
} | tee "$C/export-cleanroom.txt"
cp "$work/zip/full/equack.pdf" "$F/EQuack_FGCS.pdf"

echo "== 7. patch 04"
"$T/make_format_patch.sh" | tee "$C/patch04.txt"

echo "done: $F/EQuack_FGCS.pdf ($(pdfinfo "$F/EQuack_FGCS.pdf" | awk '/^Pages/{print $2}') pages), $F/EQuack_FGCS_Source.zip"
