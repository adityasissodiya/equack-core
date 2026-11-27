#!/usr/bin/env bash
# Rebuild every deliverable of the readability revision from durable inputs.
#   tools/finalize.sh <scratch-dir>
# 1. Extract the baseline equack.tex from baseline/manuscript-work-baseline.tar.gz
#    and check its hash.
# 2. Assemble the revision (tools/assemble.py + tools/equack.tpl) and run the
#    preservation check (checks/preservation.py); stop on failure.
# 3. Install it as revision_jisa/manuscript/work/equack.tex (the single
#    authoritative copy) and write the source diff to diff/.
# 4. Package the Overleaf ZIP and rebuild it in a fresh directory (tools/package.sh).
# Study code, tests, fixtures and evidence are never read or written here.
set -euo pipefail
R="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$R/.." && pwd)"
WORK="$ROOT/revision_jisa/manuscript/work"
SCRATCH="${1:?scratch dir}"
BASE_SHA=5f4aab7f65c1496041de7018eea40f194c9b18f4c34ce9b3b71fdbb2a56744ed

T="$SCRATCH/finalize"; rm -rf "$T"; mkdir -p "$T"
tar -xzf "$R/baseline/manuscript-work-baseline.tar.gz" -C "$T" work/equack.tex
BASE="$T/work/equack.tex"
echo "$BASE_SHA  $BASE" | sha256sum -c --quiet

python3 -I "$R/tools/assemble.py" "$BASE" "$R/tools/equack.tpl" "$T/equack.tex"
python3 -I "$R/checks/preservation.py" "$BASE" "$T/equack.tex" > "$R/checks/preservation_report.txt" \
  || { echo "preservation check FAILED; see checks/preservation_report.txt"; exit 1; }
echo "preservation: PASS (checks/preservation_report.txt)"

# Figure files: contents against the baseline. Only Figures 2, 4, 5 and 7 may differ.
# Figure 5: tools/fig5_fix.py overlays the author's export the same way (no source).
# Since 2026-11-27 the paper draws Figure 5 in TikZ (tools/fig5_trustview.tex), so the
# composite stays in the manuscript directory unused and is left out of the ZIP.
# Figure 2: tools/fig2_fix.py relabels the permission check's outcomes in the TeX
# overlay composite of the FGCS stage (no draw.io source exists).
# Figure 7: the author supplied its draw.io source; tools/fig7_fix.py and
# tools/drawio2svg.py rebuild it. Figure 4: no source exists; tools/fig4_fix.py
# edits the author's PDF through an Inkscape SVG round trip.
fig_expected() {
  case "$1" in
    graphical-abstract.drawio.pdf) echo "Figure 7 fix, tools/fig7_fix.py";;
    gossip-sync.drawio.pdf) echo "Figure 4 fix, tools/fig4_fix.py";;
    userFacingJourney-composite.pdf) echo "Figure 2 fix, tools/fig2_fix.py";;
    vc-validation-trustview-composite.pdf) echo "Figure 5 fix, tools/fig5_fix.py";;
    *) return 1;;
  esac
}
(
  echo "Figure files in the manuscript directory against the baseline snapshot"
  bad=0
  for f in $(tar -tzf "$R/baseline/manuscript-work-baseline.tar.gz" | grep -E '^work/[^/]+\.(pdf|png|jpg)$' | grep -v '^work/equack\.pdf$'); do
    n="${f#work/}"
    a=$(tar -xzOf "$R/baseline/manuscript-work-baseline.tar.gz" "$f" | sha256sum | cut -c1-16)
    b=$(sha256sum "$WORK/$n" | cut -c1-16)
    if [ "$a" = "$b" ]; then echo "  same     $n"
    elif why=$(fig_expected "$n"); then echo "  changed  $n ($a -> $b; expected: $why)"
    else echo "  CHANGED  $n ($a -> $b; NOT EXPECTED)"; bad=1; fi
  done
  exit $bad
) > "$R/checks/figure_files.txt" || { echo "figure-file check FAILED; see checks/figure_files.txt"; exit 1; }
echo "figures:  only Figures 2, 4, 5 and 7 differ from the baseline (checks/figure_files.txt)"

cp "$T/equack.tex" "$WORK/equack.tex"
mkdir -p "$R/diff"
diff -u --label baseline/equack.tex --label revised/equack.tex "$BASE" "$WORK/equack.tex" > "$R/diff/equack.tex.diff" || true
echo "diff:     diff/equack.tex.diff ($(grep -c '^[-+][^-+]' "$R/diff/equack.tex.diff") changed lines)"
diff -u --label baseline/highlights.txt --label revised/highlights.txt \
  <(tar -xzOf "$R/baseline/manuscript-work-baseline.tar.gz" work/highlights.txt) "$WORK/highlights.txt" \
  > "$R/diff/highlights.txt.diff" || true
diff -u --label baseline/equack.bib --label revised/equack.bib \
  <(tar -xzOf "$R/baseline/manuscript-work-baseline.tar.gz" work/equack.bib) "$WORK/equack.bib" \
  > "$R/diff/equack.bib.diff" || true

bash "$R/tools/package.sh" "$SCRATCH"
cp "$WORK/equack.pdf" "$R/output/EQuack_JISA_2026-11-25_readability.pdf"
echo "work:     $(sha256sum "$WORK/equack.tex" | cut -c1-16) equack.tex; $(pdfinfo "$WORK/equack.pdf" | awk '/^Pages/{print $2}') pages"
