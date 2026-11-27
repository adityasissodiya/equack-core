#!/usr/bin/env bash
# Build the CO-AUTHOR REVIEW ZIP, v2 (not for submission), from the canonical
# manuscript after the diagram restoration (D-008, patch 06), then check it by
# unpacking and rebuilding it.
#
# usage: build_review_zip.sh OUT_ZIP WORK_DIR
#   OUT_ZIP   must not exist; written only if the rebuild check passes
#   WORK_DIR  must not exist; holds the tree, both builds and the check
# The canonical manuscript directory is only read (make_review_copy.py
# checks its SHA-256 first).
#
# Differences from v1 (../coauthor-review/build_review_zip.sh): the v2
# make_review_copy.py (no D-003 A cut), the extra note
# notes/diagram_restoration.md, and the dates (PDF and ZIP entries 2026-11-23).
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../../.." && pwd)
ms="$repo/EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay"
build="$repo/revision/fgcs-format/tools/build.sh"
out_zip=$1
work=$2
[ ! -e "$out_zip" ] || { echo "ABORT: $out_zip exists" >&2; exit 1; }
[ ! -e "$work" ] || { echo "ABORT: $work exists" >&2; exit 1; }
mkdir -p "$work"
work=$(cd "$work" && pwd)
tree="$work/tree"
export SOURCE_DATE_EPOCH=1795392000   # 2026-11-23T00:00:00Z, used by both builds

python3 -I "$here/make_review_copy.py" "$ms" "$tree"
cp "$here/README_REVIEW.md" "$tree/"
mkdir "$tree/notes"
cp "$repo/revision_round2/finalization/related_work_comparison.md" "$tree/notes/"
cp "$here/diagram_restoration.md" "$tree/notes/"

echo "== reference build"
bash "$build" "$tree" "$work/build" | tee "$work/build-summary.txt"
cp "$work/build/equack.bbl" "$work/build/equack.pdf" "$tree/"

# Deterministic archive: fixed modes and times, sorted names, no extra
# attributes, no directory entries.
find "$tree" -type d -exec chmod 0755 {} +
find "$tree" -type f -exec chmod 0644 {} +
find "$tree" -exec env TZ=UTC touch -h -d '2026-11-23 12:00:00' {} +
( cd "$tree" && find . -type f | LC_ALL=C sort | sed 's|^\./||' \
    | TZ=UTC zip -X -q -@ "$work/review.zip" )

echo "== rebuild from the unpacked ZIP"
mkdir "$work/unpacked"
( cd "$work/unpacked" && unzip -q "$work/review.zip" )
bash "$build" "$work/unpacked" "$work/rebuild" | tee "$work/rebuild-summary.txt"
cmp "$work/rebuild/equack.pdf" "$tree/equack.pdf"
cmp "$work/rebuild/equack.bbl" "$tree/equack.bbl"
for want in '^errors: +0$' '^undefined refs/citations: +0$' \
            '^missing files: +0$' '^overfull boxes: +0$' '^fonts not embedded: +0$'; do
  grep -E -q "$want" "$work/rebuild-summary.txt" || { echo "CHECK FAILED: $want" >&2; exit 1; }
done
echo "rebuild check passed: PDF and .bbl byte-identical; 0 errors, 0 undefined, 0 missing, 0 overfull, all fonts embedded"

cp "$work/review.zip" "$out_zip"
sha256sum "$out_zip"
