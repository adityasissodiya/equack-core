#!/usr/bin/env bash
# Build the three corrected figure composites (diagrams/*-composite.tex) into
# self-contained vector PDFs next to their sources. Each composite is the
# redacted draw.io export plus the TeX text overlay of the technical revision,
# so image and overlay always scale together.
#
# usage: build_composites.sh [MANUSCRIPT_DIR]
# SOURCE_DATE_EPOCH and FORCE_SOURCE_DATE make the PDFs byte-reproducible.
set -euo pipefail
dir=${1:-EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay}
cd "$dir/diagrams"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1795132800}   # 2026-11-20T00:00:00Z
export FORCE_SOURCE_DATE=1
for name in offline-enforecemnt userFacingJourney vc-validation-trustview; do
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/composite.XXXXXX")
  cp "$name-composite.tex" "$name.drawio.pdf" "$tmp/"
  (cd "$tmp" && pdflatex -interaction=nonstopmode -halt-on-error "$name-composite.tex" >/dev/null) \
    || { echo "build failed: $name (log in $tmp)" >&2; exit 1; }
  cp "$tmp/$name-composite.pdf" .
  rm -rf "$tmp"
  echo "$name-composite.pdf  $(pdfinfo "$name-composite.pdf" | awk '/Page size/{print $3" x "$5" pt"}')  sha256 $(sha256sum "$name-composite.pdf" | cut -c1-16)"
done
