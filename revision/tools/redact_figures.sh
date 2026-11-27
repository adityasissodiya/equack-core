#!/usr/bin/env bash
# Remove the superseded text that the TeX overlays in equack.tex cover, so that
# the PDF text layer no longer contains withdrawn claims (for example "When
# grant and revoke conflict, revoke wins." in Fig. 1). Inputs are the original
# figures in revision/baseline/manuscript/diagrams; outputs replace the working
# copies in the manuscript directory. Rectangles are in PDF points from the top
# left corner and equal the overlay rectangles in equack.tex.
# This is a stopgap: the drawio sources are not in the repository, and the
# author should update them and re-export the figures.
set -euo pipefail
ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
B="$ROOT/revision/baseline/manuscript/diagrams"
D="$ROOT/EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay/diagrams"
JS="$ROOT/revision/tools/redact_region.js"
mutool run "$JS" "$B/offline-enforecemnt.drawio.pdf" "$D/offline-enforecemnt.drawio.pdf" 436 23.5 565.5 45.5 438 131 565.5 153.5
mutool run "$JS" "$B/userFacingJourney.drawio.pdf" "$D/userFacingJourney.drawio.pdf" 239.2 83.0 279.8 92.2
mutool run "$JS" "$B/vc-validation-trustview.drawio.pdf" "$D/vc-validation-trustview.drawio.pdf" 111.5 1.3 208.5 21.2
for f in offline-enforecemnt userFacingJourney vc-validation-trustview; do
  echo "removed from $f:"
  { diff <(pdftotext -q "$B/$f.drawio.pdf" - | tr -s ' \n' '\n\n' | sort) \
         <(pdftotext -q "$D/$f.drawio.pdf" - | tr -s ' \n' '\n\n' | sort) || true; } | sed -n 's/^< /  /p' | tr '\n' ' '; echo
done
