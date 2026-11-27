#!/usr/bin/env bash
# Compile the manuscript in a copy (default) or in place (--in-place).
# Usage: build_manuscript.sh [--in-place] [build_dir]
set -euo pipefail
ROOT="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
SRC="$ROOT/EQuack__Eventually_Consistent_Access_Control_through_Deterministic_Replay"
if [ "${1:-}" = "--in-place" ]; then B="$SRC"; else B="${1:-$(mktemp -d)}"; mkdir -p "$B"; cp -r "$SRC"/. "$B"/; fi
cd "$B"
run() { pdflatex -interaction=nonstopmode -halt-on-error equack.tex > /dev/null || { tail -40 equack.log; exit 1; }; }
run; bibtex equack > bibtex.out 2>&1 || { cat bibtex.out; exit 1; }; run; run
echo "PDF: $B/equack.pdf ($(pdfinfo equack.pdf | awk '/^Pages/ {print $2}') pages)"
grep -E -c '^LaTeX Warning: (Reference|Citation)' equack.log | sed 's/^/undefined refs\/cites warnings: /'
grep -E '^LaTeX Warning: (Reference|Citation)|^Overfull|multiply' equack.log | sort | uniq -c | head -20 || true
grep -E 'Warning--' equack.blg || true
