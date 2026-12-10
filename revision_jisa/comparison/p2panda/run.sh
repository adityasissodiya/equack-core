#!/usr/bin/env bash
# One-command reproduction of the p2panda-auth comparison (JISA round 2).
#
# Usage (any directory inside the repository):
#   bash revision_jisa/comparison/p2panda/run.sh [<new-output-file>]
#
# Builds the harness in this directory (pinned p2panda-auth =0.5.2, own
# Cargo.lock, --locked --offline) with the toolchain in $P2PANDA_TOOLCHAIN
# (default: stable; p2panda-auth 0.5.2 needs Rust >= 1.88, the repository's
# pinned 1.85.0 cannot build it) and runs it on the stored logical trace.
# Build output goes to $CARGO_TARGET_DIR_P2PANDA
# (default: ${TMPDIR:-/tmp}/equack-p2panda-target), never to the repository.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(git -C "$HERE" rev-parse --show-toplevel)"
TRACE="crates/cli/tests/fixtures/jisa_maintenance/trace.json"
TOOLCHAIN="${P2PANDA_TOOLCHAIN:-stable}"
OUT="${1:-}"
if [ -n "$OUT" ] && [ -e "$OUT" ]; then
  echo "refusing to overwrite $OUT" >&2
  exit 2
fi
if [ -n "$OUT" ]; then
  OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR_P2PANDA:-${TMPDIR:-/tmp}/equack-p2panda-target}"
cd "$ROOT"
cargo "+$TOOLCHAIN" build --quiet --locked --offline --manifest-path "$HERE/Cargo.toml"
report() {
  echo "# command: bash revision_jisa/comparison/p2panda/run.sh"
  echo "# rustc: $(rustc "+$TOOLCHAIN" --version)"
  echo "# cargo: $(cargo "+$TOOLCHAIN" --version)"
  echo "# p2panda-auth in Cargo.lock: $(grep -A1 'name = "p2panda-auth"' "$HERE/Cargo.lock" | tail -1)"
  echo "# Cargo.lock sha256: $(sha256sum "$HERE/Cargo.lock" | cut -d' ' -f1)"
  echo "# harness src/main.rs sha256: $(sha256sum "$HERE/src/main.rs" | cut -d' ' -f1)"
  echo "# trace.json sha256: $(sha256sum "$TRACE" | cut -d' ' -f1)"
  cargo "+$TOOLCHAIN" run --quiet --locked --offline --manifest-path "$HERE/Cargo.toml" -- "$TRACE"
}
if [ -n "$OUT" ]; then
  report > "$OUT"
  cat "$OUT"
else
  report
fi
