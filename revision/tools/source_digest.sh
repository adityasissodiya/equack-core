#!/usr/bin/env bash
# SHA-256 over "<sha256>  <path>" lines of the source files that the evidence
# depends on (tracked and untracked, not ignored): crates/, experiments/,
# Cargo.toml, Cargo.lock. Identifies the uncommitted working tree.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git ls-files -co --exclude-standard -- crates experiments Cargo.toml Cargo.lock \
  | LC_ALL=C sort -u \
  | while IFS= read -r f; do [ -f "$f" ] && sha256sum "$f"; done \
  | sha256sum | cut -d' ' -f1
