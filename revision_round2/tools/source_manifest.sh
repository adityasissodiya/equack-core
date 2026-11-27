#!/usr/bin/env bash
# Versioned source manifest, scheme v2 (revision round 2).
#
# The historical v1 digest (revision/tools/source_digest.sh, 0e114f64...)
# hashes every file under crates/ and experiments/, including tracked build
# outputs under experiments/*/target/. It is kept unchanged as historical
# evidence; v2 is a different identifier and is never compared with v1.
#
# v2 hashes an explicit allowlist of the inputs the round-2 evidence depends
# on, over tracked and untracked (not ignored) files of the working tree:
#   Cargo.toml, Cargo.lock, rust-toolchain.toml
#   crates/**                       (Rust sources, manifests, test inputs)
#   experiments/*/Cargo.toml, experiments/*/Cargo.lock, experiments/*/src/**
#   revision_round2/tools/{source_manifest.sh, run_experiments.sh,
#     aggregate_r2.py, experiments.conf}
#                                   (measurement driver, aggregation, declared
#                                    experiment configuration; the fixture
#                                    generator and harnesses are under crates/)
# Excluded even if tracked: any path with a target/ component (build
# outputs), and everything else in the repository.
#
# Manifest lines are "<sha256>  <path>", sorted bytewise (LC_ALL=C). The
# source identifier is the SHA-256 of those lines (the manifest body). The
# Git HEAD is recorded next to it; a commit is not required.
#
# Usage (any directory inside the repository):
#   source_manifest.sh --id                 print the v2 source identifier
#   source_manifest.sh --out <new-file>     write the manifest, print the id
set -euo pipefail

MODE="${1:-}"
cd "$(git rev-parse --show-toplevel)"

body() {
  git ls-files -co --exclude-standard -- \
      Cargo.toml Cargo.lock rust-toolchain.toml crates experiments revision_round2/tools \
    | LC_ALL=C sort -u \
    | grep -Ev '(^|/)target/' \
    | grep -E '^(Cargo\.toml|Cargo\.lock|rust-toolchain\.toml|crates/.*|experiments/[^/]+/(Cargo\.toml|Cargo\.lock|src/.*)|revision_round2/tools/(source_manifest\.sh|run_experiments\.sh|aggregate_r2\.py|experiments\.conf))$' \
    | while IFS= read -r f; do
        if [ -f "$f" ]; then sha256sum -- "$f"; fi
      done
}

case "$MODE" in
  --id)
    body | sha256sum | cut -d' ' -f1
    ;;
  --out)
    OUT="${2:?usage: source_manifest.sh --out <new-file>}"
    if [ -e "$OUT" ]; then
      echo "refusing to overwrite $OUT" >&2
      exit 2
    fi
    TMP="$(mktemp)"
    trap 'rm -f "$TMP"' EXIT
    body > "$TMP"
    ID="$(sha256sum < "$TMP" | cut -d' ' -f1)"
    {
      echo "# equack source manifest v2"
      echo "# source_id (sha256 of the lines below): $ID"
      echo "# git HEAD: $(git rev-parse HEAD)"
      echo "# files: $(wc -l < "$TMP")"
      cat "$TMP"
    } > "$OUT"
    echo "$ID"
    ;;
  *)
    echo "usage: source_manifest.sh --id | --out <new-file>" >&2
    exit 2
    ;;
esac
