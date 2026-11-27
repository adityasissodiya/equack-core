#!/usr/bin/env bash
# Workspace suite (default features) + audit-feature crates. Run from repo root.
set -u
export BINDGEN_EXTRA_CLANG_ARGS="${BINDGEN_EXTRA_CLANG_ARGS:--I/usr/lib/gcc/x86_64-linux-gnu/13/include}"
echo "# $(date -Iseconds) HEAD=$(git rev-parse HEAD) (working tree modified; see revision/patches)"
rustc --version
echo "## cargo test --workspace --locked --offline"
cargo test --workspace --locked --offline 2>&1 | grep -E '^(test result|test .* (FAILED|ok)$|error|failures:|---- )|Running ' ; echo "exit=${PIPESTATUS[0]}"
for p in ecac-core ecac-store ecac-cli; do
  echo "## cargo test -p $p --features audit --locked --offline"
  cargo test -p "$p" --features audit --locked --offline 2>&1 | grep -E '^(test result|test .* FAILED$|error|failures:|---- )|Running ' ; echo "exit=${PIPESTATUS[0]}"
done
