#!/usr/bin/env bash
# Property tests, including the ignored policy permutation test. Run from repo root.
set -u
export BINDGEN_EXTRA_CLANG_ARGS="${BINDGEN_EXTRA_CLANG_ARGS:--I/usr/lib/gcc/x86_64-linux-gnu/13/include}"
echo "# $(date -Iseconds) cargo test -p ecac-store --features prop-topo --test prop_topo; cargo test -p ecac-core --features audit --test revision_props --test replay_policy_prop -- --include-ignored"
cargo test -p ecac-store --features prop-topo --test prop_topo --locked --offline 2>&1 | grep -E '^(test result|test .* (FAILED|ok)$|error|failures:|---- |test .* has been running)' ; echo "exit=${PIPESTATUS[0]}"
cargo test -p ecac-core --features audit --test revision_props --test replay_policy_prop --locked --offline -- --include-ignored 2>&1 | grep -E '^(test result|test .* (FAILED|ok)$|error|failures:|---- |test .* has been running)' ; echo "exit=${PIPESTATUS[0]}"
