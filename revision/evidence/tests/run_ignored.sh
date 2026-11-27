#!/usr/bin/env bash
# Tests that carry #[ignore] at HEAD 999571a (author-ignored), run explicitly.
# The revision's own fixture writer (fgcs_regressions::write_fgcs_fixtures) is excluded.
set -u
export BINDGEN_EXTRA_CLANG_ARGS="${BINDGEN_EXTRA_CLANG_ARGS:--I/usr/lib/gcc/x86_64-linux-gnu/13/include}"
f='^(test result|test .* (FAILED|ok)$|error|failures:|---- |thread .* panicked|test .* has been running)'
echo "## cargo test -p ecac-store --test m5_store -- --ignored"
cargo test -p ecac-store --test m5_store --locked --offline --no-fail-fast -- --ignored 2>&1 | grep -E "$f"; echo "exit=${PIPESTATUS[0]}"
echo "## cargo test -p ecac-core --test replay_prop --test count_e3_ops -- --ignored"
cargo test -p ecac-core --test replay_prop --test count_e3_ops --locked --offline --no-fail-fast -- --ignored 2>&1 | grep -E "$f"; echo "exit=${PIPESTATUS[0]}"
