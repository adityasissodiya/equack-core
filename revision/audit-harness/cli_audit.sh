#!/usr/bin/env bash
# Disposable: audit chain behaviour when a late concurrent REVOKE changes an earlier decision (K2 log).
set -u
S="$1"; CLI="$S/target/debug/ecac-cli"
W="$S/cli_run/AUD"; rm -rf "$W"; mkdir -p "$W"; cd "$W"
export ECAC_AUDIT_DIR="$W/audit"
run() { echo "\$ ecac-cli $*"; "$CLI" "$@" > out.txt 2>&1; rc=$?; grep -v '^audit: using' out.txt | tail -4 | sed 's/^/    /'; echo "    exit=$rc"; }
run op-append --db db "$S/cli_cases/K2/prefix.cbor"
run audit-record --db db
run audit-verify-full --db db
run op-append --db db "$S/cli_cases/K2/late.cbor"
run audit-verify-full --db db
run audit-record --db db
run audit-verify-chain --dir "$W/audit"
run audit-verify-full --db db
echo "--- decision events for checkpointed write W1 in the audit chain (audit-export):"
"$CLI" audit-export --dir "$W/audit" --out "$W/audit.jsonl" >/dev/null 2>&1
grep -c '' "$W/audit.jsonl" | sed 's/^/    total audit entries: /'
grep -o '"AppliedOp"\|"SkippedOp"\|"Checkpoint"' "$W/audit.jsonl" | sort | uniq -c | sed 's/^/    /'
