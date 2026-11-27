#!/usr/bin/env bash
# CLI transcript of the audit lifecycle on fixture K2 (late concurrent REVOKE):
# record -> verify -> merge -> stale -> re-record -> verify -> tamper.
# Usage: audit_lifecycle.sh <path to ecac-cli built with --features audit>
set -u
CLI="$1"
FIX="$(git rev-parse --show-toplevel)/revision/fixtures"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
cd "$W"
export ECAC_AUTHORITY="$FIX/authority_i1.toml" ECAC_AUDIT_DIR="$W/audit"
unset ECAC_NODE_SK_HEX
clean() { sed "s#$W#<tmp>#g; s#$FIX#<fixtures>#g"; }
run() { echo "\$ ecac-cli $*" | clean; "$CLI" "$@" 2>&1 | clean; echo "[exit ${PIPESTATUS[0]}]"; echo; }
run op-append --db db "$FIX/K2/prefix.cbor"
run audit-record --db db
run audit-verify-full --db db
run op-append --db db "$FIX/K2/late.cbor"
run audit-verify-full --db db
run audit-record --db db
run audit-verify-full --db db
python3 - "$W/audit/segment-00000001.log" <<'PY'
# Change one signed field of the first record while keeping the CBOR well
# formed, so that verification must detect it cryptographically.
import sys
p = sys.argv[1]
b = bytearray(open(p, 'rb').read())
n = int.from_bytes(b[0:4], 'big')
rec = bytes(b[4:4 + n])
key = b'\x6cts_monotonic'          # CBOR text string "ts_monotonic"
i = rec.find(key)
assert i >= 0, "ts_monotonic not found in the first record"
v = 4 + i + len(key)               # first byte of the value
assert b[v] < 0x18, "expected a small unsigned integer"
old = b[v]
b[v] ^= 1
open(p, 'wb').write(b)
print(f"(changed ts_monotonic of the first record in segment-00000001.log from {old} to {b[v]}; CBOR stays well formed)")
PY
echo
run audit-verify-chain --dir "$W/audit"
run audit-verify-full --db db
