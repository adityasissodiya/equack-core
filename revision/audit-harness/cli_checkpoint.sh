#!/usr/bin/env bash
# Disposable: drive the shipped CLI checkpoint path on harness-generated CBOR logs.
set -u
S="$1"; CLI="$S/target/debug/ecac-cli"
for K in K1 K2 K3; do
  W="$S/cli_run/$K"; rm -rf "$W"; mkdir -p "$W"; cd "$W"
  echo "== $K"
  "$CLI" op-append --db db "$S/cli_cases/$K/prefix.cbor" 2>&1 | sed 's/^/   /' | grep -c appended | sed 's/^/   appended prefix ops: /'
  echo "   checkpoint-create -> id $("$CLI" checkpoint-create --db db 2>/dev/null)  (exit ${PIPESTATUS[0]})"
  "$CLI" checkpoint-list --db db 2>&1 | sed 's/^/   /'
  "$CLI" op-append --db db "$S/cli_cases/$K/late.cbor" 2>&1 | grep -c appended | sed 's/^/   appended late ops: /'
  "$CLI" replay-from-store --db db --from-checkpoint > inc.txt 2>&1; echo "   replay-from-store --from-checkpoint exit=$?"
  "$CLI" replay-from-store --db db > full.txt 2>&1; echo "   replay-from-store (full) exit=$?"
  echo "   inc : $(grep -o 'digest=.*' inc.txt)  $(head -1 inc.txt | grep -o '"elems":\[[^]]*\]' )"
  echo "   full: $(grep -o 'digest=.*' full.txt)  $(head -1 full.txt | grep -o '"elems":\[[^]]*\]' )"
  if [ "$(grep -o 'digest=.*' inc.txt)" = "$(grep -o 'digest=.*' full.txt)" ]; then echo "   => incremental == full"; else echo "   => MISMATCH"; fi
done
