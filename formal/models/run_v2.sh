#!/bin/sh
# Run the v2 (hybrid identity) handshake model, SPEC §26.9. Needs proverif
# 2.05 and cpp. Results: ../results-v2/<scenario>.txt and summary.txt.
# Default: the two scenarios that terminate (a few minutes). SC_EDBROKEN
# and SC_KEMBROKEN do not terminate yet; pass them by name to try:
#   PV_TIMEOUT=2400 sh formal/models/run_v2.sh SC_EDBROKEN
set -u
here=$(cd "$(dirname "$0")" && pwd)
out="$here/../results-v2"; gen="$out/generated"
mkdir -p "$gen"
scenarios=${*:-SC_NONE SC_MLDSABROKEN}
for sc in $scenarios; do
  n="pqxdh-v2-$sc"
  cpp -P -undef -traditional-cpp "-D$sc" "$here/pqxdh_v2.pvm" > "$gen/$n.pv"
  ( timeout "${PV_TIMEOUT:-3600}" proverif "$gen/$n.pv" > "$out/$n.txt" 2>&1; echo "exit $?" >> "$out/$n.txt" ) &
done
wait
: > "$out/summary.txt"
for sc in $scenarios; do
  f="$out/pqxdh-v2-$sc.txt"
  echo "== pqxdh-v2-$sc ($(tail -1 "$f"))" >> "$out/summary.txt"
  grep -E '^(RESULT|Error)' "$f" >> "$out/summary.txt"
done
cat "$out/summary.txt"
