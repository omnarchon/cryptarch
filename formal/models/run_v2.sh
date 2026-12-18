#!/bin/sh
# Run the v2 (hybrid identity) handshake model, SPEC §26.9. Needs proverif
# 2.05 and cpp. Results: ../results-v2/<scenario>.txt and summary.txt.
# A scenario is one or more macros joined by '+', e.g. SC_EDBROKEN+REQSIG.
# Default: every scenario below plus identity_upgrade.pvm and
# identity_pin.pvm, 4 at a time (a few minutes on 4 cores).
set -u
here=$(cd "$(dirname "$0")" && pwd)
out="$here/../results-v2"; gen="$out/generated"
mkdir -p "$gen"
scenarios=${*:-"SC_NONE SC_MLDSABROKEN SC_EDBROKEN SC_KEMBROKEN SC_MLDSABROKEN+SC_KEMBROKEN SC_EDBROKEN+REQSIG SC_EDBROKEN+SC_MLDSABROKEN SC_EDBROKEN+SC_KEMBROKEN"}
jobs="$gen/jobs.txt"; : > "$jobs"
for sc in $scenarios; do
  n="pqxdh-v2-$sc"
  defs=$(echo "$sc" | tr '+' '\n' | sed 's/^/-D/' | tr '\n' ' ')
  # shellcheck disable=SC2086
  cpp -P -undef -traditional-cpp $defs "$here/pqxdh_v2.pvm" > "$gen/$n.pv"
  echo "$n" >> "$jobs"
done
# Identity upgrade (SPEC §26.6) and pin check, only with the default set.
if [ $# -eq 0 ]; then
  for sc in SC_NONE SC_MLDSABROKEN SC_EDBROKEN; do
    n="upgrade-$sc"
    cpp -P -undef -traditional-cpp "-D$sc" "$here/identity_upgrade.pvm" > "$gen/$n.pv"
    echo "$n" >> "$jobs"
  done
  # Classic identities, the v1/v2 mix and check_identity (SPEC §26.8,
  # issue #16). The six before the last two are negative controls and
  # mutants. The next two (USER_ACCEPTS, with and without row 1) show that
  # row 1 of check_identity is load-bearing for an app that lets the user
  # accept IdentityChanged. The last three (ALICE_UPGRADED) check row 2 on
  # Bob's side: he pins Alice's classic key and holds her upgrade; the last
  # one is its mutant.
  for sc in PIN_HYBRID+SC_NONE PIN_HYBRID+SC_EDBROKEN PIN_HYBRID+SC_MLDSABROKEN \
            PIN_HYBRID+SC_KEMBROKEN PIN_HYBRID+SC_EDBROKEN+REQSIG \
            PIN_UPGRADE+SC_NONE PIN_UPGRADE+SC_EDBROKEN PIN_CLASSIC+SC_NONE \
            ALICE_CLASSIC+PIN_HYBRID+SC_NONE ALICE_CLASSIC+PIN_HYBRID+SC_EDBROKEN NOPIN+SC_NONE \
            ALICE_CLASSIC+NOPIN+SC_NONE \
            NOPIN+SC_EDBROKEN PIN_CLASSIC+SC_EDBROKEN MUT_ROW2+PIN_UPGRADE+SC_EDBROKEN \
            MUT_ROW1+PIN_HYBRID+SC_EDBROKEN PIN_HYBRID+SC_EDBROKEN+SC_MLDSABROKEN \
            PIN_HYBRID+SC_EDBROKEN+SC_KEMBROKEN \
            USER_ACCEPTS+PIN_HYBRID+SC_EDBROKEN USER_ACCEPTS+MUT_ROW1+PIN_HYBRID+SC_EDBROKEN \
            ALICE_UPGRADED+PIN_UPGRADE+SC_NONE ALICE_UPGRADED+PIN_UPGRADE+SC_EDBROKEN \
            MUT_ROW2+ALICE_UPGRADED+PIN_UPGRADE+SC_EDBROKEN; do
    n="pin-$sc"
    defs=$(echo "$sc" | tr '+' '\n' | sed 's/^/-D/' | tr '\n' ' ')
    # shellcheck disable=SC2086
    cpp -P -undef -traditional-cpp $defs "$here/identity_pin.pvm" > "$gen/$n.pv"
    echo "$n" >> "$jobs"
  done
fi
export gen out
xargs -P 4 -I{} sh -c 'timeout "${PV_TIMEOUT:-1800}" proverif "$gen/{}.pv" > "$out/{}.txt" 2>&1; echo "exit $?" >> "$out/{}.txt"' < "$jobs"
: > "$out/summary.txt"
while read -r n; do
  f="$out/$n.txt"
  echo "== $n ($(tail -1 "$f"))" >> "$out/summary.txt"
  grep -E '^(RESULT|Error)' "$f" >> "$out/summary.txt"
done < "$jobs"
cat "$out/summary.txt"
