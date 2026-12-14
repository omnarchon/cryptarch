#!/bin/sh
# Prove every lemma of the Tamarin cross-check, 4 at a time. Needs
# tamarin-prover 1.12 and Maude 3.5.x on PATH. Takes about 5 minutes.
# Results: results/<lemma>.txt (full proof) and results/summary.txt.
set -u
here=$(cd "$(dirname "$0")" && pwd)
out="$here/results"; mkdir -p "$out"
export LC_ALL=C.UTF-8 here out
lemmas="exec_signed exec_unsigned secrecy_alice neg_secrecy_alice auth_bob_signed_if_mldsa_holds auth_bob_signed_if_ed25519_holds neg_auth_bob_signed_both_leaked replay_without_opk auth_bob_unsigned auth_bob_unsigned_fails_quantum auth_alice"
echo $lemmas | tr ' ' '\n' | xargs -P 4 -I{} sh -c \
  'timeout "${TAMARIN_TIMEOUT:-1200}" tamarin-prover --derivcheck-timeout=0 --prove={} "$here/pqxdh_v2.spthy" > "$out/{}.txt" 2>&1; echo "exit $?" >> "$out/{}.txt"'
: > "$out/summary.txt"
for l in $lemmas; do
  r=$(grep -E "^  $l \(" "$out/$l.txt" | sed -E 's/ \([0-9]+ steps\)//')
  echo "${r:-  $l: no result ($(tail -1 "$out/$l.txt"))}" >> "$out/summary.txt"
done
cat "$out/summary.txt"
