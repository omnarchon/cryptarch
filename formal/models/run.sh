#!/bin/sh
# Run every cryptarch ProVerif scenario, 4 at a time. Needs proverif 2.05, cpp, python3.
# Results: ../results/<scenario>.txt (full output with attack traces) and ../results/summary.txt.
set -u
here=$(cd "$(dirname "$0")" && pwd)
out="$here/../results"; gen="$out/generated"
mkdir -p "$gen"
jobs="$gen/jobs.txt"; : > "$jobs"
for sc in SC_NONE SC_FS SC_FSALL SC_HNDL SC_KEMBROKEN SC_QACTIVE; do
  cpp -P -undef -traditional-cpp -D$sc "$here/pqxdh.pvm" > "$gen/pqxdh-fixed-$sc.pv"; echo "pqxdh-fixed-$sc" >> "$jobs"
done
cpp -P -undef -traditional-cpp -DSC_NONE -DM5 "$here/pqxdh.pvm" > "$gen/pqxdh-m5-SC_NONE.pv"; echo "pqxdh-m5-SC_NONE" >> "$jobs"
for mode in dr tr; do
  pqf=""; [ $mode = tr ] && pqf="--pq"
  for cut in 0 1 3 5; do
    for h in "" "--hndl"; do
      n="ratchet-$mode-cut$cut${h:+-hndl}"
      python3 -I "$here/gen_ratchet.py" $pqf --cut $cut $h > "$gen/$n.pv"; echo "$n" >> "$jobs"
    done
  done
done
for pqf in "" "-DPQ"; do
  n="ratchet-auth${pqf:+-pq}"
  cpp -P -undef -traditional-cpp $pqf "$here/ratchet_auth.pvm" > "$gen/$n.pv"; echo "$n" >> "$jobs"
done
export gen out
xargs -P 4 -I{} sh -c 'timeout 3000 proverif "$gen/{}.pv" > "$out/{}.txt" 2>&1; echo $? > "$out/{}.exit"' < "$jobs"
: > "$out/summary.txt"
while read -r n; do
  echo "== $n (exit $(cat "$out/$n.exit"))" >> "$out/summary.txt"
  grep -E '^(RESULT|Error)' "$out/$n.txt" >> "$out/summary.txt"
  rm -f "$out/$n.exit"
done < "$jobs"
cat "$out/summary.txt"
