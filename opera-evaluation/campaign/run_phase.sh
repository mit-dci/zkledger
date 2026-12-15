#!/bin/bash
# Run campaign phases one after another: run_phase.sh <phase> [<phase> ...]
# A phase is a matrix file name without .csv (a1, a2a, a2b, b, c), "a2m"
# (membership ablation, --member curve), "a2n" and "c" (fixed step durations from
# cost_table_V2-32_3072.json, so that the network alone varies) or "atk-<version>-<auctions>".
# FIXED=1 runs any other matrix phase with the same fixed step durations.
set -u
here=$(cd "$(dirname "$0")" && pwd)
sim=$here/../opera-sim/opera-sim
keys=${KEYS:-/tmp/claude-0/s/642769305834/scratchpad/keys3072}
to=${TIMEOUT:-600s}   # participant timeout
mkdir -p "$here/out"
for ph in "$@"; do
  echo "== $ph start $(date -u +%H:%M:%S)"
  case "$ph" in
    a2m) "$sim" matrix --matrix "$here/a2m.csv" --out "$here/out/a2m" --key-cache "$keys" \
           --timeout "$to" --keep-going --member curve > "$here/out/a2m.log" 2>&1 ;;
    a2n|c) "$sim" matrix --matrix "$here/$ph.csv" --out "$here/out/$ph" --key-cache "$keys" \
           --timeout "$to" --keep-going --cost-table "$here/cost_table_V2-32_3072.json" > "$here/out/$ph.log" 2>&1 ;;
    atk-*) IFS=- read -r _ v w n <<<"$ph"
           "$sim" attack --version "$v-$w" --k 4 --auctions "$n" --out "$here/out/$ph" \
             --key-cache "$keys" --timeout "$to" > "$here/out/$ph.log" 2>&1 ;;
    *) "$sim" matrix --matrix "$here/$ph.csv" --out "$here/out/$ph" --key-cache "$keys" \
         --timeout "$to" --keep-going ${FIXED:+--cost-table "$here/cost_table_V2-32_3072.json"} \
         > "$here/out/$ph.log" 2>&1 ;;
  esac
  echo "== $ph exit $? $(date -u +%H:%M:%S)"
done
