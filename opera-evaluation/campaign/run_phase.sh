#!/bin/bash
# Run campaign phases one after another: run_phase.sh <phase> [<phase> ...]
# A phase is a matrix file name without .csv (a1, a2a, a2b, b, c), "a2m"
# (membership ablation, --member curve) or "atk-<version>-<auctions>".
set -u
here=$(cd "$(dirname "$0")" && pwd)
sim=$here/../opera-sim/opera-sim
keys=${KEYS:-/tmp/claude-0/s/642769305834/scratchpad/keys3072}
mkdir -p "$here/out"
for ph in "$@"; do
  echo "== $ph start $(date -u +%H:%M:%S)"
  case "$ph" in
    a2m) "$sim" matrix --matrix "$here/a2m.csv" --out "$here/out/a2m" --key-cache "$keys" \
           --timeout 600s --keep-going --member curve > "$here/out/a2m.log" 2>&1 ;;
    atk-*) IFS=- read -r _ v w n <<<"$ph"
           "$sim" attack --version "$v-$w" --k 4 --auctions "$n" --out "$here/out/$ph" \
             --key-cache "$keys" --timeout 600s > "$here/out/$ph.log" 2>&1 ;;
    *) "$sim" matrix --matrix "$here/$ph.csv" --out "$here/out/$ph" --key-cache "$keys" \
         --timeout 600s --keep-going > "$here/out/$ph.log" 2>&1 ;;
  esac
  echo "== $ph exit $? $(date -u +%H:%M:%S)"
done
