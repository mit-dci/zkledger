#!/usr/bin/env python3
"""Build a fixed step-duration table for opera-sim --cost-table.

Reads the per-step span rows of measured runs and writes, for every
computation step, the median of its charged (virtual) duration. With the
table, opera-sim still executes every step but charges this duration, so
that experiments on the network are not masked by run-to-run variation of
the measured CPU time.

    python3 -I analysis/cost_table.py --out table.json LOG.csv [LOG.csv ...]
"""
import argparse
import collections
import csv
import json
import statistics

# spans recorded with Activity.Span (elapsed time, not computation steps)
NOT_STEPS = {"auction.total", "auction.offers", "auction.round"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("logs", nargs="+")
    a = ap.parse_args()
    d = collections.defaultdict(list)
    for p in a.logs:
        with open(p, newline="") as f:
            for r in csv.DictReader(f):
                if r["kind"] != "span" or r["auction"] == "-1" or r["name"] in NOT_STEPS:
                    continue
                d[r["name"]].append(int(r["wall_ns"]) / 1e9)
    table = {k: round(statistics.median(v), 6) for k, v in sorted(d.items())}
    with open(a.out, "w") as f:
        json.dump(table, f, indent=1, sort_keys=True)
    for k, v in table.items():
        print(f"{k:28s} {v * 1000:10.1f} ms  (n={len(d[k])})")


if __name__ == "__main__":
    main()
