#!/usr/bin/env python3
"""Write the reduced measurement campaign that the paper reports.

The full matrix (experiment_matrix.csv) needs about 360 CPU-hours. This
campaign keeps every experiment whose result the evaluation section reports,
at the 3072-bit modulus, with fewer repetitions and fewer grid points, so that
it runs in about four hours on a 4-core host. Logic-only correctness tests run
at 1024 bits, as in the matrix. Each output file is a matrix in the same
schema, for `opera-sim matrix --matrix <file>`.

    python3 -I campaign/make_campaign.py campaign/
"""
import csv
import os
import sys

HEADER = ["config_id", "exp", "rq", "priority", "testbed", "version", "tournament", "k",
          "d", "w", "modulus_bits", "B_r", "A_max", "workload", "rtt_ms", "jitter_pct",
          "loss_pct", "bw_mbps", "cores", "concurrent", "seller_hw", "f_malicious_pct",
          "violation", "auctions_per_restart", "restarts", "metrics", "output",
          "est_s_per_auction", "est_cpu_hours", "notes"]

DEFAULT = dict(rq="", priority="P1", testbed="T1", version="V2-32", tournament="LIN", k="4",
               d="6", w="32", modulus_bits="3072", B_r="1000", A_max="8", workload="uniform",
               rtt_ms="0.3", jitter_pct="0", loss_pct="0", bw_mbps="10000", cores="2",
               concurrent="1", seller_hw="x86", f_malicious_pct="0", violation="",
               auctions_per_restart="3", restarts="1", metrics="", output="",
               est_s_per_auction="0", est_cpu_hours="0", notes="")


class Campaign:
    def __init__(self):
        self.files = {}
        self.seen = set()

    def add(self, file, cid, exp, **kw):
        assert cid not in self.seen, cid
        self.seen.add(cid)
        row = dict(DEFAULT, config_id=cid, exp=exp)
        for k, v in kw.items():
            row[k] = str(v)
        self.files.setdefault(file, []).append(row)

    def write(self, out):
        os.makedirs(out, exist_ok=True)
        for name, rows in self.files.items():
            with open(os.path.join(out, name), "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=HEADER)
                w.writeheader()
                w.writerows(rows)
            print(f"{name}: {len(rows)} rows")


def main(out):
    c = Campaign()
    V = ["V1-32", "V2-32", "V3-32"]

    # ---- phase A1: primitives, keys, scaling in k and d (timing-critical, run alone)
    c.add("a1.csv", "C3.1-3072", "E3.1", version="micro", auctions_per_restart=20)
    for bits in (1024, 2048, 3072):
        c.add("a1.csv", f"C7.2-{bits}", "E7.2", version="micro", modulus_bits=bits,
              auctions_per_restart=5)
    for k in (2, 4, 10, 20, 50, 100):
        c.add("a1.csv", f"C2.1-V0-k{k}", "E2.1", version="V0", k=k, auctions_per_restart=5)
    for k in (2, 4, 6, 10, 20):
        for v in V:
            n = 2 if k == 20 else 3
            c.add("a1.csv", f"C2.1-{v}-k{k}", "E2.1", version=v, k=k, auctions_per_restart=n)
    for d in (1, 3, 12, 20):
        c.add("a1.csv", f"C2.2-V2-32-d{d}", "E2.2", d=d)

    # ---- phase A2: width, modulus, ablations, network, concurrency, leakage
    for w in (14, 16, 24, 48, 64):
        c.add("a2.csv", f"C2.3-V2-{w}", "E2.3", version=f"V2-{w}", w=w)
    for bits in (1024, 2048):
        for v in V:
            c.add("a2.csv", f"C2.4-{v}-b{bits}", "E2.4", version=v, modulus_bits=bits)
    for v in ("V2/-tok", "V2/-xk", "V2/-in"):
        c.add("a2.csv", f"C3.2-{v.replace('/', '')}", "E3.2", version=v)
    for t in ("LIN", "BKT"):
        for rtt in (0.3, 25, 50, 100, 200):
            c.add("a2.csv", f"C5.1-{t}-k8-rtt{rtt:g}", "E5.1" if t == "LIN" else "E5.4",
                  testbed="T2", tournament=t, k=8, rtt_ms=rtt, auctions_per_restart=2)
    for jit, loss in ((0, 0), (10, 0), (0, 0.1), (0, 1), (10, 1)):
        c.add("a2.csv", f"C5.2-j{jit:g}-l{loss:g}", "E5.2", testbed="T2", rtt_ms=50,
              jitter_pct=jit, loss_pct=loss, auctions_per_restart=2)
    for conc in (1, 2, 4, 8):
        c.add("a2.csv", f"C6.1-c{conc}", "E6.1", testbed="T2", concurrent=conc,
              auctions_per_restart=1, restarts=2, notes="batches of c concurrent auctions")
    for m in (1, 2, 4):
        c.add("a2.csv", f"C6.3-m{m}", "E6.3", testbed="T2", concurrent=m,
              auctions_per_restart=2, notes="one seller set shared by m auctions")
    c.add("a2.csv", "C9.3-micro", "E9.3", version="round-micro", k=2,
          auctions_per_restart=200, notes="round step in isolation")
    c.add("a2.csv", "C9.3-e2e", "E9.3", k=6, auctions_per_restart=6,
          notes="end to end; both extraction modes")
    c.add("a2.csv", "C9.2-lengths", "E9.2", auctions_per_restart=8)

    # ---- phase B: robustness and correctness (attacks run with `opera-sim attack`)
    for prof in ("loss1", "jitter10", "skew2s", "restart"):
        c.add("b.csv", f"C8.2-{prof}", "E8.2", testbed="T2", rtt_ms=50,
              auctions_per_restart=4, notes=f"benign profile {prof}")
    for f in (0, 12.5, 25):
        c.add("b.csv", f"C8.4-f{f:g}", "E8.4", testbed="T2", k=8, f_malicious_pct=f,
              auctions_per_restart=2)
    for v in V:
        c.add("b.csv", f"C1.4-{v}", "E1.4", version=v, auctions_per_restart=1,
              modulus_bits=1024, notes="k in {0,1,2}, S=0, S=B_r, x=M, all-equal, w=w_min and w_min-1")
    for v in V:
        for k in (2, 4, 10):
            c.add("b.csv", f"C1.1-{v}-k{k}-b1024", "E1.1", version=v, k=k,
                  modulus_bits=1024, auctions_per_restart=30, notes="full proofs at 1024-bit keys")
    c.add("b.csv", "C1.1-V2-32-BKT-k10-b1024", "E1.1", tournament="BKT", k=10,
          modulus_bits=1024, auctions_per_restart=30, notes="full proofs at 1024-bit keys")
    for v in ("V1-Ideal", "V2-Ideal"):
        for k in (2, 4, 10, 20):
            c.add("b2.csv", f"C1.1-{v}-k{k}", "E1.1", version=v, k=k, modulus_bits=1024,
                  auctions_per_restart=40 if k < 20 else 25, notes="logic test at 1024-bit keys")
    c.add("b2.csv", "C1.5-V2-Ideal-BKT-k20", "E1.5", version="V2-Ideal", tournament="BKT",
          k=20, modulus_bits=1024, auctions_per_restart=25)
    for m in range(1, 6):
        c.add("b2.csv", f"C1.3-M{m}", "E1.3", version="V2-Ideal", modulus_bits=1024,
              auctions_per_restart=40, notes=f"metamorphic M{m}; logic test at 1024-bit keys")
    c.add("b2.csv", "C9.4-b1024", "E9.4", modulus_bits=1024, auctions_per_restart=100,
          notes="two input distributions with equal leakage; 1024-bit keys")

    # ---- phase C: chain-level simulation with a 3072-bit calibrated cost model
    for n in (50, 100, 200):
        for L in (2, 4, 6, 8):
            c.add("c.csv", f"C10.1-wax{n}-L{L}", "E10.1", version="sim", testbed="T5", k=20,
                  auctions_per_restart=2000, restarts=5,
                  notes=f"topology=waxman{n} L={L}; load sweep 0.25-2x")
    c.write(out)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "campaign")
