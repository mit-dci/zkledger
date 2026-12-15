package experiment

import (
	"fmt"
	"sync"
	"time"

	"opera-sim/internal/protocol"
	"opera-sim/internal/simnet"
	"opera-sim/internal/stats"
)

// runConcurrent is E6.1 (c concurrent auctions served by one auctioneer
// and one comparison functionality) and E6.3 (one seller set shared by m
// concurrent auctions). Each auction is its own simulation; the shared
// parties are placed on shared machines, whose core calendars serialise
// their computations across auctions. All auctions of a batch start at
// virtual time 0.
func (e *Env) runConcurrent(p Plan) error {
	cfg := p.Cfg
	c := maxi(1, p.Concurrent)
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	var lat, roundT []float64
	var thr, util []float64
	done, n := 0, 0
	for b := 0; b < p.Restarts; b++ {
		st, err := e.NewSetup(p, cfg, cfg.K, b, sink)
		if err != nil {
			return err
		}
		for rep := 0; rep < p.Auctions; rep++ {
			ms := map[simnet.PartyID]*simnet.Machine{
				protocol.IDAuctioneer: simnet.NewMachine(cfg.Cores),
				protocol.IDComparator: simnet.NewMachine(cfg.Cores),
			}
			if p.Kind == "shared-sellers" {
				for i := 0; i < cfg.K; i++ {
					ms[protocol.SellerID(i)] = simnet.NewMachine(cfg.Cores)
				}
			}
			res := make([]*protocol.Result, c)
			errs := make([]error, c)
			var wg sync.WaitGroup
			for a := 0; a < c; a++ {
				wg.Add(1)
				go func(a int) {
					defer wg.Done()
					idx := rep*c + a
					res[a], errs[a] = protocol.RunAuction(cfg, st, b, idx, protocol.RunOptions{Sink: sink, Labels: e.Labels(p), Machines: ms})
				}(a)
			}
			wg.Wait()
			var makespan time.Duration
			for a := 0; a < c; a++ {
				if errs[a] != nil {
					return errs[a]
				}
				n++
				r := res[a]
				if !r.Completed {
					fmt.Printf("    batch %d auction %d: %s\n", b, a, abortNote(r))
					continue
				}
				done++
				lat = append(lat, r.Total.Seconds())
				if r.Total > makespan {
					makespan = r.Total
				}
				if len(r.Matches) > 0 {
					roundT = append(roundT, r.Rounds.Seconds()/float64(len(r.Matches)))
				}
			}
			if makespan > 0 {
				thr = append(thr, float64(c)/makespan.Seconds())
				busy := ms[protocol.IDAuctioneer].Busy() + ms[protocol.IDComparator].Busy()
				util = append(util, busy.Seconds()/(2*float64(cfg.Cores)*makespan.Seconds()))
			}
		}
	}
	e.putRate(p, "completed", done, n, "")
	e.Put(p, "throughput_auctions_per_s", stats.Mean(thr), stats.Quantile(thr, 0), stats.Quantile(thr, 1), len(thr), fmt.Sprintf("c=%d, per batch: c / batch makespan", c))
	e.Put(p, "latency.median_s", stats.Median(lat), 0, 0, len(lat), "")
	e.Put(p, "latency.p95_s", stats.Quantile(lat, 0.95), 0, 0, len(lat), "")
	e.Put(p, "auc_cmp_cpu_utilisation", stats.Mean(util), 0, 0, len(util), "busy core time / (cores × makespan), auctioneer and comparator")
	if p.Kind == "shared-sellers" {
		e.Put(p, "round_time.median_s", stats.Median(roundT), 0, 0, len(roundT), "rounds phase / number of rounds")
	}
	return nil
}

// runAbortReruns is E8.4: a fraction f of sellers aborts in its first
// round; the buyer reruns the auction without the blamed seller until it
// completes (at most k reruns). Reported: completion time over all
// attempts and the number of reruns.
func (e *Env) runAbortReruns(p Plan) error {
	cfg := p.Cfg
	sink, err := e.Sink(p.ID)
	if err != nil {
		return err
	}
	defer sink.Close()
	var total, reruns []float64
	ok, n := 0, 0
	for r := 0; r < p.Restarts; r++ {
		st, err := e.NewSetup(p, cfg, cfg.K, r, sink)
		if err != nil {
			return err
		}
		for a := 0; a < p.Auctions; a++ {
			n++
			excl := map[int]bool{}
			var fault *protocol.Fault
			var t time.Duration
			att := 0
			var res *protocol.Result
			for ; att <= cfg.K; att++ {
				res, err = protocol.RunAuction(cfg, st, r, a*(cfg.K+1)+att, protocol.RunOptions{Sink: sink, Labels: e.Labels(p), Exclude: excl, Fault: fault})
				if err != nil {
					return err
				}
				fault = res.Fault // the same corrupted sellers in every attempt
				t += res.Total
				if !res.Completed {
					t += res.DetectAt
				}
				if res.Completed || !res.Aborted || res.Blame < int(protocol.IDSeller0) {
					break
				}
				excl[protocol.SellerIndex(simnet.PartyID(res.Blame))] = true
			}
			if res.Completed {
				ok++
				total = append(total, t.Seconds())
				reruns = append(reruns, float64(att))
			}
		}
	}
	e.putRate(p, "completed_after_reruns", ok, n, "")
	e.Put(p, "completion_time.median_s", stats.Median(total), 0, 0, len(total), "sum over attempts")
	e.Put(p, "completion_time.p95_s", stats.Quantile(total, 0.95), 0, 0, len(total), "")
	e.Put(p, "reruns.mean", stats.Mean(reruns), 0, 0, len(reruns), "")
	e.Put(p, "reruns.max", stats.Quantile(reruns, 1), 0, 0, len(reruns), "")
	return nil
}
