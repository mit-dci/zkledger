// Package chainsim is the chain-level simulator of RQ10 (E10.1): service
// function chains are placed across administrative domains of a realistic
// topology by one auction per function (OPERA strategies M0, M1, M2) or by
// plaintext and trusted baselines (OPT, GREEDY, TTP, RAND). Requests arrive
// by a Poisson process, hold finite domain capacity for an exponential
// time and contend with each other while decisions are being made.
// Decision times of the OPERA strategies come from a cost model fitted to
// simulated auctions (or supplied as JSON).
package chainsim

import (
	"bufio"
	"container/heap"
	"fmt"
	"math"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"unicode"
)

// MsPerKm is the propagation latency used for every link (one way).
const MsPerKm = 0.005

// Graph is a domain-level topology with all-pairs shortest latencies.
type Graph struct {
	Name string
	N    int
	X, Y []float64 // km (Waxman) or longitude/latitude in degrees (GML)
	geo  bool
	adj  [][]edge
	Lat  [][]float64 // one-way shortest-path latency in ms
	Diam float64     // largest entry of Lat
}

type edge struct {
	to int
	ms float64
}

// Waxman draws a Waxman graph of n domains on a 4000 × 2500 km plane
// (P(u,v) = β·exp(−dist/(α·L)), α = 0.15, β = 0.6); components are joined
// by their closest pair so that the graph is connected.
func Waxman(n int, rng *rand.Rand) *Graph {
	const W, H, alpha, beta = 4000.0, 2500.0, 0.15, 0.6
	g := &Graph{Name: fmt.Sprintf("waxman%d", n), N: n, X: make([]float64, n), Y: make([]float64, n)}
	for i := 0; i < n; i++ {
		g.X[i], g.Y[i] = rng.Float64()*W, rng.Float64()*H
	}
	L := math.Hypot(W, H)
	g.adj = make([][]edge, n)
	for u := 0; u < n; u++ {
		for v := u + 1; v < n; v++ {
			if rng.Float64() < beta*math.Exp(-g.dist(u, v)/(alpha*L)) {
				g.link(u, v)
			}
		}
	}
	g.finish()
	return g
}

func (g *Graph) dist(u, v int) float64 {
	if !g.geo {
		return math.Hypot(g.X[u]-g.X[v], g.Y[u]-g.Y[v])
	}
	// Great-circle distance (haversine), km.
	const R = 6371.0
	rad := math.Pi / 180
	la1, la2 := g.Y[u]*rad, g.Y[v]*rad
	dla, dlo := la2-la1, (g.X[v]-g.X[u])*rad
	a := math.Sin(dla/2)*math.Sin(dla/2) + math.Cos(la1)*math.Cos(la2)*math.Sin(dlo/2)*math.Sin(dlo/2)
	return 2 * R * math.Asin(math.Min(1, math.Sqrt(a)))
}

func (g *Graph) link(u, v int) {
	if u == v {
		return
	}
	for _, e := range g.adj[u] {
		if e.to == v {
			return
		}
	}
	ms := g.dist(u, v)*MsPerKm + 0.05 // plus a small per-hop switching delay
	g.adj[u] = append(g.adj[u], edge{v, ms})
	g.adj[v] = append(g.adj[v], edge{u, ms})
}

// finish joins components and computes all-pairs shortest latencies.
func (g *Graph) finish() {
	for {
		comp := g.components()
		if len(comp) <= 1 {
			break
		}
		// Join component 0 to its closest other component.
		in0 := map[int]bool{}
		for _, v := range comp[0] {
			in0[v] = true
		}
		bu, bv, bd := -1, -1, math.Inf(1)
		for _, u := range comp[0] {
			for v := 0; v < g.N; v++ {
				if !in0[v] {
					if d := g.dist(u, v); d < bd {
						bu, bv, bd = u, v, d
					}
				}
			}
		}
		g.link(bu, bv)
	}
	g.Lat = make([][]float64, g.N)
	g.Diam = 0
	for s := 0; s < g.N; s++ {
		g.Lat[s] = g.dijkstra(s)
		for _, d := range g.Lat[s] {
			g.Diam = math.Max(g.Diam, d)
		}
	}
}

func (g *Graph) components() [][]int {
	seen := make([]bool, g.N)
	var out [][]int
	for s := 0; s < g.N; s++ {
		if seen[s] {
			continue
		}
		var c []int
		stack := []int{s}
		seen[s] = true
		for len(stack) > 0 {
			u := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			c = append(c, u)
			for _, e := range g.adj[u] {
				if !seen[e.to] {
					seen[e.to] = true
					stack = append(stack, e.to)
				}
			}
		}
		out = append(out, c)
	}
	return out
}

type pqItem struct {
	v int
	d float64
}
type pq []pqItem

func (q pq) Len() int            { return len(q) }
func (q pq) Less(i, j int) bool  { return q[i].d < q[j].d }
func (q pq) Swap(i, j int)       { q[i], q[j] = q[j], q[i] }
func (q *pq) Push(x interface{}) { *q = append(*q, x.(pqItem)) }
func (q *pq) Pop() interface{} {
	old := *q
	x := old[len(old)-1]
	*q = old[:len(old)-1]
	return x
}

func (g *Graph) dijkstra(s int) []float64 {
	d := make([]float64, g.N)
	for i := range d {
		d[i] = math.Inf(1)
	}
	d[s] = 0
	q := &pq{{s, 0}}
	for q.Len() > 0 {
		it := heap.Pop(q).(pqItem)
		if it.d > d[it.v] {
			continue
		}
		for _, e := range g.adj[it.v] {
			if nd := it.d + e.ms; nd < d[e.to] {
				d[e.to] = nd
				heap.Push(q, pqItem{e.to, nd})
			}
		}
	}
	return d
}

// LoadGML reads a Topology Zoo GML file (nodes with Longitude/Latitude,
// edges with source/target). Nodes without coordinates are placed at the
// mean of their located neighbours.
func LoadGML(path, name string) (*Graph, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	toks, err := gmlTokens(bufio.NewReader(f))
	if err != nil {
		return nil, err
	}
	type node struct {
		lon, lat float64
		has      int
	}
	nodes := map[int]*node{}
	var order []int
	var edges [][2]int
	// Walk "node [ ... ]" and "edge [ ... ]" blocks at depth 2.
	for i := 0; i < len(toks); i++ {
		if (toks[i] != "node" && toks[i] != "edge") || i+1 >= len(toks) || toks[i+1] != "[" {
			continue
		}
		kind := toks[i]
		kv := map[string]string{}
		depth := 0
		j := i + 1
		for ; j < len(toks); j++ {
			switch toks[j] {
			case "[":
				depth++
				continue
			case "]":
				depth--
			}
			if depth == 0 {
				break
			}
			if depth == 1 && j+1 < len(toks) && toks[j+1] != "[" && toks[j+1] != "]" {
				if _, seen := kv[toks[j]]; !seen {
					kv[toks[j]] = toks[j+1]
				}
				j++
			}
		}
		i = j
		if kind == "node" {
			id, err := strconv.Atoi(kv["id"])
			if err != nil {
				continue
			}
			n := &node{}
			if lon, err := strconv.ParseFloat(kv["Longitude"], 64); err == nil {
				n.lon, n.has = lon, n.has+1
			}
			if lat, err := strconv.ParseFloat(kv["Latitude"], 64); err == nil {
				n.lat, n.has = lat, n.has+1
			}
			if _, dup := nodes[id]; !dup {
				order = append(order, id)
			}
			nodes[id] = n
		} else {
			s, e1 := strconv.Atoi(kv["source"])
			t, e2 := strconv.Atoi(kv["target"])
			if e1 == nil && e2 == nil {
				edges = append(edges, [2]int{s, t})
			}
		}
	}
	if len(order) < 3 {
		return nil, fmt.Errorf("%s: %d nodes", path, len(order))
	}
	idx := map[int]int{}
	for i, id := range order {
		idx[id] = i
	}
	n := len(order)
	g := &Graph{Name: name, N: n, X: make([]float64, n), Y: make([]float64, n), geo: true, adj: make([][]edge, n)}
	located := make([]bool, n)
	for i, id := range order {
		nd := nodes[id]
		if nd.has == 2 {
			g.X[i], g.Y[i], located[i] = nd.lon, nd.lat, true
		}
	}
	nb := make([][]int, n)
	for _, e := range edges {
		u, ok1 := idx[e[0]]
		v, ok2 := idx[e[1]]
		if ok1 && ok2 && u != v {
			nb[u] = append(nb[u], v)
			nb[v] = append(nb[v], u)
		}
	}
	for pass := 0; pass < n; pass++ {
		changed := false
		for i := 0; i < n; i++ {
			if located[i] {
				continue
			}
			sx, sy, c := 0.0, 0.0, 0
			for _, j := range nb[i] {
				if located[j] {
					sx, sy, c = sx+g.X[j], sy+g.Y[j], c+1
				}
			}
			if c > 0 {
				g.X[i], g.Y[i], located[i], changed = sx/float64(c), sy/float64(c), true, true
			}
		}
		if !changed {
			break
		}
	}
	for i := 0; i < n; i++ {
		if !located[i] {
			return nil, fmt.Errorf("%s: node %d has no coordinates and no located neighbour", path, order[i])
		}
	}
	for u := range nb {
		for _, v := range nb[u] {
			g.link(u, v)
		}
	}
	g.finish()
	return g, nil
}

func gmlTokens(r *bufio.Reader) ([]string, error) {
	var toks []string
	var cur strings.Builder
	inStr := false
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for {
		c, _, err := r.ReadRune()
		if err != nil {
			flush()
			return toks, nil
		}
		switch {
		case inStr:
			if c == '"' {
				inStr = false
				toks = append(toks, cur.String())
				cur.Reset()
			} else {
				cur.WriteRune(c)
			}
		case c == '"':
			flush()
			inStr = true
		case c == '[' || c == ']':
			flush()
			toks = append(toks, string(c))
		case unicode.IsSpace(c):
			flush()
		default:
			cur.WriteRune(c)
		}
	}
}
