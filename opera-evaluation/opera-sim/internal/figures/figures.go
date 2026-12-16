// Package figures maps every figure and table of the evaluation section to
// the experiments that produce its data and to the code that draws it.
//
// Each figure has its own file in this package (fig_scaling.go,
// fig_network.go, ...). The file says what the plot shows, which
// configurations of the campaign feed it, which experiment code computes
// the numbers, and which function of analysis/paper_figs.py draws it.
// "opera-sim figure <name>" runs exactly those experiments and then draws
// the plot; "opera-sim figure list" prints the whole map.
//
// The configurations are the ones whose results are in the paper, with the
// matrix file (campaign/<phase>.csv) and the flags that produced them, so a
// rerun repeats the published measurement. Measured-mode steps run one at a
// time, because concurrent load inflates measured CPU times.
package figures

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// Figure is one plot or table of the evaluation section (or a group of them
// drawn by the same plotting function).
type Figure struct {
	Seq     int      // position in the evaluation section
	Name    string   // short name, used on the command line
	Paper   string   // where it appears in the paper, e.g. "Fig. 2, Table 3"
	RQ      string   // research question
	Title   string   // what it shows
	Outputs []string // files written by the plotting code
	Plot    string   // job of analysis/paper_figs.py (--only)
	// Code names the functions that compute the plotted values:
	// experiment code in opera-sim and the plotting function.
	Code  []string
	Steps []Step // experiments, in order
	// Analytic marks figures computed from the specification by
	// analysis/opera_analytic.py instead of simulated.
	Analytic bool
}

// Step is one invocation of opera-sim.
type Step struct {
	Cmd     string   // "matrix" or "attack"
	Matrix  string   // campaign matrix without .csv (Cmd == "matrix")
	Configs []string // config_ids of that matrix
	Args    []string // flags that the campaign used for these rows
	Note    string   // why the step runs this way
}

var registry = map[string]*Figure{}

func register(f Figure) bool {
	if _, dup := registry[f.Name]; dup {
		panic("figures: duplicate " + f.Name)
	}
	registry[f.Name] = &f
	return true
}

// All returns the figures in the order of the paper.
func All() []*Figure {
	out := make([]*Figure, 0, len(registry))
	for _, f := range registry {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return order(out[i]) < order(out[j]) })
	return out
}

// Get returns a figure by name, output file name or paper label.
func Get(name string) (*Figure, error) {
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".pdf"), ".tex")
	if f, ok := registry[name]; ok {
		return f, nil
	}
	for _, f := range registry {
		for _, o := range f.Outputs {
			if strings.TrimSuffix(strings.TrimSuffix(o, ".pdf"), ".tex") == name {
				return f, nil
			}
		}
	}
	var names []string
	for _, f := range All() {
		names = append(names, f.Name)
	}
	return nil, fmt.Errorf("unknown figure %q (known: %s)", name, strings.Join(names, ", "))
}

func order(f *Figure) int { return f.Seq }

// Options controls a figure run.
type Options struct {
	Root     string   // the opera-evaluation directory (holds campaign/ and analysis/)
	Results  string   // results directory read by the plotting code (default <root>/campaign/out)
	KeyCache string   // seller key cache, as for every other command
	PlotDir  string   // where the plotting code writes the figure
	Python   string   // python interpreter for the plotting code
	Extra    []string // flags passed to every opera-sim step (--bits, --scale, ...)
	DryRun   bool     // print the commands only
	PlotOnly bool     // skip the experiments, draw from the existing results
}

// OutDir is where a step writes its results: a subdirectory of the results
// directory whose name sorts after the campaign's own phase directories, so
// the plotting code (which lets a later directory replace a configuration)
// uses the rerun.
func (s Step) OutDir(results string, f *Figure, i int) string {
	tag := s.Matrix
	if s.Cmd == "attack" {
		tag = fmt.Sprintf("attack%d", i+1)
	}
	return filepath.Join(results, "fig-"+f.Name+"-"+tag)
}

// Command returns the opera-sim arguments of a step.
func (s Step) Command(o Options, f *Figure, i int) []string {
	var a []string
	switch s.Cmd {
	case "matrix":
		a = []string{"matrix", "--matrix", filepath.Join(o.Root, "campaign", s.Matrix+".csv"),
			"--config", strings.Join(s.Configs, ","), "--keep-going"}
	case "attack":
		a = []string{"attack"}
	}
	a = append(a, "--out", s.OutDir(o.Results, f, i))
	if o.KeyCache != "" {
		a = append(a, "--key-cache", o.KeyCache)
	}
	for _, x := range s.Args {
		a = append(a, strings.ReplaceAll(x, "$ROOT", o.Root))
	}
	return append(a, o.Extra...)
}

// PlotCommands returns the commands that draw the figure.
func (f *Figure) PlotCommands(o Options) [][]string {
	var cmds [][]string
	if f.Analytic {
		cmds = append(cmds, []string{o.Python, filepath.Join(o.Root, "analysis", "opera_analytic.py")})
	}
	return append(cmds, []string{o.Python, filepath.Join(o.Root, "analysis", "paper_figs.py"),
		"--runs", o.Results, "--out", o.PlotDir, "--only", f.Plot})
}

// Run executes the steps of a figure with the running opera-sim binary and
// then draws it.
func Run(f *Figure, o Options) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if !o.PlotOnly {
		for i, s := range f.Steps {
			args := s.Command(o, f, i)
			if err := run(o, append([]string{self}, args...)); err != nil {
				return fmt.Errorf("%s step %d: %w", f.Name, i+1, err)
			}
		}
	}
	for _, c := range f.PlotCommands(o) {
		if err := run(o, c); err != nil {
			return fmt.Errorf("%s plot: %w", f.Name, err)
		}
	}
	if !o.DryRun {
		for _, out := range f.Outputs {
			fmt.Println("wrote", filepath.Join(o.PlotDir, out))
		}
	}
	return nil
}

func run(o Options, argv []string) error {
	fmt.Println("$", quote(argv))
	if o.DryRun {
		return nil
	}
	c := exec.Command(argv[0], argv[1:]...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

func quote(argv []string) string {
	q := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t'\"$*") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		q[i] = a
	}
	return strings.Join(q, " ")
}

// Describe prints what a figure needs.
func Describe(f *Figure, o Options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  (%s, %s)\n  %s\n", f.Name, f.Paper, f.RQ, f.Title)
	fmt.Fprintf(&b, "  outputs: %s\n", strings.Join(f.Outputs, ", "))
	for _, c := range f.Code {
		fmt.Fprintf(&b, "  code:    %s\n", c)
	}
	if f.Analytic {
		fmt.Fprintf(&b, "  computed from the specification by analysis/opera_analytic.py (no simulation)\n")
	}
	for i, s := range f.Steps {
		fmt.Fprintf(&b, "  step %d:  opera-sim %s\n", i+1, quote(s.Command(o, f, i)))
		if s.Note != "" {
			fmt.Fprintf(&b, "           (%s)\n", s.Note)
		}
	}
	for _, c := range f.PlotCommands(o) {
		fmt.Fprintf(&b, "  plot:    %s\n", quote(c))
	}
	return b.String()
}

// Shared flag sets of the campaign phases (campaign/run_phase.sh).
var (
	// measured mode: every computation step charges its measured CPU time.
	measuredArgs = []string{"--timeout", "600s"}
	// fixed-duration mode: named computation steps charge their 3072-bit
	// V2-32 LAN median, so only the network varies (RQ4, RQ6 aborts, RQ8
	// calibration).
	fixedArgs = []string{"--timeout", "600s", "--cost-table", "$ROOT/campaign/cost_table_V2-32_3072.json"}
)

func measured(matrix string, configs ...string) Step {
	return Step{Cmd: "matrix", Matrix: matrix, Configs: configs, Args: measuredArgs}
}

func fixed(matrix string, configs ...string) Step {
	return Step{Cmd: "matrix", Matrix: matrix, Configs: configs, Args: fixedArgs,
		Note: "fixed step durations from campaign/cost_table_V2-32_3072.json"}
}

func with(s Step, note string, args ...string) Step {
	s.Args = append(append([]string(nil), s.Args...), args...)
	if note != "" {
		s.Note = note
	}
	return s
}

// expand returns prefix+x for every x.
func expand(prefix string, xs ...string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = prefix + x
	}
	return out
}

func cat(xs ...[]string) []string {
	var out []string
	for _, x := range xs {
		out = append(out, x...)
	}
	return out
}
