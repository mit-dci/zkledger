package figures

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const root = "../../.." // opera-evaluation

// TestStepsNameMatrixRows checks that every step names rows of its matrix, so "opera-sim figure"
// reruns exactly the published rows.
func TestStepsNameMatrixRows(t *testing.T) {
	for _, f := range All() {
		for _, s := range f.Steps {
			if s.Cmd != "matrix" {
				continue
			}
			fh, err := os.Open(filepath.Join(root, "campaign", s.Matrix+".csv"))
			if err != nil {
				t.Fatalf("%s: %v", f.Name, err)
			}
			rows, err := csv.NewReader(fh).ReadAll()
			fh.Close()
			if err != nil {
				t.Fatalf("%s: %v", f.Name, err)
			}
			have := map[string]bool{}
			for _, r := range rows[1:] {
				have[r[0]] = true
			}
			for _, c := range s.Configs {
				if !have[c] {
					t.Errorf("%s: %s is not a row of campaign/%s.csv", f.Name, c, s.Matrix)
				}
			}
		}
	}
}

// TestPlotJobsExist checks that every plot job is one of paper_figs.py.
func TestPlotJobsExist(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "analysis", "paper_figs.py"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	jobs := map[string]bool{"analytic": true, "attacks": true}
	for _, m := range regexp.MustCompile(`\("([a-z]+)", (?:fig|tab)_[a-z]+\)`).FindAllStringSubmatch(src, -1) {
		jobs[m[1]] = true
	}
	for _, f := range All() {
		if !jobs[f.Plot] {
			t.Errorf("%s: paper_figs.py has no job %q", f.Name, f.Plot)
		}
		for _, o := range f.Outputs {
			if strings.HasSuffix(o, ".pdf") && !strings.Contains(src, `"`+o+`"`) {
				t.Errorf("%s: paper_figs.py does not write %s", f.Name, o)
			}
		}
	}
}

func TestGet(t *testing.T) {
	for _, n := range []string{"network", "fig_eval_network", "fig_eval_network.pdf", "tab_eval_attacks.tex"} {
		if _, err := Get(n); err != nil {
			t.Errorf("Get(%q): %v", n, err)
		}
	}
	if _, err := Get("nope"); err == nil {
		t.Error("Get(nope) succeeded")
	}
}
