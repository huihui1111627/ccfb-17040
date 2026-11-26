// Command hostsim runs the simulated fleet, diagnoses it, grades the result
// against planted truth, and (optionally) serves a web UI.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"net/http"

	"hostsim/internal/analyze"
	"hostsim/internal/grade"
	"hostsim/internal/remediate"
	"hostsim/internal/run"
	"hostsim/internal/sim"
	"hostsim/internal/web"
)

func main() {
	var (
		seed     = flag.Int64("seed", 7, "scenario seed")
		ticks    = flag.Int("ticks", 0, "ticks to run (0 = scenario default)")
		sample   = flag.Int("sample", 3, "ticks between growth samples")
		jsonOut  = flag.Bool("json", false, "emit JSON")
		serve    = flag.Bool("serve", false, "serve the web UI")
		addr     = flag.String("addr", ":8099", "web listen address")
		applyFix = flag.Bool("apply", false, "execute safe remediation actions")
	)
	flag.Parse()

	cfg := run.Config{
		Seed: *seed, Ticks: *ticks, SampleEvery: *sample, HorizonSec: 3600, Apply: *applyFix,
	}
	out, err := run.Execute(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "run:", err)
		os.Exit(1)
	}
	if *serve {
		if err := serveWeb(*addr, out); err != nil {
			fmt.Fprintln(os.Stderr, "serve:", err)
			os.Exit(1)
		}
		return
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(map[string]any{
			"scenario": out.Scenario.Name, "analysis": out.Analysis,
			"plan": out.Plan, "grade": out.Grade,
		})
		return
	}
	printReport(out.Scenario, out.Analysis, out.Plan, out.Grade)
}

func printReport(sc sim.Scenario, an analyze.Analysis, plan remediate.Plan, rep grade.Report) {
	fmt.Printf("scenario: %s (%d machines, %d procs)\n\n", sc.Title, sc.GroundTruth.Machines, sc.GroundTruth.Procs)
	fmt.Println("== accounting gaps ==")
	for _, g := range an.Machines {
		fmt.Printf("%-10s used=%-9s visible=%-9s deleted-open=%-9s delta=%-9s\n",
			g.Machine, human(g.Used), human(g.VisibleAlloc), human(g.Unreachable), human(g.Delta))
	}
	fmt.Println("\n== findings ==")
	for _, f := range an.Findings {
		fmt.Printf("[%s] %-10s %-20s %s (%s)\n", f.Severity, f.Machine, f.Kind, f.Title, human(f.Bytes))
	}
	fmt.Printf("\n== grade: recall %.0f%% precision %.0f%% (%d/%d defects) ==\n",
		100*rep.Recall, 100*rep.Precision, rep.Detected, rep.TotalDefects)
	for _, m := range rep.Matches {
		mark := "MISS"
		if m.Detected {
			mark = "ok"
		}
		fmt.Printf("  %-4s %-22s %-22s %s\n", mark, m.Machine, m.Kind, m.Note)
	}
	if len(rep.FalsePositives) > 0 {
		fmt.Println("  false positives:")
		for _, fp := range rep.FalsePositives {
			fmt.Printf("    %-10s %-20s %s\n", fp.Machine, fp.Kind, fp.Title)
		}
	}
	fmt.Printf("\n== actions (%d) ==\n", len(plan.Actions))
	for _, a := range plan.Actions {
		fmt.Printf("  %-8s %-10s %-22s pred=%-9s %s\n", a.Safety, a.Machine, a.Kind, human(a.Predicted), a.Target)
	}
	if len(rep.Reclaim) > 0 {
		fmt.Println("\n== reclaim ==")
		for _, c := range rep.Reclaim {
			fmt.Printf("  %-10s %-22s pred=%-9s actual=%-9s err=%+.0f%%\n",
				c.Machine, c.Kind, human(c.Predicted), human(c.Actual), c.ErrorPct)
		}
	}
	if len(rep.LeakChecks) > 0 {
		fmt.Println("\n== leak-stop verification ==")
		for _, c := range rep.LeakChecks {
			fmt.Printf("  %-10s %-22s before=%-10s/s after=%-10s/s stopped=%v\n",
				c.Machine, c.Kind, human(c.GrowthBefore), human(c.GrowthAfter), c.Stopped)
		}
	}
}

func human(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	const u = 1024
	if n < u {
		if neg {
			return fmt.Sprintf("-%dB", n)
		}
		return fmt.Sprintf("%dB", n)
	}
	d, e := int64(u), 0
	for m := n / u; m >= u; m /= u {
		d *= u
		e++
	}
	s := fmt.Sprintf("%.1f%ciB", float64(n)/float64(d), "KMGTPE"[e])
	if neg {
		return "-" + s
	}
	return s
}

// serveWeb runs the interactive dashboard.
func serveWeb(addr string, out *run.Output) error {
	srv := web.New(out)
	fmt.Printf("serving dashboard at http://localhost%s\n", addr)
	return http.ListenAndServe(addr, srv.Handler())
}
