// Command disklab simulates a fleet of hosts with realistic block-device
// accounting, planted log-rotation bugs, an analyzer that finds them, and a
// reclaim engine whose predictions are checked against actual freed bytes.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"disklab/internal/analyzer"
	"disklab/internal/fleet"
	"disklab/internal/web"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		runCmd(os.Args[2:])
	case "serve":
		serveCmd(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `disklab — deleted-but-open disk lab

usage:
  disklab run    [--hosts N] [--seed S] [--validate] [--json]
  disklab serve  [--hosts N] [--seed S] [--addr HOST:PORT] [--validate]
`)
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	hosts := fs.Int("hosts", 6, "number of simulated machines")
	seed := fs.Int64("seed", 100, "base RNG seed")
	validate := fs.Bool("validate", true, "score analyzer against planted ground truth")
	asJSON := fs.Bool("json", false, "emit machine-readable JSON")
	_ = fs.Parse(args)

	fl := fleet.New()
	if err := fl.BuildAll(*hosts, *seed, *validate); err != nil {
		fatal(err)
	}
	views := fl.Hosts()

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(views); err != nil {
			fatal(err)
		}
		return
	}

	for _, v := range views {
		printHostText(v)
	}
	printFleetSummary(views)
}

func serveCmd(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	hosts := fs.Int("hosts", 6, "number of simulated machines")
	seed := fs.Int64("seed", 100, "base RNG seed")
	addr := fs.String("addr", "127.0.0.1:8080", "HTTP listen address")
	validate := fs.Bool("validate", true, "attach ground-truth validation scores")
	_ = fs.Parse(args)

	fl := fleet.New()
	if err := fl.BuildAll(*hosts, *seed, *validate); err != nil {
		fatal(err)
	}
	srv := web.New(fl)
	fmt.Fprintf(os.Stderr, "disklab dashboard on http://%s (%d hosts)\n", *addr, *hosts)
	if err := srv.ListenAndServe(*addr); err != nil {
		fatal(err)
	}
}

func printHostText(v *fleet.HostView) {
	fmt.Printf("==== %s ====\n", v.Name)
	fmt.Printf("  %s\n", v.Gap.Describe())
	fmt.Printf("  forecast: eta=%s growth=%.1f KB/s confidence=%.2f alert=%v enospc_ticks=%d\n",
		v.Forecast.FormatETA(), v.Forecast.RecentGrowthBPS/1024, v.Forecast.Confidence,
		v.Forecast.Alert, v.ENOSPC)
	if len(v.Issues) == 0 {
		fmt.Printf("  issues: none\n")
	}
	for _, is := range v.Issues {
		fmt.Printf("  [%s] %s (pid=%d ns=%s) %s\n",
			is.Severity, is.Type, is.PID, is.Namespace, is.Title)
		fmt.Printf("      %s\n", is.Summary)
		for _, ev := range is.Evidences {
			fmt.Printf("      evidence: %s %s (tick=%d) %s\n", ev.Kind, ev.Path, ev.Tick, ev.Message)
		}
	}
	var pred, actual int64
	for _, r := range v.Results {
		pred += r.Plan.PredictedFree
		actual += maxi(r.ActualFree, 0)
	}
	fmt.Printf("  reclaim: predicted=%d actual=%d match=%v\n", pred, actual, pred == actual)
	if v.Score != nil {
		fmt.Printf("  validation: gap_accounted=%v\n", v.Score.GapAccounted)
		for fam, sc := range v.Score.IssueScores {
			fmt.Printf("      %-24s P=%.2f R=%.2f (TP=%d FP=%d FN=%d)\n",
				fam, sc.Precision(), sc.Recall(), sc.TruePositive, sc.FalsePositive, sc.FalseNegative)
		}
	}
	fmt.Println()
}

func printFleetSummary(views []*fleet.HostView) {
	var totalGap, totalOrphan, totalContainer, totalFreed int64
	var alertHosts, enospcHosts int
	for _, v := range views {
		totalGap += v.Gap.TotalGap
		totalOrphan += v.Gap.ByCategory[string(analyzer.GapOrphan)]
		totalContainer += v.Gap.ByCategory[string(analyzer.GapContainer)]
		if v.Forecast.Alert {
			alertHosts++
		}
		if v.ENOSPC > 0 {
			enospcHosts++
		}
		for _, r := range v.Results {
			totalFreed += maxi(r.ActualFree, 0)
		}
	}
	fmt.Printf("FLEET (%d hosts): gap=%.1f MiB orphan=%.1f MiB container=%.1f MiB reclaimed=%.1f MiB alerting=%d enospc=%d\n",
		len(views), mib(totalGap), mib(totalOrphan), mib(totalContainer), mib(totalFreed),
		alertHosts, enospcHosts)
}

func mib(b int64) float64 { return float64(b) / 1024 / 1024 }

func maxi(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
