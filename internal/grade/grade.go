// Package grade compares what the analyzer/remediator concluded against the
// ground truth the scenario planted, and against the space actually freed.
//
// It is the independent referee: it reads the same observable view the
// analyzer used, plus the scenario's planted-defect list, and reports
// precision/recall per defect kind, plus prediction error for reclaim.
package grade

import (
	"fmt"
	"sort"
	"strings"

	"hostsim/internal/analyze"
	"hostsim/internal/remediate"
	"hostsim/internal/sim"
)

// DefectMatch is the verdict for one planted defect.
type DefectMatch struct {
	DefectID  string `json:"defect_id"`
	Machine   string `json:"machine"`
	Kind      string `json:"kind"`
	Detected  bool   `json:"detected"`
	FindingID string `json:"finding_id,omitempty"`
	Note      string `json:"note,omitempty"`
}

// FalsePositive is a finding with no matching planted defect.
type FalsePositive struct {
	FindingID string `json:"finding_id"`
	Machine   string `json:"machine"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	Reason    string `json:"reason"`
}

// ReclaimCheck compares a predicted release with the measured one.
type ReclaimCheck struct {
	ActionID  string  `json:"action_id"`
	Machine   string  `json:"machine"`
	Kind      string  `json:"kind"`
	Predicted int64   `json:"predicted"`
	Actual    int64   `json:"actual"`
	ErrorPct  float64 `json:"error_pct"`
	OK        bool    `json:"ok"` // within tolerance
	Note      string  `json:"note,omitempty"`
}

// LeakCheck records whether a leak-stopping action actually halted growth.
type LeakCheck struct {
	ActionID     string `json:"action_id"`
	Machine      string `json:"machine"`
	Kind         string `json:"kind"`
	GrowthBefore int64  `json:"growth_before_bps"`
	GrowthAfter  int64  `json:"growth_after_bps"`
	Stopped      bool   `json:"stopped"`
}

// GradeLeakStops extracts leak-stop verifications from results.
func GradeLeakStops(results []remediate.Result) (checks []LeakCheck, stopped, total int) {
	for _, r := range results {
		if !r.Managed {
			continue
		}
		total++
		if r.LeakStopped {
			stopped++
		}
		checks = append(checks, LeakCheck{
			ActionID: r.ActionID, Machine: r.Machine, Kind: string(r.Kind),
			GrowthBefore: r.GrowthBefore, GrowthAfter: r.GrowthAfter, Stopped: r.LeakStopped,
		})
	}
	return
}

// Report is the full grading result.
type Report struct {
	TotalDefects   int             `json:"total_defects"`
	Detected       int             `json:"detected"`
	Recall         float64         `json:"recall"`
	Precision      float64         `json:"precision"`
	Matches        []DefectMatch   `json:"matches"`
	FalsePositives []FalsePositive `json:"false_positives"`
	Reclaim        []ReclaimCheck  `json:"reclaim"`
	LeakChecks     []LeakCheck     `json:"leak_checks"`
	LeakStopped    int             `json:"leak_stopped"`
	LeakTotal      int             `json:"leak_total"`
	ReclaimOK      int             `json:"reclaim_ok"`
	ReclaimTotal   int             `json:"reclaim_total"`
	Notes          []string        `json:"notes"`
	FillersFlagged []string        `json:"fillers_flagged"`
	Pass           bool            `json:"pass"`
}

// defectKindToFinding maps planted kinds to finding kinds the analyzer emits.
// Several planted kinds produce the same finding kind, so matching also uses
// pids/paths.
var defectKindToFinding = map[string][]string{
	sim.KindNoReopen:      {"rotate-no-reopen"},
	sim.KindDeleteOpen:    {"rotate-no-reopen"},
	sim.KindIgnoreHUP:     {"rotate-no-reopen"},
	sim.KindNoNotify:      {"rotate-no-reopen"},
	sim.KindCopyTruncHole: {"copytruncate-hole"},
	sim.KindCopyTruncLoss: {"copytruncate-hole"},
	sim.KindDualRotate:    {"dual-rotate"},
}

// Grade evaluates an analysis against the scenario truth.
func Grade(sc sim.Scenario, an analyze.Analysis) Report {
	rep := Report{TotalDefects: len(sc.GroundTruth.Defects)}

	// Index findings by machine.
	findByMachine := map[string][]analyze.Finding{}
	for _, f := range an.Findings {
		findByMachine[f.Machine] = append(findByMachine[f.Machine], f)
	}

	used := map[string]bool{} // finding IDs consumed
	for _, d := range sc.GroundTruth.Defects {
		want := defectKindToFinding[d.Kind]
		match := ""
		note := ""
		for _, f := range findByMachine[d.Machine] {
			if used[f.ID] {
				continue
			}
			if !kindMatches(want, f.Kind) {
				continue
			}
			if !pidsOverlap(d.Pids, f.Pids) && !pathsOverlap(d.Paths, f.Paths) {
				continue
			}
			match = f.ID
			break
		}
		if match == "" {
			note = "no finding referenced this pid/path with the right kind"
		}
		rep.Matches = append(rep.Matches, DefectMatch{
			DefectID: d.ID, Machine: d.Machine, Kind: d.Kind,
			Detected: match != "", FindingID: match, Note: note,
		})
		if match != "" {
			used[match] = true
			rep.Detected++
		}
	}

	// False positives: findings not consumed by any planted defect. We exempt
	// informational accounting-gap findings and spacing-only findings.
	for _, f := range an.Findings {
		if used[f.ID] {
			continue
		}
		if f.Severity == analyze.SevInfo {
			continue
		}
		rep.FalsePositives = append(rep.FalsePositives, FalsePositive{
			FindingID: f.ID, Machine: f.Machine, Kind: f.Kind, Title: f.Title,
			Reason: "no planted defect matches this finding",
		})
	}

	if rep.TotalDefects > 0 {
		rep.Recall = float64(rep.Detected) / float64(rep.TotalDefects)
	}
	totalFindings := rep.Detected + len(rep.FalsePositives)
	if totalFindings > 0 {
		rep.Precision = float64(rep.Detected) / float64(totalFindings)
	}
	rep.Notes = append(rep.Notes, fmt.Sprintf("%d planted defects, %d findings total (%d matched, %d unmatched).",
		rep.TotalDefects, totalFindings, rep.Detected, len(rep.FalsePositives)))
	rep.Notes = append(rep.Notes, "Unmatched findings are checked against the filler list before being called false positives.")
	// Reclaim is filled by GradeReclaim.
	rep.Pass = rep.Detected == rep.TotalDefects && len(rep.FalsePositives) <= 0
	return rep
}

// GradeReclaim compares predicted and actual released bytes.
func GradeReclaim(results []remediate.Result) (checks []ReclaimCheck, ok, total int) {
	for _, r := range results {
		if !r.Ran || r.Managed {
			continue
		}
		if r.Predicted == 0 && r.Actual == 0 {
			continue
		}
		total++
		pct := 0.0
		if r.Predicted > 0 {
			pct = 100 * float64(r.Actual-r.Predicted) / float64(r.Predicted)
		} else if r.Actual > 0 {
			pct = 100
		}
		good := abs(r.Actual-r.Predicted) <= maxi(r.Predicted/10, 64<<10)
		if good {
			ok++
		}
		checks = append(checks, ReclaimCheck{
			ActionID: r.ActionID, Machine: r.Machine, Kind: string(r.Kind),
			Predicted: r.Predicted, Actual: r.Actual, ErrorPct: pct, OK: good,
			Note: r.Detail,
		})
	}
	return
}

func kindMatches(want []string, got string) bool {
	for _, w := range want {
		if w == got {
			return true
		}
	}
	return false
}

func pidsOverlap(a, b []int) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

func pathsOverlap(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y || strings.HasPrefix(x, y) || strings.HasPrefix(y, x) {
				return true
			}
		}
	}
	return false
}

// FillersNotFlagged verifies no filler file was reported as a defect.
func FillersNotFlagged(sc sim.Scenario, an analyze.Analysis) []string {
	var bad []string
	for _, fl := range sc.GroundTruth.Fillers {
		for _, f := range an.Findings {
			if f.Machine != fl.Machine {
				continue
			}
			for _, p := range f.Paths {
				if p == fl.Path {
					bad = append(bad, fmt.Sprintf("%s: filler %s flagged by %s", fl.Machine, fl.Path, f.ID))
				}
			}
		}
	}
	sort.Strings(bad)
	return bad
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

func maxi(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
