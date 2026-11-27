// Package harness scores the analyzer against planted ground truth and checks
// reclaim predictions against the bytes actually released.
package harness

import (
	"fmt"
	"sort"

	"disklab/internal/analyzer"
	"disklab/internal/sim"
)

// Score is the verdict for one detected-vs-truth comparison.
type Score struct {
	TruePositive  int `json:"true_positive"`
	FalsePositive int `json:"false_positive"`
	FalseNegative int `json:"false_negative"`
}

func (s Score) Precision() float64 {
	if s.TruePositive+s.FalsePositive == 0 {
		return 0
	}
	return float64(s.TruePositive) / float64(s.TruePositive+s.FalsePositive)
}
func (s Score) Recall() float64 {
	if s.TruePositive+s.FalseNegative == 0 {
		return 0
	}
	return float64(s.TruePositive) / float64(s.TruePositive+s.FalseNegative)
}

// Mismatch explains one disagreement between detector and truth.
type Mismatch struct {
	Kind    string `json:"kind"` // false_positive | false_negative | reclaim_mismatch
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
}

// ReclaimCheck pairs a prediction with the measured release.
type ReclaimCheck struct {
	PID           int    `json:"pid"`
	Path          string `json:"path"`
	Action        string `json:"action"`
	Safety        string `json:"safety"`
	PredictedFree int64  `json:"predicted_free_bytes"`
	ActualFree    int64  `json:"actual_free_bytes"`
	Matched       bool   `json:"matched"`
	Delta         int64  `json:"delta_bytes"`
	Note          string `json:"note"`
}

// Report is the full validation result for one host.
type Report struct {
	Host           string           `json:"host"`
	IssueScores    map[string]Score `json:"issue_scores"`
	Mismatches     []Mismatch       `json:"mismatches"`
	ReclaimChecks  []ReclaimCheck   `json:"reclaim_checks"`
	GapAccounted   bool             `json:"gap_fully_accounted"`
	GapDelta       int64            `json:"gap_unaccounted_bytes"`
	ForecastAlert  bool             `json:"forecast_alert"`
	ForecastETA    string           `json:"forecast_eta"`
	TotalPredicted int64            `json:"total_predicted_free"`
	TotalActual    int64            `json:"total_actual_free"`
	ReclaimMatched bool             `json:"reclaim_totals_match"`
}

// Run builds the scenario, executes it, analyzes it, applies every safe reclaim
// plan, and scores the analyzer against the planted truth.
func Run(hostName string, seed int64) (*Report, *sim.Engine, error) {
	spec, truth := sim.BuildScenario(hostName, seed)
	engine, err := sim.NewEngine(spec, seed)
	if err != nil {
		return nil, nil, err
	}
	if err := engine.Run(); err != nil {
		return nil, nil, err
	}

	gap := analyzer.AnalyzeGap(engine)
	issues := analyzer.DetectIssues(engine)
	forecast := analyzer.ForecastFit(engine, 24)
	plans := analyzer.PlanReclaims(engine)

	rep := &Report{
		Host:          hostName,
		IssueScores:   map[string]Score{},
		GapAccounted:  gap.Accounted,
		GapDelta:      gap.TotalGap - (gap.ByCategory["deleted_open_orphan"] + gap.ByCategory["container_namespace"]),
		ForecastAlert: forecast.Alert,
		ForecastETA:   forecast.FormatETA(),
	}

	scoreIssues(rep, issues, truth)
	scoreReclaims(rep, engine, plans)
	return rep, engine, nil
}

// scoreIssues maps detector issue types onto planted issue tags.
func scoreIssues(rep *Report, issues []analyzer.Issue, truth sim.GroundTruth) {
	// Truth sets per (pid, tag). Detected set per (pid, issueType).
	type pair struct {
		pid int
		tag sim.IssueTag
	}
	truthSet := map[pair]bool{}
	for pid, tags := range truth.ProcessTags {
		for _, t := range tags {
			truthSet[pair{pid, t}] = true
		}
	}
	detected := map[pair]bool{}
	for _, is := range issues {
		detected[pair{is.PID, mapIssueToTag(is.Type)}] = true
	}

	// Group scores by the user-facing issue families.
	families := []struct {
		tag  sim.IssueTag
		typ  analyzer.IssueType
		name string
	}{
		{sim.TagOrphanNoReopen, analyzer.IssueOrphanNoReopen, "deleted_no_reopen"},
		{sim.TagCopyTruncateHole, analyzer.IssueCopyTruncateHole, "copytruncate_hole"},
		{sim.TagCopyTruncateLoss, analyzer.IssueCopyTruncateLoss, "copytruncate_log_loss"},
		{sim.TagRotateFight, analyzer.IssueRotateFight, "self_vs_external_fight"},
		{sim.TagContainerHidden, analyzer.IssueContainerHidden, "container_hidden"},
	}
	for _, f := range families {
		var sc Score
		for p := range truthSet {
			if p.tag != f.tag {
				continue
			}
			if detected[pair{p.pid, f.tag}] {
				sc.TruePositive++
			} else {
				sc.FalseNegative++
				rep.Mismatches = append(rep.Mismatches, Mismatch{
					Kind: "false_negative", Subject: fmt.Sprintf("pid=%d", p.pid),
					Detail: fmt.Sprintf("planted %s but detector did not flag it", f.tag),
				})
			}
		}
		for p := range detected {
			if p.tag != f.tag {
				continue
			}
			if !truthSet[p] {
				sc.FalsePositive++
				rep.Mismatches = append(rep.Mismatches, Mismatch{
					Kind: "false_positive", Subject: fmt.Sprintf("pid=%d", p.pid),
					Detail: fmt.Sprintf("detector flagged %s but no such planted tag", f.tag),
				})
			}
		}
		rep.IssueScores[f.name] = sc
	}

	// Persistent orphan holders must match planted pids exactly.
	holderSet := map[int]bool{}
	for _, o := range gapOrphans(issues) {
		holderSet[o] = true
	}
	plantedOrphan := map[int]bool{}
	for _, pid := range truth.PlantedOrphanPIDs {
		plantedOrphan[pid] = true
	}
	for pid := range plantedOrphan {
		if !holderSet[pid] {
			rep.Mismatches = append(rep.Mismatches, Mismatch{
				Kind: "false_negative", Subject: fmt.Sprintf("pid=%d", pid),
				Detail: "planted orphan holder not observed at end of run",
			})
		}
	}
	for pid := range holderSet {
		if !plantedOrphan[pid] {
			rep.Mismatches = append(rep.Mismatches, Mismatch{
				Kind: "false_positive", Subject: fmt.Sprintf("pid=%d", pid),
				Detail: "unexpected orphan holder (not in planted set)",
			})
		}
	}
}

func gapOrphans(issues []analyzer.Issue) []int {
	seen := map[int]bool{}
	var pids []int
	for _, is := range issues {
		if is.Type == analyzer.IssueOrphanNoReopen && !seen[is.PID] {
			seen[is.PID] = true
			pids = append(pids, is.PID)
		}
	}
	sort.Ints(pids)
	return pids
}

func mapIssueToTag(t analyzer.IssueType) sim.IssueTag {
	switch t {
	case analyzer.IssueOrphanNoReopen:
		return sim.TagOrphanNoReopen
	case analyzer.IssueCopyTruncateHole:
		return sim.TagCopyTruncateHole
	case analyzer.IssueCopyTruncateLoss:
		return sim.TagCopyTruncateLoss
	case analyzer.IssueRotateFight:
		return sim.TagRotateFight
	case analyzer.IssueContainerHidden:
		return sim.TagContainerHidden
	default:
		return ""
	}
}

// scoreReclaims executes every actionable plan and compares predicted vs actual.
func scoreReclaims(rep *Report, engine *sim.Engine, plans []analyzer.ReclaimPlan) {
	for _, plan := range plans {
		if plan.Safety == analyzer.NotApplicable {
			continue
		}
		res := analyzer.Execute(engine, plan)
		rep.TotalPredicted += plan.PredictedFree
		rep.TotalActual += max64(res.ActualFree, 0)
		check := ReclaimCheck{
			PID: plan.PID, Path: plan.Path, Action: string(plan.Action),
			Safety: string(plan.Safety), PredictedFree: plan.PredictedFree,
			ActualFree: res.ActualFree, Matched: res.PredictionOK,
			Delta: res.ActualFree - plan.PredictedFree, Note: res.Note,
		}
		if !res.Applied {
			check.Note = firstNonEmpty(res.Note, "not applied")
		}
		rep.ReclaimChecks = append(rep.ReclaimChecks, check)
		if !res.PredictionOK && res.Applied {
			rep.Mismatches = append(rep.Mismatches, Mismatch{
				Kind: "reclaim_mismatch", Subject: plan.Path,
				Detail: fmt.Sprintf("predicted %d freed, actual %d", plan.PredictedFree, res.ActualFree),
			})
		}
	}
	rep.ReclaimMatched = rep.TotalPredicted == rep.TotalActual
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
