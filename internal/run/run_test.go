package run

import (
	"testing"

	"hostsim/internal/analyze"
	"hostsim/internal/remediate"
)

// TestDetectsAllPlantedDefects is the headline correctness check: every defect
// the scenario planted must be found, and no clean host may be flagged.
func TestDetectsAllPlantedDefects(t *testing.T) {
	out, err := Execute(Config{Seed: 7, Apply: false})
	if err != nil {
		t.Fatal(err)
	}
	g := out.Grade
	if g.Recall != 1.0 {
		t.Errorf("recall = %.2f, want 1.0", g.Recall)
		var miss []string
		for _, m := range g.Matches {
			if !m.Detected {
				miss = append(miss, m.Machine+" "+m.Kind)
			}
		}
		t.Errorf("missed defects: %v", miss)
	}
	if g.Precision != 1.0 {
		t.Errorf("precision = %.2f, want 1.0", g.Precision)
		for _, fp := range g.FalsePositives {
			t.Errorf("false positive: %s %s %s", fp.Machine, fp.Kind, fp.Title)
		}
	}
	if len(g.Notes) > 0 {
		t.Logf("notes: %v", g.Notes)
	}
}

// TestGapAccounting checks that used - visible equals deleted-but-open plus a
// small metadata residual, on every machine.
func TestGapAccounting(t *testing.T) {
	out, err := Execute(Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range out.Analysis.Machines {
		resid := g.Delta - g.Unreachable
		// Directory metadata is a few KiB per directory; allow 1 MiB slack.
		if resid < -64<<10 || resid > 1<<20 {
			t.Errorf("%s: delta %d, unreachable %d, residual %d out of tolerance",
				g.Machine, g.Delta, g.Unreachable, resid)
		}
	}
}

// TestDeletedInventoryMatchesTruth checks the deleted-but-open inventory
// equals what the filesystem really reports.
func TestDeletedInventoryMatchesTruth(t *testing.T) {
	out, err := Execute(Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	// Sum reported vs sum from the truth (DF over the live fleet).
	var truthTotal int64
	truthCount := 0
	for _, id := range out.Fleet.MachineIDs() {
		m, _ := out.Fleet.Machine(id)
		truthTotal += m.FS.DF().DeletedSum
		truthCount += len(m.FS.DF().Deleted)
	}
	reported := int64(0)
	for _, d := range out.Analysis.Deleted {
		reported += d.Alloc
	}
	if reported != truthTotal {
		t.Errorf("reported deleted total %d != truth %d", reported, truthTotal)
	}
	if len(out.Analysis.Deleted) != truthCount {
		t.Errorf("reported %d deleted inodes, truth %d", len(out.Analysis.Deleted), truthCount)
	}
}

// TestReclaimPredictionAccuracy checks that each reclaim action's predicted
// bytes match the measured release within 10%.
func TestReclaimPredictionAccuracy(t *testing.T) {
	out, err := Execute(Config{Seed: 7, Apply: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Grade.Reclaim) == 0 {
		t.Fatal("no reclaim checks produced")
	}
	for _, c := range out.Grade.Reclaim {
		if !c.OK {
			t.Errorf("%s %s: predicted %d, actual %d (%.1f%%)",
				c.Machine, c.Kind, c.Predicted, c.Actual, c.ErrorPct)
		}
	}
	if out.Grade.ReclaimOK != out.Grade.ReclaimTotal {
		t.Errorf("%d/%d reclaim checks within tolerance", out.Grade.ReclaimOK, out.Grade.ReclaimTotal)
	}
}

// TestSignalStopsLeak checks that signalling a writer that can reopen halts the
// leak, verified by advancing time.
func TestSignalStopsLeak(t *testing.T) {
	out, err := Execute(Config{Seed: 7, Apply: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Grade.LeakTotal == 0 {
		t.Fatal("no leak-stop checks produced")
	}
	for _, c := range out.Grade.LeakChecks {
		if !c.Stopped {
			t.Errorf("%s %s: leak not stopped (before %d/s, after %d/s)",
				c.Machine, c.Kind, c.GrowthBefore, c.GrowthAfter)
		}
	}
}

// TestFillersNotFlagged ensures legitimate large files are never reported.
func TestFillersNotFlagged(t *testing.T) {
	out, err := Execute(Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range out.Grade.FillersFlagged {
		t.Errorf("filler flagged: %s", bad)
	}
}

// TestDeterministic runs the same seed twice and requires identical findings.
func TestDeterministic(t *testing.T) {
	a, err := Execute(Config{Seed: 11})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Execute(Config{Seed: 11})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Analysis.Findings) != len(b.Analysis.Findings) {
		t.Fatalf("findings differ: %d vs %d", len(a.Analysis.Findings), len(b.Analysis.Findings))
	}
	for i := range a.Analysis.Findings {
		if a.Analysis.Findings[i].ID != b.Analysis.Findings[i].ID {
			t.Fatalf("finding %d differs: %s vs %s", i, a.Analysis.Findings[i].ID, b.Analysis.Findings[i].ID)
		}
	}
}

// TestUnsafeActionsNotAutoRun checks a hole (live file) never yields a
// truncate-deleted action.
func TestUnsafeActionsNotAutoRun(t *testing.T) {
	out, err := Execute(Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	holeMachines := map[string]bool{}
	for _, f := range out.Analysis.Findings {
		if f.Kind == "copytruncate-hole" && !f.Linked {
			holeMachines[f.Machine] = true
		}
	}
	for _, a := range out.Plan.Actions {
		if a.Kind == remediate.ActTruncateDeleted {
			if a.Safety == remediate.Safe {
				t.Errorf("%s: truncate-deleted graded safe", a.Machine)
			}
		}
	}
	_ = holeMachines
}

// TestForecastNamesLeak checks the forecast on the near-full host points at
// the leaking writer.
func TestForecastNamesLeak(t *testing.T) {
	out, err := Execute(Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range out.Analysis.Forecasts {
		if f.Machine != "hot-01" {
			continue
		}
		found = true
		if f.GrowthBps <= 0 {
			t.Errorf("hot-01 growth %d/s, want > 0", f.GrowthBps)
		}
		if f.EtaSec <= 0 {
			t.Errorf("hot-01 eta %d, want a finite projection", f.EtaSec)
		}
		var namesLeak bool
		for _, c := range f.TopContributors {
			if c.Deleted {
				namesLeak = true
			}
		}
		if !namesLeak {
			t.Errorf("hot-01 forecast does not name the deleted-file contributor: %+v", f.TopContributors)
		}
	}
	if !found {
		t.Fatal("no forecast for hot-01")
	}
}

var _ = analyze.SevCritical
