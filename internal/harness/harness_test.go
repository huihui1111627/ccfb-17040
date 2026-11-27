package harness

import (
	"testing"

	"disklab/internal/analyzer"
)

func TestValidationAcrossSeeds(t *testing.T) {
	for _, seed := range []int64{1, 2, 7, 99, 2024, 55555} {
		rep, _, err := Run("node-x", seed)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		if !rep.GapAccounted {
			t.Errorf("seed %d: gap not fully accounted", seed)
		}
		if !rep.ReclaimMatched {
			t.Errorf("seed %d: reclaim predicted %d vs actual %d",
				seed, rep.TotalPredicted, rep.TotalActual)
		}
		for fam, sc := range rep.IssueScores {
			if sc.FalsePositive != 0 || sc.FalseNegative != 0 {
				t.Errorf("seed %d family %s not perfect: %+v", seed, fam, sc)
			}
		}
		if len(rep.Mismatches) != 0 {
			t.Errorf("seed %d: %d mismatches", seed, len(rep.Mismatches))
		}
	}
}

func TestValidationAgainstGroundTruth(t *testing.T) {
	rep, engine, err := Run("node-1", 42)
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("host=%s gap accounted=%v unaccounted=%d", rep.Host, rep.GapAccounted, rep.GapDelta)
	for name, sc := range rep.IssueScores {
		t.Logf("family=%-24s TP=%d FP=%d FN=%d precision=%.2f recall=%.2f",
			name, sc.TruePositive, sc.FalsePositive, sc.FalseNegative, sc.Precision(), sc.Recall())
	}
	t.Logf("reclaim: predicted=%d actual=%d match=%v (%.2f MiB freed)",
		rep.TotalPredicted, rep.TotalActual, rep.ReclaimMatched,
		float64(rep.TotalActual)/1024/1024)
	for _, rc := range rep.ReclaimChecks {
		t.Logf("  reclaim pid=%d action=%s safety=%s pred=%d actual=%d match=%v",
			rc.PID, rc.Action, rc.Safety, rc.PredictedFree, rc.ActualFree, rc.Matched)
	}
	t.Logf("forecast alert=%v eta=%s", rep.ForecastAlert, rep.ForecastETA)

	if !rep.GapAccounted {
		t.Errorf("device/host gap not fully accounted: %d bytes unexplained", rep.GapDelta)
	}
	for name, sc := range rep.IssueScores {
		if sc.FalsePositive != 0 || sc.FalseNegative != 0 {
			t.Errorf("family %s not perfect: %+v", name, sc)
		}
	}
	if len(rep.Mismatches) != 0 {
		for _, m := range rep.Mismatches {
			t.Errorf("mismatch %s %s: %s", m.Kind, m.Subject, m.Detail)
		}
	}
	if !rep.ReclaimMatched {
		t.Errorf("reclaim prediction mismatch: predicted %d, actual %d",
			rep.TotalPredicted, rep.TotalActual)
	}

	// Sanity: analyzer must have found the major families.
	wantFamilies := []string{
		"deleted_no_reopen", "copytruncate_hole", "copytruncate_log_loss",
		"self_vs_external_fight", "container_hidden",
	}
	for _, f := range wantFamilies {
		if rep.IssueScores[f].TruePositive == 0 {
			t.Errorf("expected true positives for %s", f)
		}
	}

	// After reclaim, no orphan may still hold blocks. A truncated inode can
	// linger with zero blocks while the handle stays open — that is expected.
	gap := analyzer.AnalyzeGap(engine)
	for _, c := range gap.Components {
		if c.Category == "deleted_open_orphan" && c.Bytes > 0 {
			t.Errorf("orphan still holds blocks after reclaim: ino=%d bytes=%d", c.Ino, c.Bytes)
		}
	}
}
