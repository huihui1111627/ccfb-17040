package remediate_test

import (
	"testing"

	"hostsim/internal/remediate"
	"hostsim/internal/run"
)

// TestTruncateDeletedNeverTargetsLiveFile verifies the safety invariant: a
// truncate-deleted action is only produced for unlinked inodes.
func TestTruncateDeletedNeverTargetsLiveFile(t *testing.T) {
	out, err := run.Execute(run.Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range out.Plan.Actions {
		if a.Kind != remediate.ActTruncateDeleted {
			continue
		}
		// Every truncate-deleted action must carry a deleted inode.
		m, _ := out.Fleet.Machine(a.Machine)
		in, ok := m.FS.InodeByID(a.Inode)
		if !ok {
			t.Errorf("%s: inode %d missing", a.Machine, a.Inode)
			continue
		}
		if in.Links != 0 {
			t.Errorf("%s: truncate-deleted on linked inode %d (links=%d)", a.Machine, a.Inode, in.Links)
		}
	}
}

// TestHoleNeverYieldsTruncate verifies that a sparse-hole finding on a live
// file does not produce a truncate-deleted action (which would destroy data).
func TestHoleNeverYieldsTruncate(t *testing.T) {
	out, err := run.Execute(run.Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	holeFindings := map[string]bool{}
	for _, f := range out.Analysis.Findings {
		if f.Kind == "copytruncate-hole" {
			holeFindings[f.ID] = true
		}
	}
	for _, a := range out.Plan.Actions {
		if a.Kind == remediate.ActTruncateDeleted && holeFindings[a.FindingID] {
			t.Errorf("%s: truncate-deleted produced for a hole finding %s", a.Machine, a.FindingID)
		}
	}
}

// TestSafetyGrades checks every action carries a grade and reasoning.
func TestSafetyGrades(t *testing.T) {
	out, err := run.Execute(run.Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range out.Plan.Actions {
		if a.Reason == "" {
			t.Errorf("%s %s: no reason", a.Machine, a.Kind)
		}
		if a.Safety == "" {
			t.Errorf("%s %s: no safety grade", a.Machine, a.Kind)
		}
		if a.Command == "" {
			t.Errorf("%s %s: no command", a.Machine, a.Kind)
		}
	}
}

// TestExecuteMeasuresActual verifies remediate.Execute reports a non-negative actual for
// a successful truncate and the error is small.
func TestExecuteMeasuresActual(t *testing.T) {
	out, err := run.Execute(run.Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	var ran int
	for _, a := range out.Plan.Actions {
		if a.Kind != remediate.ActTruncateDeleted {
			continue
		}
		res := remediate.Execute(out.Fleet, a)
		if !res.Ran {
			t.Errorf("%s: truncate failed: %s", a.Machine, res.Err)
			continue
		}
		ran++
		if res.Actual <= 0 {
			t.Errorf("%s: truncate freed %d bytes", a.Machine, res.Actual)
		}
		if abs(res.Error) > res.Predicted/10 {
			t.Errorf("%s: prediction error %d on %d", a.Machine, res.Error, res.Predicted)
		}
	}
	if ran == 0 {
		t.Fatal("no truncate-deleted actions executed")
	}
}

// TestUnsafeNotAutoRun verifies remediate.ExecutePlan refuses unsafe actions.
func TestUnsafeNotAutoRun(t *testing.T) {
	out, err := run.Execute(run.Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	plan := remediate.Plan{Actions: []remediate.Action{{ID: "x", Machine: "app-01", Kind: remediate.ActRestartProcess, Safety: remediate.Unsafe}}}
	res := remediate.ExecutePlan(out.Fleet, plan)
	if len(res) != 1 || res[0].Ran {
		t.Fatalf("unsafe action ran: %+v", res)
	}
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}
