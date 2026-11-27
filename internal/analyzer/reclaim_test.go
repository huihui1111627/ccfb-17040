package analyzer

import (
	"testing"

	"disklab/internal/sim"
	"disklab/internal/vfs"
)

// TestReclaimSafetyAndActualRelease builds a controlled two-process host:
// one SIGHUP-capable orphan holder and one signal-ignorant O_APPEND holder,
// then verifies the safety verdicts and that execution frees exactly what was
// predicted without restarting either process.
func TestReclaimSafetyAndActualRelease(t *testing.T) {
	spec := sim.Spec{
		HostName: "reclaim", Capacity: 1 << 28, Ticks: 80,
		Processes: []sim.ProcessSpec{
			{Name: "smart", Namespace: "host", LogPath: "/var/log/smart/a.log",
				Style: sim.StyleAppendSIGHUP, WriteRate: vfs.BlockSize * 3},
			{Name: "stubborn", Namespace: "host", LogPath: "/var/log/stubborn/b.log",
				Style: sim.StyleAppendNoSignal, WriteRate: vfs.BlockSize * 3},
		},
		Rotators: []sim.RotatorSpec{
			{Name: "r-smart", Namespace: "host", TargetPath: "/var/log/smart/a.log",
				Method: sim.RotateRename, SendSIGHUP: true, TargetPID: 1000, Interval: 30},
			{Name: "r-stub", Namespace: "host", TargetPath: "/var/log/stubborn/b.log",
				Method: sim.RotateRename, SendSIGHUP: true, TargetPID: 1001, Interval: 30},
		},
	}
	e, err := sim.NewEngine(spec, 11)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Run(); err != nil {
		t.Fatal(err)
	}

	plans := PlanReclaims(e)
	if len(plans) == 0 {
		t.Fatal("expected reclaim plans for the stubborn orphan")
	}
	byPID := map[int]ReclaimPlan{}
	for _, p := range plans {
		byPID[p.PID] = p
	}

	// The smart process reopens correctly, so it holds no orphan at end of run;
	// only the stubborn one should have a plan.
	if _, ok := byPID[1000]; ok {
		t.Errorf("SIGHUP-capable process should not leave an orphan to reclaim")
	}
	stub, ok := byPID[1001]
	if !ok {
		t.Fatalf("stubborn process must have a reclaim plan, got plans=%+v", plans)
	}
	if stub.Safety != SafeWithLoss {
		t.Errorf("signal-ignorant O_APPEND writer: want safe_with_data_loss, got %s", stub.Safety)
	}
	if stub.Action != ActionTruncateOrphan {
		t.Errorf("want truncate_orphan for non-reopening writer, got %s", stub.Action)
	}

	before := e.Device().Used()
	res := Execute(e, stub)
	if !res.Applied {
		t.Fatalf("reclaim not applied: %s", res.Note)
	}
	if !res.PredictionOK {
		t.Errorf("predicted %d but freed %d", stub.PredictedFree, res.ActualFree)
	}
	if e.Device().Used() != before-stub.PredictedFree {
		t.Errorf("device used did not drop by predicted amount")
	}

	// The process must still be alive and able to keep writing through its fd;
	// reclaim truncates the open inode, it never restarts the process.
	proc := e.Processes()[1]
	if !proc.Alive() {
		t.Fatal("process must not be restarted")
	}
}
