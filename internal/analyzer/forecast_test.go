package analyzer

import (
	"math"
	"testing"

	"disklab/internal/sim"
	"disklab/internal/vfs"
)

func TestForecastAlertsOnFastFill(t *testing.T) {
	// Small device, aggressive writer: fill time must land inside the horizon.
	spec := sim.Spec{
		HostName: "flood", Capacity: vfs.BlockSize * 400, Ticks: 60,
		Processes: []sim.ProcessSpec{{
			Name: "flood", Namespace: "host", LogPath: "/var/log/f.log",
			Style: sim.StyleSilentAppend, WriteRate: vfs.BlockSize * 4,
		}},
	}
	e, err := sim.NewEngine(spec, 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Run(); err != nil {
		t.Fatal(err)
	}
	f := ForecastFit(e, 24)
	t.Logf("growth=%.1f B/s eta=%s confidence=%.3f alert=%v enospc=%d",
		f.RecentGrowthBPS, f.FormatETA(), f.Confidence, f.Alert, e.ENOSPCTicks)
	if f.RecentGrowthBPS <= 0 {
		t.Fatal("expected positive growth rate")
	}
	if math.IsInf(f.SecondsToFill, 1) {
		t.Fatal("expected a finite fill time")
	}
	if f.Confidence < 0.9 {
		t.Fatalf("linear growth should fit tightly, got R^2=%.3f", f.Confidence)
	}
	if !f.Alert {
		t.Fatal("fast-filling disk must raise a fill-time alert")
	}
}

func TestForecastNoAlertWhenFlat(t *testing.T) {
	spec := sim.Spec{
		HostName: "calm", Capacity: vfs.BlockSize * 4000, Ticks: 40,
		Processes: []sim.ProcessSpec{{
			Name: "calm", Namespace: "host", LogPath: "/var/log/c.log",
			Style: sim.StyleSilentAppend, WriteRate: vfs.BlockSize / 4,
		}},
	}
	e, err := sim.NewEngine(spec, 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Run(); err != nil {
		t.Fatal(err)
	}
	f := ForecastFit(e, 24)
	if f.Alert {
		t.Fatalf("slow growth must not alert, eta=%s", f.FormatETA())
	}
}
