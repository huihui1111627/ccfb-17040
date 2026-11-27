package sim

import (
	"testing"

	"disklab/internal/vfs"
)

func TestScenarioProducesPlantedConditions(t *testing.T) {
	spec, gt := BuildScenario("node-1", 42)
	e, err := NewEngine(spec, 42)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Run(); err != nil {
		t.Fatal(err)
	}

	var orphanBytes int64
	var orphans int
	var holes int
	var lost int64
	for _, in := range e.Device().AllInodes() {
		if in.Links == 0 && in.OpenCount > 0 {
			orphans++
			orphanBytes += in.AllocatedBytes()
		}
		if in.HasHole() && in.Links > 0 {
			holes++
		}
	}
	for _, p := range e.Processes() {
		lost += p.BytesLost
	}

	t.Logf("ticks=%d procs=%d rotators=%d", e.Tick(), len(e.Processes()), len(e.Rotators()))
	t.Logf("device used=%.1f MiB host view=%.1f MiB gap=%.1f MiB",
		mib(e.Device().Used()), mib(e.HostNS().DirViewUsed("/")),
		mib(e.Device().Used()-e.HostNS().DirViewUsed("/")))
	t.Logf("orphans=%d orphanBytes=%.1f MiB", orphans, mib(orphanBytes))
	t.Logf("sparse linked files=%d total lost bytes=%d", holes, lost)
	t.Logf("enospc ticks=%d", e.ENOSPCTicks)
	t.Logf("container namespaces=%v", gt.ContainerNS)

	if orphans == 0 {
		t.Fatal("expected deleted-but-open orphans")
	}
	if orphanBytes == 0 {
		t.Fatal("orphans should hold real blocks")
	}
	if holes == 0 {
		t.Fatal("expected copytruncate sparse holes")
	}
	if lost == 0 {
		t.Fatal("expected copytruncate log loss")
	}
	// Host tree must under-report device usage (containers + orphans).
	if e.HostNS().DirViewUsed("/") >= e.Device().Used() {
		t.Fatal("host dir view should be strictly below device usage")
	}
	// Every planted orphan pid must actually hold an orphan at end of run.
	holderPIDs := map[int]bool{}
	for _, h := range e.Device().AllHandles() {
		if in, ok := e.Device().Inode(h.Ino); ok && in.Links == 0 {
			holderPIDs[pidFromActor(h.Actor)] = true
		}
	}
	for _, pid := range gt.PlantedOrphanPIDs {
		if !holderPIDs[pid] {
			t.Errorf("planted orphan pid %d not holding an orphan", pid)
		}
	}
}

func mib(b int64) float64 { return float64(b) / 1024 / 1024 }

func pidFromActor(actor string) int {
	var pid int
	for i, r := range actor {
		if r == ':' {
			for _, r2 := range actor[i+1:] {
				if r2 >= '0' && r2 <= '9' {
					pid = pid*10 + int(r2-'0')
				}
			}
			break
		}
	}
	return pid
}

func TestENOSPCUnderTinyDisk(t *testing.T) {
	spec := Spec{
		HostName: "tiny", Capacity: vfs.BlockSize * 12, Ticks: 20,
		Processes: []ProcessSpec{{
			Name: "flood", Namespace: "host", LogPath: "/var/log/f.log",
			Style: StyleAppendNoSignal, WriteRate: vfs.BlockSize * 2,
		}},
	}
	e, err := NewEngine(spec, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Run(); err != nil {
		t.Fatal(err)
	}
	if e.ENOSPCTicks == 0 {
		t.Fatal("tiny disk must produce ENOSPC write failures")
	}
}
