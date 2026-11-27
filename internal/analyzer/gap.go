// Package analyzer turns the simulated file-system state and event stream into
// the four deliverables an SRE needs: gap attribution, rotation-bug detection
// with evidence, safe reclaim plans, and fill-time forecasting.
package analyzer

import (
	"fmt"
	"sort"

	"disklab/internal/sim"
	"disklab/internal/vfs"
)

// GapCategory partitions the difference between device usage and what a
// host-side "du" can see.
type GapCategory string

const (
	GapOrphan         GapCategory = "deleted_open_orphan"
	GapContainer      GapCategory = "container_namespace"
	GapSparseOverhead GapCategory = "sparse_overhead"
)

// GapComponent is one contributor to the device-vs-directory delta.
type GapComponent struct {
	Category   GapCategory `json:"category"`
	Namespace  string      `json:"namespace"`
	Ino        int         `json:"ino"`
	Path       string      `json:"path"`
	HolderPIDs []int       `json:"holder_pids"`
	Bytes      int64       `json:"bytes"`
	Detail     string      `json:"detail"`
}

// OrphanView is a deleted-but-open file with its holders and growth.
type OrphanView struct {
	Ino        int     `json:"ino"`
	Namespace  string  `json:"namespace"`
	Path       string  `json:"path"` // original open path
	Holders    []int   `json:"holder_pids"`
	Allocated  int64   `json:"allocated_bytes"`
	Logical    int64   `json:"logical_size"`
	GrowthBPS  float64 `json:"growth_bytes_per_sec"`
	OpenEvents int     `json:"open_events"`
}

// GapReport answers question 1: where the "missing" space went.
type GapReport struct {
	Capacity    int64            `json:"capacity"`
	DeviceUsed  int64            `json:"device_used"`
	HostDirView int64            `json:"host_dir_view"`
	TotalGap    int64            `json:"total_gap"`
	Components  []GapComponent   `json:"components"`
	ByCategory  map[string]int64 `json:"by_category"`
	Orphans     []OrphanView     `json:"orphans"`
	Accounted   bool             `json:"gap_fully_accounted"`
}

// AnalyzeGap attributes every byte between host du and device accounting.
func AnalyzeGap(e *sim.Engine) GapReport {
	rep := GapReport{
		Capacity:    e.Device().Capacity(),
		DeviceUsed:  e.Device().Used(),
		HostDirView: e.HostNS().DirViewUsed("/"),
		ByCategory:  map[string]int64{},
	}
	rep.TotalGap = rep.DeviceUsed - rep.HostDirView

	// holder index: ino -> pids (handle actor parsing)
	holders := map[int]map[int]bool{}
	for _, h := range e.Device().AllHandles() {
		pid := sim.PIDFromActor(h.Actor)
		if holders[h.Ino] == nil {
			holders[h.Ino] = map[int]bool{}
		}
		holders[h.Ino][pid] = true
	}

	var comps []GapComponent
	var orphanTotal, containerTotal int64
	seenOrphan := map[int]bool{}
	seenContainer := map[int]bool{}

	for _, in := range e.Device().AllInodes() {
		pids := sortedPIDs(holders[in.ID])
		// Orphans: unlinked but still open.
		if in.Links == 0 && in.OpenCount > 0 && !seenOrphan[in.ID] {
			seenOrphan[in.ID] = true
			b := in.AllocatedBytes()
			orphanTotal += b
			comps = append(comps, GapComponent{
				Category: GapOrphan, Namespace: in.NS, Ino: in.ID,
				Path: in.OpenPath, HolderPIDs: pids, Bytes: b,
				Detail: "unlinked inode kept alive by open handle(s)",
			})
			continue
		}
		// Container files: not visible to host tree.
		if in.NS != "host" && in.Links > 0 && !seenContainer[in.ID] {
			seenContainer[in.ID] = true
			b := in.AllocatedBytes()
			containerTotal += b
			comps = append(comps, GapComponent{
				Category: GapContainer, Namespace: in.NS, Ino: in.ID,
				Path: in.OpenPath, HolderPIDs: pids, Bytes: b,
				Detail: "file lives in a container mount namespace",
			})
		}
	}

	// Sparse overhead: linked host files whose logical size exceeds allocated
	// blocks do NOT create a positive gap, but copytruncate files show holes
	// that "du --apparent-size" would over-report. Report separately for
	// evidence even though block accounting already excludes holes.
	var sparseTotal int64
	for _, w := range e.HostNS().Walk("/") {
		if in, ok := e.Device().Inode(w.Ino); ok && in.HasHole() {
			sparseTotal += w.Size - w.Allocated
			comps = append(comps, GapComponent{
				Category: GapSparseOverhead, Namespace: "host", Ino: w.Ino,
				Path: w.Path, Bytes: w.Size - w.Allocated,
				Detail: "sparse holes: apparent size larger than blocks",
			})
		}
	}

	sort.Slice(comps, func(i, j int) bool { return comps[i].Bytes > comps[j].Bytes })
	rep.Components = comps
	rep.ByCategory[string(GapOrphan)] = orphanTotal
	rep.ByCategory[string(GapContainer)] = containerTotal
	rep.ByCategory[string(GapSparseOverhead)] = sparseTotal

	// Orphans with growth rates from samples.
	for _, c := range comps {
		if c.Category != GapOrphan {
			continue
		}
		in, _ := e.Device().Inode(c.Ino)
		growth := orphanGrowthBPS(e, c.Ino)
		rep.Orphans = append(rep.Orphans, OrphanView{
			Ino: c.Ino, Namespace: c.Namespace, Path: c.Path,
			Holders: c.HolderPIDs, Allocated: in.AllocatedBytes(),
			Logical: in.Size, GrowthBPS: growth,
			OpenEvents: in.OpenCount,
		})
	}
	// Gap is fully accounted when orphan + container bytes explain it.
	rep.Accounted = orphanTotal+containerTotal == rep.TotalGap
	return rep
}

func sortedPIDs(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for pid := range m {
		out = append(out, pid)
	}
	sort.Ints(out)
	return out
}

// orphanGrowthBPS estimates bytes/sec an orphan is growing from recent samples,
// using the delta of that inode's allocated size across the last two windows.
// The engine stores only aggregate samples, so we recompute from events:
// sum EvWrite bytes for the inode over the final 6 ticks, divided by window.
func orphanGrowthBPS(e *sim.Engine, ino int) float64 {
	evs := e.Device().AllEvents()
	cutoff := e.Tick() - 6
	if cutoff < 0 {
		cutoff = 0
	}
	var bytes int64
	var firstTick, lastTick = -1, -1
	for _, ev := range evs {
		if ev.Ino != ino {
			continue
		}
		if ev.Kind == vfs.EvWrite && ev.Tick >= cutoff {
			bytes += ev.Bytes
			if firstTick < 0 || ev.Tick < firstTick {
				firstTick = ev.Tick
			}
			if ev.Tick > lastTick {
				lastTick = ev.Tick
			}
		}
	}
	if lastTick <= firstTick || firstTick < 0 {
		return 0
	}
	seconds := float64((lastTick - firstTick + 1)) * sim.TickSeconds
	if seconds <= 0 {
		return 0
	}
	return float64(bytes) / seconds
}

// Describe renders a compact human-readable attribution line.
func (r GapReport) Describe() string {
	return fmt.Sprintf("device=%d MiB hostdu=%d MiB gap=%d MiB (orphan=%d MiB container=%d MiB) accounted=%v",
		r.DeviceUsed/1024/1024, r.HostDirView/1024/1024, r.TotalGap/1024/1024,
		r.ByCategory[string(GapOrphan)]/1024/1024,
		r.ByCategory[string(GapContainer)]/1024/1024, r.Accounted)
}
