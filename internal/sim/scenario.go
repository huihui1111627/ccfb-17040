package sim

import (
	"fmt"

	"disklab/internal/vfs"
)

// GroundTruth is the planted answer key for one host, used by the harness to
// score the analyzer. Everything here is declared at build time, never inferred.
type GroundTruth struct {
	HostName    string                `json:"host"`
	ProcessTags map[int][]IssueTag    `json:"process_tags"` // pid -> tags
	RotatorTags map[string][]IssueTag `json:"rotator_tags"` // rotator name -> tags
	FileTags    map[string]IssueTag   `json:"file_tags"`    // path -> tag
	ContainerNS []string              `json:"container_namespaces"`
	// PlantedReclaimable is the set of pids expected to hold reclaimable space
	// (orphan handles) at end of run; exact bytes come from the live engine.
	PlantedOrphanPIDs []int `json:"planted_orphan_pids"`
	// PlantedFightPIDs run both self-rotation and an external rotator; detected
	// via colliding rotation events rather than persistent orphans.
	PlantedFightPIDs []int `json:"planted_fight_pids"`
}

// BuildScenario deterministically generates a busy host containing every
// failure mode plus benign distractors. seed varies sizes/timing, not shape.
func BuildScenario(hostName string, seed int64) (Spec, GroundTruth) {
	spec := Spec{
		HostName: hostName,
		Capacity: 2 * 1024 * 1024 * 1024, // 2 GiB device
		Ticks:    144,                    // 144 * 10s = 24 virtual hours
	}
	gt := GroundTruth{
		HostName:    hostName,
		ProcessTags: map[int][]IssueTag{},
		RotatorTags: map[string][]IssueTag{},
		FileTags:    map[string]IssueTag{},
	}
	addProc := func(ps ProcessSpec) ProcessSpec {
		spec.Processes = append(spec.Processes, ps)
		gt.ProcessTags[1000+len(spec.Processes)-1] = ps.Tags
		return ps
	}
	addRot := func(rs RotatorSpec) {
		spec.Rotators = append(spec.Rotators, rs)
		gt.RotatorTags[rs.Name] = rs.Tags
	}

	// ---- 1. Orphan: rename rotation, process ignores SIGHUP (the PagerDuty case)
	for i := 0; i < 4; i++ {
		pid := 1000 + len(spec.Processes)
		p := fmt.Sprintf("/var/log/svc%d/app.log", i)
		addProc(ProcessSpec{
			Name: fmt.Sprintf("orphaner-%d", i), Namespace: "host", LogPath: p,
			Style: StyleAppendNoSignal, WriteRate: int64(vfs.BlockSize) * int64(3+i),
			Tags: []IssueTag{TagOrphanNoReopen},
		})
		addRot(RotatorSpec{
			Name: "r-orphan-" + fmt.Sprint(i), Namespace: "host", TargetPath: p,
			Method: RotateRename, SendSIGHUP: true, TargetPID: pid,
			Interval: 36, Tags: []IssueTag{TagOrphanNoReopen},
		})
		gt.PlantedOrphanPIDs = append(gt.PlantedOrphanPIDs, pid)
	}

	// ---- 2. Healthy: rename + SIGHUP, process reopens correctly
	for i := 0; i < 3; i++ {
		pid := 1000 + len(spec.Processes)
		p := fmt.Sprintf("/var/log/healthy%d/api.log", i)
		addProc(ProcessSpec{
			Name: fmt.Sprintf("healthy-%d", i), Namespace: "host", LogPath: p,
			Style: StyleAppendSIGHUP, WriteRate: int64(vfs.BlockSize) * 2,
			Tags: []IssueTag{TagHealthyReopen},
		})
		addRot(RotatorSpec{
			Name: "r-healthy-" + fmt.Sprint(i), Namespace: "host", TargetPath: p,
			Method: RotateRename, SendSIGHUP: true, TargetPID: pid,
			Interval: 24, Tags: []IssueTag{TagHealthyReopen},
		})
	}

	// ---- 3. copytruncate: holes + log loss (fixed-offset writer)
	for i := 0; i < 3; i++ {
		pid := 1000 + len(spec.Processes)
		p := fmt.Sprintf("/var/log/legacy%d/old.log", i)
		addProc(ProcessSpec{
			Name: fmt.Sprintf("legacy-%d", i), Namespace: "host", LogPath: p,
			Style: StyleFixedOffset, WriteRate: int64(vfs.BlockSize) * 4,
			Tags: []IssueTag{TagCopyTruncateHole, TagCopyTruncateLoss},
		})
		addRot(RotatorSpec{
			Name: "r-copytrunc-" + fmt.Sprint(i), Namespace: "host", TargetPath: p,
			Method: RotateCopyTrunc, Interval: 30, RotateSize: int64(vfs.BlockSize) * 120,
			Tags: []IssueTag{TagCopyTruncateHole, TagCopyTruncateLoss},
		})
		_ = pid
	}

	// ---- 4. Rotation fight: process self-rotates AND external rotator runs.
	// The external interval is offset so its final run lands after the process's
	// last self-rotation, leaving it holding an orphan at end of run; earlier
	// collisions produce a trail of conflicting rotate/self-rotate events.
	for i := 0; i < 3; i++ {
		pid := 1000 + len(spec.Processes)
		p := fmt.Sprintf("/var/log/fight%d/battle.log", i)
		addProc(ProcessSpec{
			Name: fmt.Sprintf("fighter-%d", i), Namespace: "host", LogPath: p,
			Style: StyleSelfRotate, WriteRate: int64(vfs.BlockSize) * 3,
			RotateEvery: 30, Tags: []IssueTag{TagRotateFight},
		})
		addRot(RotatorSpec{
			Name: "r-fight-" + fmt.Sprint(i), Namespace: "host", TargetPath: p,
			Method: RotateRename, SendSIGHUP: false, Interval: 45,
			Tags: []IssueTag{TagRotateFight},
		})
		// Fighters self-reopen, so they are not persistent orphan holders; the
		// defect is evidenced by colliding self-rotate vs external events and the
		// process writing into a file that has been renamed aside.
		gt.PlantedFightPIDs = append(gt.PlantedFightPIDs, pid)
	}

	// ---- 5. Container-hidden: same device, invisible to host tree
	for i := 0; i < 3; i++ {
		ns := fmt.Sprintf("container%d", i+1)
		gt.ContainerNS = append(gt.ContainerNS, ns)
		addProc(ProcessSpec{
			Name: fmt.Sprintf("cside-%d", i), Namespace: ns,
			LogPath: "/app/logs/sidecar.log",
			Style:   StyleContainerHidden, WriteRate: int64(vfs.BlockSize) * int64(5+i),
			Tags: []IssueTag{TagContainerHidden},
		})
	}
	// One container also gets an orphan (deleted-but-open inside the container),
	// doubly invisible to host-side du.
	{
		pid := 1000 + len(spec.Processes)
		ns := "container1"
		p := "/app/logs/trapped.log"
		addProc(ProcessSpec{
			Name: "cside-trapped", Namespace: ns, LogPath: p,
			Style: StyleAppendNoSignal, WriteRate: int64(vfs.BlockSize) * 4,
			Tags: []IssueTag{TagContainerHidden, TagOrphanNoReopen},
		})
		addRot(RotatorSpec{
			Name: "r-container-trap", Namespace: ns, TargetPath: p,
			Method: RotateRename, SendSIGHUP: false, Interval: 40,
			Tags: []IssueTag{TagContainerHidden, TagOrphanNoReopen},
		})
		gt.PlantedOrphanPIDs = append(gt.PlantedOrphanPIDs, pid)
	}

	// ---- 6. Benign: big static files and a healthy growing log
	spec.StaticBigFiles = append(spec.StaticBigFiles,
		BigFileSpec{Namespace: "host", Path: "/var/lib/db/heap1.tbl", Size: 300 * 1024 * 1024, Tag: TagBenignBigFile},
		BigFileSpec{Namespace: "host", Path: "/var/lib/db/heap2.tbl", Size: 250 * 1024 * 1024, Tag: TagBenignBigFile},
		BigFileSpec{Namespace: "host", Path: "/cores/core.1234", Size: 180 * 1024 * 1024, Tag: TagBenignBigFile},
	)
	for _, bf := range spec.StaticBigFiles {
		gt.FileTags[bf.Path] = bf.Tag
	}
	addProc(ProcessSpec{
		Name: "calm-writer", Namespace: "host", LogPath: "/var/log/steady/info.log",
		Style: StyleSilentAppend, WriteRate: int64(vfs.BlockSize),
		Tags: []IssueTag{TagBenignNoRotation},
	})

	return spec, gt
}
