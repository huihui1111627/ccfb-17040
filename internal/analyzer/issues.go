package analyzer

import (
	"fmt"
	"sort"

	"disklab/internal/sim"
	"disklab/internal/vfs"
)

// IssueType enumerates the rotation misconfigurations the detector looks for.
type IssueType string

const (
	IssueOrphanNoReopen   IssueType = "deleted_no_reopen"
	IssueCopyTruncateHole IssueType = "copytruncate_hole"
	IssueCopyTruncateLoss IssueType = "copytruncate_log_loss"
	IssueRotateFight      IssueType = "self_vs_external_fight"
	IssueContainerHidden  IssueType = "container_hidden"
)

// Severity ranks how urgently an issue needs action.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevInfo     Severity = "info"
)

// Evidence is one concrete fact supporting an Issue.
type Evidence struct {
	Kind    string `json:"kind"` // event kind or state check
	Path    string `json:"path"`
	Ino     int    `json:"ino"`
	Tick    int    `json:"tick"`
	Message string `json:"message"`
}

// Issue is one detected problem with the evidence backing it.
type Issue struct {
	Type         IssueType  `json:"type"`
	Severity     Severity   `json:"severity"`
	PID          int        `json:"pid"`
	Namespace    string     `json:"namespace"`
	LogPath      string     `json:"log_path"`
	Rotator      string     `json:"rotator,omitempty"`
	Title        string     `json:"title"`
	Summary      string     `json:"summary"`
	Evidences    []Evidence `json:"evidence"`
	BytesAtStake int64      `json:"bytes_at_stake"`
}

// DetectIssues scans state + events and returns every misconfiguration found.
func DetectIssues(e *sim.Engine) []Issue {
	var issues []Issue
	issues = append(issues, detectOrphans(e)...)
	issues = append(issues, detectCopyTruncate(e)...)
	issues = append(issues, detectFights(e)...)
	issues = append(issues, detectContainerHidden(e)...)
	sort.SliceStable(issues, func(i, j int) bool {
		if issues[i].Severity != issues[j].Severity {
			return sevRank(issues[i].Severity) < sevRank(issues[j].Severity)
		}
		return issues[i].PID < issues[j].PID
	})
	return issues
}

func sevRank(s Severity) int {
	switch s {
	case SevCritical:
		return 0
	case SevHigh:
		return 1
	case SevMedium:
		return 2
	default:
		return 3
	}
}

//  1. Deleted-but-open with no reopen: an unlink/rename event on the process's
//     log path, followed by continued EvWrite on the same inode and no EvReopen.
func detectOrphans(e *sim.Engine) []Issue {
	var out []Issue
	evs := e.Device().AllEvents()
	// Build per-ino event index of the relevant kinds.
	type key struct {
		ns  string
		ino int
	}
	unlinked := map[key]vfs.Event{}
	reopened := map[key]bool{}
	writesAfter := map[key]int64{}
	for _, ev := range evs {
		k := key{ns: nsOf(ev.Path), ino: ev.Ino}
		switch ev.Kind {
		case vfs.EvUnlink:
			unlinked[k] = ev
		case vfs.EvRename:
			// Rename moves the live inode away; treat as an unlink of that ino
			// from the process's perspective.
			unlinked[k] = ev
		case vfs.EvReopen:
			reopened[k] = true
		case vfs.EvWrite:
			if _, gone := unlinked[k]; gone {
				writesAfter[k] += ev.Bytes
			}
		}
	}

	for _, p := range e.Processes() {
		// Does this pid currently hold an unlinked inode?
		for _, h := range handlesOfPID(e, p.PID) {
			in, ok := e.Device().Inode(h.Ino)
			if !ok || in.Links != 0 {
				continue
			}
			k := key{ns: in.NS, ino: in.ID}
			if reopened[k] {
				continue
			}
			ev := unlinked[k]
			out = append(out, Issue{
				Type:      IssueOrphanNoReopen,
				Severity:  SevCritical,
				PID:       p.PID,
				Namespace: p.Spec.Namespace,
				LogPath:   p.Spec.LogPath,
				Title:     "deleted log still held open; process never reopened",
				Summary: fmt.Sprintf(
					"rotator removed %s at tick %d but pid %d (%s) ignores reopen signals and keeps writing the orphan; %d bytes written after deletion",
					p.Spec.LogPath, ev.Tick, p.PID, p.Spec.Name, writesAfter[k]),
				BytesAtStake: in.AllocatedBytes(),
				Evidences: []Evidence{
					{Kind: string(ev.Kind), Path: ev.Path, Ino: in.ID, Tick: ev.Tick,
						Message: "directory entry removed while handle open"},
					{Kind: "state", Path: in.OpenPath, Ino: in.ID,
						Message: fmt.Sprintf("inode links=%d opencount=%d allocated=%d bytes, hole=%v",
							in.Links, in.OpenCount, in.AllocatedBytes(), in.HasHole())},
					{Kind: "write_after_unlink", Path: in.OpenPath, Ino: in.ID,
						Message: fmt.Sprintf("%d bytes written to orphan since deletion", writesAfter[k])},
				},
			})
		}
	}
	return out
}

// 2) copytruncate: holes in the linked log and bytes lost in the race window.
func detectCopyTruncate(e *sim.Engine) []Issue {
	var out []Issue
	for _, p := range e.Processes() {
		if p.Spec.Style != sim.StyleFixedOffset && p.BytesLost == 0 {
			continue
		}
		in, ok := e.Device().Inode(p.LogIno())
		if !ok {
			continue
		}
		var evs []Evidence
		var hasHole bool
		// Holes may live on rotated-away inodes too; scan all inodes for this path.
		for _, cand := range e.Device().AllInodes() {
			if cand.NS == p.Spec.Namespace && cand.HasHole() &&
				(cand.OpenPath == p.Spec.LogPath || isRotatedOf(cand.OpenPath, p.Spec.LogPath)) {
				hasHole = true
				evs = append(evs, Evidence{
					Kind: "sparse_hole", Path: cand.OpenPath, Ino: cand.ID,
					Message: fmt.Sprintf("logical %d bytes but only %d blocks allocated; fixed-offset writer created a hole after truncate",
						cand.Size, cand.AllocatedBlocks()),
				})
			}
		}
		// Truncate events on the live path (cap the list: a misconfigured
		// copytruncate can fire every tick, which floods the evidence panel).
		var truncEv []Evidence
		for _, ev := range e.Device().AllEvents() {
			if ev.Kind == vfs.EvTruncate && ev.Ino == in.ID {
				if len(truncEv) < 3 {
					truncEv = append(truncEv, Evidence{
						Kind: string(vfs.EvTruncate), Path: ev.Path, Ino: in.ID, Tick: ev.Tick,
						Message: "external copytruncate zeroed the file under a live writer",
					})
				}
			}
		}
		if n := countTruncate(e, in.ID); n > 3 {
			truncEv = append(truncEv, Evidence{
				Kind: "truncate_summary", Path: in.OpenPath, Ino: in.ID,
				Message: fmt.Sprintf("…%d total copytruncate truncations on this file", n),
			})
		}
		evs = append(evs, truncEv...)
		if hasHole {
			out = append(out, Issue{
				Type: IssueCopyTruncateHole, Severity: SevHigh,
				PID: p.PID, Namespace: p.Spec.Namespace, LogPath: p.Spec.LogPath,
				Rotator: rotatorFor(e, p.Spec.LogPath, p.Spec.Namespace),
				Title:   "copytruncate leaves sparse holes (fixed-offset writer)",
				Summary: fmt.Sprintf(
					"pid %d writes without O_APPEND; after copytruncate its next write lands at the stale offset, producing %d-byte holes",
					p.PID, in.Size),
				BytesAtStake: in.AllocatedBytes(),
				Evidences:    evs,
			})
		}
		if p.BytesLost > 0 {
			out = append(out, Issue{
				Type: IssueCopyTruncateLoss, Severity: SevHigh,
				PID: p.PID, Namespace: p.Spec.Namespace, LogPath: p.Spec.LogPath,
				Rotator: rotatorFor(e, p.Spec.LogPath, p.Spec.Namespace),
				Title:   "copytruncate races the writer and discards log bytes",
				Summary: fmt.Sprintf(
					"pid %d lost %d bytes that were written between cp and truncate; those records exist nowhere",
					p.PID, p.BytesLost),
				BytesAtStake: p.BytesLost,
				Evidences: append([]Evidence{{
					Kind: "lost_byte_accounting", Path: p.Spec.LogPath,
					Message: fmt.Sprintf("%d bytes written in cp->truncate window then removed by truncate", p.BytesLost),
				}}, evs...),
			})
		}
	}
	return out
}

//  3. Rotation fight: both EvRotateSelf (process) and an external rename/unlink
//     (rotator) touch the same log inode/path. We match on inode because the
//     external rename event's path is recorded as "old -> new".
func detectFights(e *sim.Engine) []Issue {
	var out []Issue
	// ino -> self-rotation events, and ino -> external rotation events.
	selfByIno := map[int][]vfs.Event{}
	extByIno := map[int][]vfs.Event{}
	extPathByIno := map[int]string{}
	for _, ev := range e.Device().AllEvents() {
		if ev.Kind == vfs.EvRotateSelf {
			selfByIno[ev.Ino] = append(selfByIno[ev.Ino], ev)
		}
		if ev.Kind == vfs.EvRename && len(ev.Actor) >= 8 && ev.Actor[:8] == "rotator:" {
			extByIno[ev.Ino] = append(extByIno[ev.Ino], ev)
			extPathByIno[ev.Ino] = stripNS(ev.Path)
		}
	}
	for _, p := range e.Processes() {
		if p.Spec.Style != sim.StyleSelfRotate {
			continue
		}
		// Gather events across every inode this process has rotated.
		var selfCount, extCount int
		var collisions []Evidence
		seenIno := map[int]bool{}
		for ino, sevs := range selfByIno {
			// Only consider inodes tied to this process's log path.
			if !inoBelongsToLog(e, ino, p.Spec.LogPath, p.Spec.Namespace) {
				continue
			}
			seenIno[ino] = true
			selfCount += len(sevs)
			xevs := extByIno[ino]
			extCount += len(xevs)
			for _, s := range sevs {
				for _, x := range xevs {
					// Same tick (both run within one tick) is the direct collision;
					// nearby ticks indicate interleaved double rotation.
					if abs(s.Tick-x.Tick) <= 1 {
						collisions = append(collisions, Evidence{
							Kind: "collision", Path: p.Spec.LogPath, Tick: x.Tick,
							Message: fmt.Sprintf("self-rotate at tick %d collided with external rotator %s at tick %d (same inode %d)",
								s.Tick, x.Actor, x.Tick, ino),
						})
					}
				}
			}
		}
		// External rotations may also hit inodes the process did not self-rotate
		// on (it had already moved on). Count those on the same base path.
		for ino, xevs := range extByIno {
			if seenIno[ino] {
				continue
			}
			if pathBaseMatch(extPathByIno[ino], p.Spec.LogPath) {
				extCount += len(xevs)
			}
		}
		if selfCount == 0 || extCount == 0 {
			continue
		}
		out = append(out, Issue{
			Type: IssueRotateFight, Severity: SevMedium,
			PID: p.PID, Namespace: p.Spec.Namespace, LogPath: p.Spec.LogPath,
			Rotator: rotatorFor(e, p.Spec.LogPath, p.Spec.Namespace),
			Title:   "process self-rotation and external rotator fight over the same file",
			Summary: fmt.Sprintf(
				"pid %d self-rotated %d times while an external rotator rotated the same log %d times; %d same-tick collisions, causing orphan churn and skipped history",
				p.PID, selfCount, extCount, len(collisions)),
			Evidences: append(collisions,
				Evidence{Kind: string(vfs.EvRotateSelf), Path: p.Spec.LogPath,
					Message: fmt.Sprintf("%d process-initiated rotations", selfCount)},
				Evidence{Kind: "external_rotation", Path: p.Spec.LogPath,
					Message: fmt.Sprintf("%d rotator-initiated renames on the same log", extCount)},
			),
		})
	}
	return out
}

// inoBelongsToLog reports whether an inode's recorded open path is the log or a
// rotated variant of it, within the given namespace.
func inoBelongsToLog(e *sim.Engine, ino int, logPath, namespace string) bool {
	in, ok := e.Device().Inode(ino)
	if !ok || in.NS != namespace {
		// Inode may already be freed; fall back to event path matching.
		for _, ev := range e.Device().AllEvents() {
			if ev.Ino == ino && pathBaseMatch(stripNS(ev.Path), logPath) {
				return true
			}
		}
		return false
	}
	return in.OpenPath == logPath || isRotatedOf(in.OpenPath, logPath)
}

// pathBaseMatch handles plain paths and "old -> new" rename records.
func pathBaseMatch(recorded, logPath string) bool {
	if recorded == logPath {
		return true
	}
	// "old -> new": check the source side.
	if i := indexArrow(recorded); i >= 0 {
		src := recorded[:i]
		for len(src) > 0 && src[len(src)-1] == ' ' {
			src = src[:len(src)-1]
		}
		return src == logPath || isRotatedOf(src, logPath)
	}
	return isRotatedOf(recorded, logPath)
}

func indexArrow(s string) int {
	for i := 0; i+3 <= len(s); i++ {
		if s[i:i+3] == "->" {
			return i
		}
	}
	return -1
}

//  4. Container-hidden: every byte in non-host namespaces is absent from the
//     host directory tree, including unlinked orphans inside the container.
func detectContainerHidden(e *sim.Engine) []Issue {
	var out []Issue
	byNS := map[string]int64{}
	pathsByNS := map[string]map[string]bool{}
	for _, in := range e.Device().AllInodes() {
		if in.NS == "host" {
			continue
		}
		byNS[in.NS] += in.AllocatedBytes()
		if pathsByNS[in.NS] == nil {
			pathsByNS[in.NS] = map[string]bool{}
		}
		pathsByNS[in.NS][in.OpenPath] = true
	}
	// Emit one issue per process living in a container namespace, so the planted
	// per-pid tag lines up with a per-pid detection.
	emitted := map[int]bool{}
	for _, p := range e.Processes() {
		if p.Spec.Namespace == "host" || emitted[p.PID] {
			continue
		}
		emitted[p.PID] = true
		bytes := byNS[p.Spec.Namespace]
		var paths []string
		for path := range pathsByNS[p.Spec.Namespace] {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		out = append(out, Issue{
			Type: IssueContainerHidden, Severity: SevInfo,
			PID: p.PID, Namespace: p.Spec.Namespace, LogPath: p.Spec.LogPath,
			Title: "container-private file invisible to host-side du",
			Summary: fmt.Sprintf("namespace %s holds %d bytes on the shared device that host tooling cannot see (paths: %v)",
				p.Spec.Namespace, bytes, paths),
			BytesAtStake: bytes,
			Evidences: []Evidence{{
				Kind: "namespace_isolation", Path: p.Spec.LogPath,
				Message: fmt.Sprintf("%d bytes allocated in namespace %s, absent from host directory tree", bytes, p.Spec.Namespace),
			}},
		})
	}
	return out
}

// ---- helpers --------------------------------------------------------------

func handlesOfPID(e *sim.Engine, pid int) []vfs.Handle {
	var out []vfs.Handle
	want := fmt.Sprintf("proc:%d", pid)
	for _, h := range e.Device().AllHandles() {
		if h.Actor == want {
			out = append(out, h)
		}
	}
	return out
}

func rotatorFor(e *sim.Engine, logPath, namespace string) string {
	for _, r := range e.Rotators() {
		if r.Spec.TargetPath == logPath && r.Spec.Namespace == namespace {
			return r.Spec.Name
		}
	}
	return ""
}

func isRotatedOf(path, base string) bool {
	// rotated names are base + ".1" or base + ".<tick>"
	if len(path) <= len(base) {
		return false
	}
	return path[:len(base)] == base && path[len(base)] == '.'
}

func nsOf(p string) string {
	// Event paths for containers look like "[container1] /app/x".
	if len(p) > 0 && p[0] == '[' {
		end := 0
		for i, r := range p {
			if r == ']' {
				end = i
				break
			}
		}
		if end > 1 {
			return p[1:end]
		}
	}
	return "host"
}

func stripNS(p string) string {
	if len(p) > 0 && p[0] == '[' {
		for i, r := range p {
			if r == ']' {
				rest := p[i+1:]
				for len(rest) > 0 && rest[0] == ' ' {
					rest = rest[1:]
				}
				return rest
			}
		}
	}
	return p
}

func countTruncate(e *sim.Engine, ino int) int {
	n := 0
	for _, ev := range e.Device().AllEvents() {
		if ev.Kind == vfs.EvTruncate && ev.Ino == ino {
			n++
		}
	}
	return n
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
