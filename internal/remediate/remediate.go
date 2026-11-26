// Package remediate turns findings into recovery actions without restarting
// processes, and measures what actually happened.
//
// Every action is classified by safety before it runs:
//
//	safe        no log lines are lost and the process keeps working
//	risky       recovers space but may drop buffered/unflushed lines
//	unsafe      would lose data or break the writer; never auto-run
//	no-op       the process cannot perform it (e.g. no SIGHUP handler)
//
// The engine also predicts the bytes each action will release, then compares
// the prediction with the measured delta after running it.
package remediate

import (
	"fmt"
	"sort"
	"strings"

	"hostsim/internal/analyze"
	"hostsim/internal/fs"
	"hostsim/internal/sim"
)

// ActionKind enumerates recovery techniques.
type ActionKind string

const (
	// ActSignalReopen sends SIGHUP so the process reopens onto the new file.
	// Safe: the process keeps its buffer, then writes to the fresh inode.
	ActSignalReopen ActionKind = "signal-reopen"
	// ActTruncateDeleted truncates the unlinked inode via /proc/PID/fd.
	// Risky when the writer only appends (lost bytes are already orphaned),
	// but safe-ish for space; unsafe if the process still needs the content.
	ActTruncateDeleted ActionKind = "truncate-deleted"
	// ActDeleteRotatedCopy removes an unopened rotated copy. Safe.
	ActDeleteRotatedCopy ActionKind = "delete-rotated-copy"
	// ActFixRotator rewrites a bad rotator config (signal on / copytruncate
	// for append-only writers). Prevents recurrence without touching data.
	ActFixRotator ActionKind = "fix-rotator-config"
	// ActRestartProcess is listed only as a last resort; it loses buffered
	// data and is marked unsafe unless the process is already idle.
	ActRestartProcess ActionKind = "restart-process"
)

// Safety grades an action.
type Safety string

const (
	Safe   Safety = "safe"
	Risky  Safety = "risky"
	Unsafe Safety = "unsafe"
	Noop   Safety = "no-op"
)

// Action is one proposed recovery step.
type Action struct {
	ID         string     `json:"id"`
	Machine    string     `json:"machine"`
	Hostname   string     `json:"hostname"`
	Kind       ActionKind `json:"kind"`
	FindingID  string     `json:"finding_id,omitempty"`
	Target     string     `json:"target"` // path or inode description
	Pids       []int      `json:"pids,omitempty"`
	Inode      fs.InodeID `json:"inode,omitempty"`
	Path       string     `json:"path,omitempty"`
	RotatorID  string     `json:"rotator_id,omitempty"`
	Predicted  int64      `json:"predicted_bytes"`
	Safety     Safety     `json:"safety"`
	Reason     string     `json:"reason"`     // why this safety grade
	DataLoss   string     `json:"data_loss"`  // what is lost, in plain terms
	Recurrence string     `json:"recurrence"` // whether the problem returns
	Command    string     `json:"command"`    // the command a human would run
	Confidence float64    `json:"confidence"`
}

// Result is the measured outcome of running an action.
type Result struct {
	ActionID     string     `json:"action_id"`
	Machine      string     `json:"machine"`
	Kind         ActionKind `json:"kind"`
	Ran          bool       `json:"ran"`
	Predicted    int64      `json:"predicted_bytes"`
	Actual       int64      `json:"actual_bytes"`
	Error        int64      `json:"error_bytes"` // actual - predicted
	Err          string     `json:"error,omitempty"`
	Detail       string     `json:"detail,omitempty"`
	Safety       Safety     `json:"safety"`
	GrowthBefore int64      `json:"growth_before_bps,omitempty"`
	Managed      bool       `json:"managed,omitempty"`
	GrowthAfter  int64      `json:"growth_after_bps,omitempty"`
	LeakStopped  bool       `json:"leak_stopped,omitempty"`
}

// Plan is the proposal set for one analysis.
type Plan struct {
	Actions []Action `json:"actions"`
}

// Planner builds actions from findings using language classes inferred from
// observable evidence (append vs non-append fds, signal-handler bits, rotator
// configuration).
type Planner struct {
	fleet *sim.Fleet
}

// NewPlanner builds a planner.
func NewPlanner(f *sim.Fleet) *Planner { return &Planner{fleet: f} }

// Plan derives actions from an analysis. It is deterministic.
func (p *Planner) Plan(an analyze.Analysis) Plan {
	var acts []Action
	seq := 0
	newID := func(m string) string { seq++; return fmt.Sprintf("%s-act-%02d", m, seq) }

	for _, f := range an.Findings {
		switch f.Kind {
		case "rotate-no-reopen":
			pids := f.Pids
			info := map[int]sim.ProcInfo{}
			for _, pi := range p.fleet.ProcsInfo(f.Machine) {
				info[pi.Pid] = pi
			}
			// Prefer signal-reopen if at least one holder has a SIGHUP handler.
			var signalable, notSignalable []int
			for _, pid := range pids {
				if info[pid].RespondsHUP {
					signalable = append(signalable, pid)
				} else {
					notSignalable = append(notSignalable, pid)
				}
			}
			// For each deleted inode, propose truncate-deleted (frees now) and
			// signal-reopen (frees + stops the leak).
			// Signal-reopen is offered whenever a holder can be HUP'd. It is
			// safe and stops the leak; when the stale inode is unlinked it also
			// frees space immediately, otherwise it stops growth and lets
			// retention reclaim the rotated copy.
			if len(signalable) > 0 {
				acts = append(acts, Action{
					ID: newID(f.Machine), Machine: f.Machine, Hostname: f.Hostname,
					Kind: ActSignalReopen, FindingID: f.ID,
					Target: fmt.Sprintf("pids %v -> reopen", signalable),
					Pids:   signalable, Inode: firstInode(f.Inodes),
					Predicted: f.Reclaimable, Safety: Safe,
					Reason:     signalReason(f),
					DataLoss:   "none: buffered lines are flushed before reopen",
					Recurrence: "fixed permanently for these writers",
					Command:    fmt.Sprintf("kill -HUP %s", joinInts(signalable)),
					Confidence: 0.97,
				})
			}
			// Truncate-deleted is only valid for an unlinked inode; for a
			// still-linked rotated copy it would destroy the archive.
			if !f.Linked && len(f.Inodes) > 0 {
				inode := f.Inodes[0]
				acts = append(acts, Action{
					ID: newID(f.Machine), Machine: f.Machine, Hostname: f.Hostname,
					Kind: ActTruncateDeleted, FindingID: f.ID,
					Target: fmt.Sprintf("inode %d (deleted)", inode), Inode: inode,
					Pids:      f.Pids,
					Predicted: f.Reclaimable, Safety: truncateSafety(f, info),
					Reason:     truncateReason(f, info),
					DataLoss:   truncateLoss(f, info),
					Recurrence: "returns: the writer keeps its stale fd and regrows the deleted inode",
					Command:    fmt.Sprintf("timeout 5 truncate -s 0 /proc/%d/fd/*   # after `ls -l /proc/%d/fd` confirms the deleted inode", firstInt(f.Pids, 0), firstInt(f.Pids, 0)),
					Confidence: 0.95,
				})
			}
		case "copytruncate-hole":
			// A hole lives in a *reachable* file. Truncating it would destroy
			// live data and would not return any blocks (holes hold none). The
			// right fix is to stop the copytruncate and make the writer
			// offset-safe, or to restart the writer so it re-syncs its offset.
			for _, path := range f.Paths {
				acts = append(acts, Action{
					ID: newID(f.Machine), Machine: f.Machine, Hostname: f.Hostname,
					Kind: ActFixRotator, FindingID: f.ID, Path: path,
					Target: path, Predicted: 0, Safety: Safe,
					Reason:     "the hole holds no blocks, so no space is recovered by touching it; switch the rotator off copytruncate or restart the non-APPEND writer so it re-syncs its offset and stops re-creating the hole",
					DataLoss:   "the lines already lost into the hole are unrecoverable; future lines are preserved once the writer re-syncs",
					Recurrence: "the hole keeps growing at each copytruncate until the writer's offset is fixed",
					Command:    "edit logrotate stanza: replace copytruncate with rename+sighup, or restart the app",
					Confidence: 0.8,
				})
			}
		case "rotation-pileup":
			// Delete the oldest rotated copies that nobody holds open.
			for _, path := range f.Paths {
				open := p.fleet.HandlesOn(f.Machine, path)
				if len(open) > 0 {
					continue
				}
				acts = append(acts, Action{
					ID: newID(f.Machine), Machine: f.Machine, Hostname: f.Hostname,
					Kind: ActDeleteRotatedCopy, FindingID: f.ID, Path: path,
					Target: path, Predicted: allocOf(p.fleet, f.Machine, path),
					Safety:     Safe,
					Reason:     "rotated copy is closed by every process; removing it releases its blocks immediately",
					DataLoss:   "the archived copy is gone; acceptable once retention has expired",
					Recurrence: "returns unless retention/Keep is raised",
					Command:    "rm " + path,
					Confidence: 0.95,
				})
			}
		case "dual-rotate":
			for _, path := range f.Paths {
				acts = append(acts, Action{
					ID: newID(f.Machine), Machine: f.Machine, Hostname: f.Hostname,
					Kind: ActFixRotator, FindingID: f.ID, Path: path,
					Target: path, Predicted: 0, Safety: Safe,
					Reason:     "disable one rotation owner: either set the external rotator to copytruncate+send SIGHUP, or point the app's internal rotation away from the same file",
					DataLoss:   "none to existing logs",
					Recurrence: "the race persists without a config change",
					Command:    "edit logrotate stanza / app config; do not run both rotators on the same file",
					Confidence: 0.8,
				})
			}
		}
	}
	// Always offer the config fix for no-reopen findings' rotators.
	for _, f := range an.Findings {
		if f.Kind == "rotate-no-reopen" && f.RotatorID != "" {
			acts = append(acts, Action{
				ID: newID(f.Machine), Machine: f.Machine, Hostname: f.Hostname,
				Kind: ActFixRotator, FindingID: f.ID, RotatorID: f.RotatorID,
				Target: f.RotatorID, Predicted: 0, Safety: Safe,
				Reason:     "add `postrotate kill -HUP` and ensure the writer reopens, or switch to copytruncate if the writer is O_APPEND-only",
				DataLoss:   "none",
				Recurrence: "without a config change every rotation leaks again",
				Command:    "logrotate -d /etc/logrotate.d/" + f.RotatorID,
				Confidence: 0.85,
			})
		}
	}
	sort.SliceStable(acts, func(i, j int) bool {
		if acts[i].Safety != acts[j].Safety {
			return safetyRank(acts[i].Safety) > safetyRank(acts[j].Safety)
		}
		return acts[i].Predicted > acts[j].Predicted
	})
	return Plan{Actions: dedupe(acts)}
}

func safetyRank(s Safety) int {
	switch s {
	case Safe:
		return 3
	case Risky:
		return 2
	case Noop:
		return 1
	default:
		return 0
	}
}

func dedupe(acts []Action) []Action {
	seen := map[string]bool{}
	out := acts[:0]
	for _, a := range acts {
		k := fmt.Sprintf("%s|%s|%s|%d", a.Machine, a.Kind, a.Path, a.Inode)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, a)
	}
	return out
}

func firstInode(a []fs.InodeID) fs.InodeID {
	if len(a) > 0 {
		return a[0]
	}
	return 0
}

// signalReason explains what a reopen does for the reclaim number.
func signalReason(f analyze.Finding) string {
	if f.Linked {
		return "processes install a SIGHUP handler; the writer reopens the active path and stops growing the rotated-out inode. This releases nothing immediately (the inode is still a live rotated copy) but stops the leak; retention then drops the copy."
	}
	return "processes install a SIGHUP handler; the old fd is closed and the unlinked inode released immediately"
}

// truncateSafety grades truncating an unlinked inode.
func truncateSafety(f analyze.Finding, info map[int]sim.ProcInfo) Safety {
	if f.GrowthBps > 0 && len(f.Inodes) > 0 {
		return Risky
	}
	return Risky
}

func truncateReason(f analyze.Finding, info map[int]sim.ProcInfo) string {
	var anyAppend bool
	var nonAppend bool
	for _, pid := range f.Pids {
		pi, ok := info[pid]
		if !ok {
			continue
		}
		for _, ap := range pi.AppendFds {
			if ap {
				anyAppend = true
			} else {
				nonAppend = true
			}
		}
	}
	switch {
	case anyAppend && !nonAppend:
		return "writer is O_APPEND and already lost the file's name; truncating an unlinked inode destroys only bytes no path can reach. New appends land at the (now zero) EOF."
	case nonAppend:
		return "writer tracks its own offset (non-O_APPEND); truncating resets EOF but the writer will jump back to its old offset, punching a hole. Space frees now but the file will look sparse and grow again."
	default:
		return "no live writer observed on this inode; truncation only affects unreachable bytes"
	}
}

func truncateLoss(f analyze.Finding, info map[int]sim.ProcInfo) string {
	return "the already-unreachable content of the deleted file; no reachable log is affected"
}

// Execute runs a single action and measures the actual release.
func Execute(f *sim.Fleet, a Action) Result {
	res := Result{ActionID: a.ID, Machine: a.Machine, Kind: a.Kind, Predicted: a.Predicted, Safety: a.Safety}
	if a.Machine == "" {
		res.Err = "no machine"
		return res
	}
	m, ok := f.Machine(a.Machine)
	if !ok {
		res.Err = "unknown machine"
		return res
	}
	// Re-predict from live state so the number reflects the instant of action,
	// not the earlier analysis snapshot.
	if a.Kind == ActTruncateDeleted && a.Inode != 0 {
		if in, ok := m.FS.InodeByID(a.Inode); ok {
			a.Predicted = in.Held()
		}
	}
	before := m.FS.Used()
	var err error
	switch a.Kind {
	case ActSignalReopen:
		var total int64
		for _, pid := range a.Pids {
			rel, supported, e := f.SignalReopen(a.Machine, pid)
			if e != nil {
				err = e
				break
			}
			if !supported {
				res.Detail += fmt.Sprintf("pid %d has no reopen handler; skipped. ", pid)
			}
			total += rel
		}
	case ActTruncateDeleted:
		if a.Inode == 0 {
			err = fmt.Errorf("no inode")
			break
		}
		_, err = f.TruncateDeleted(a.Machine, a.Inode)
	case ActDeleteRotatedCopy:
		if a.Path == "" {
			err = fmt.Errorf("no path")
			break
		}
		_, err = f.UnlinkIfUnopened(a.Machine, a.Path)
	case ActFixRotator:
		res.Detail = "configuration change only; re-run logrotate -d to verify"
	case ActRestartProcess:
		res.Detail = "not executed in this environment (restart is out of scope)"
	default:
		err = fmt.Errorf("unknown action")
	}
	res.Ran = err == nil
	if err != nil {
		res.Err = err.Error()
	}
	after := m.FS.Used()
	res.Predicted = a.Predicted
	res.Actual = before - after
	res.Error = res.Actual - res.Predicted
	return res
}

// ExecutePlan runs every safe/risky action and returns results keyed by id.
// Unsafe actions are reported but not run.
func ExecutePlan(f *sim.Fleet, plan Plan) []Result {
	var out []Result
	for _, a := range plan.Actions {
		if a.Safety == Unsafe {
			out = append(out, Result{ActionID: a.ID, Machine: a.Machine, Kind: a.Kind, Safety: a.Safety, Predicted: a.Predicted, Err: "unsafe: not executed"})
			continue
		}
		out = append(out, Execute(f, a))
	}
	return out
}

// VerifyLeakStops advances the sim and checks that the specific leaking inode
// stopped growing. It is only meaningful for signal-reopen (which makes the
// writer switch inodes) -- a config edit has no runtime effect in this model.
func VerifyLeakStops(f *sim.Fleet, a Action, inodeGrowthBps int64, ticks int) Result {
	res := Result{ActionID: a.ID, Machine: a.Machine, Kind: a.Kind, Safety: a.Safety, Managed: true}
	res.GrowthBefore = inodeGrowthBps
	if a.Inode == 0 {
		res.Err = "no inode"
		return res
	}
	m, ok := f.Machine(a.Machine)
	if !ok {
		res.Err = "unknown machine"
		return res
	}
	in0, ok := m.FS.InodeByID(a.Inode)
	if !ok {
		// Already gone (e.g. truncated & released): that is a full stop.
		res.LeakStopped = true
		res.Detail = "inode already released"
		return res
	}
	span := int64(ticks) * f.TickMs() / 1000
	if span <= 0 {
		span = 1
	}
	f.TickN(ticks)
	m2, _ := f.Machine(a.Machine)
	if in1, ok := m2.FS.InodeByID(a.Inode); ok {
		res.GrowthAfter = (in1.Alloc() - in0.Alloc()) / span
		// Stopped if the inode is no longer growing (within one page).
		res.LeakStopped = res.GrowthAfter <= 0
	} else {
		res.GrowthAfter = 0
		res.LeakStopped = true
		res.Detail = "inode released after action"
	}
	return res
}

// ---- helpers ----

func allocOf(f *sim.Fleet, machine, path string) int64 {
	m, ok := f.Machine(machine)
	if !ok {
		return 0
	}
	for _, e := range m.FS.List() {
		if e.Path == path {
			return e.Alloc
		}
	}
	return 0
}

func firstInt(a []int, def int) int {
	if len(a) > 0 {
		return a[0]
	}
	return def
}

func joinInts(a []int) string {
	var parts []string
	for _, v := range a {
		parts = append(parts, fmt.Sprintf("%d", v))
	}
	return strings.Join(parts, " ")
}
