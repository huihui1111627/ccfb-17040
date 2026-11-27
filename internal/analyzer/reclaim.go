package analyzer

import (
	"fmt"

	"disklab/internal/sim"
	"disklab/internal/vfs"
)

// ReclaimAction is a no-restart remediation the tool can execute on the sim.
type ReclaimAction string

const (
	ActionTruncateOrphan ReclaimAction = "truncate_orphan"
	ActionSIGHUPReopen   ReclaimAction = "sighup_reopen"
	ActionPunchHole      ReclaimAction = "punch_hole"
)

// Safety verdict for a given (process, action) pair.
type Safety string

const (
	Safe          Safety = "safe"
	SafeWithLoss  Safety = "safe_with_data_loss"
	Unsafe        Safety = "unsafe"
	NotApplicable Safety = "not_applicable"
)

// ReclaimPlan is one proposed remediation with its safety reasoning.
type ReclaimPlan struct {
	Ino            int           `json:"ino"`
	Namespace      string        `json:"namespace"`
	Path           string        `json:"path"`
	PID            int           `json:"pid"`
	Action         ReclaimAction `json:"action"`
	Safety         Safety        `json:"safety"`
	PredictedFree  int64         `json:"predicted_free_bytes"`
	RiskNote       string        `json:"risk_note"`
	RequiresSignal bool          `json:"requires_signal_support"`
}

// ReclaimResult records what actually happened when a plan was executed.
type ReclaimResult struct {
	Plan         ReclaimPlan `json:"plan"`
	Applied      bool        `json:"applied"`
	ActualFree   int64       `json:"actual_free_bytes"`
	PredictionOK bool        `json:"prediction_matched"`
	DataLost     int64       `json:"data_lost_bytes"`
	Note         string      `json:"note"`
}

// PlanReclaims builds a remediation per orphan and per sparse/hole file.
func PlanReclaims(e *sim.Engine) []ReclaimPlan {
	var plans []ReclaimPlan
	for _, in := range e.Device().AllInodes() {
		if in.Links == 0 && in.OpenCount > 0 {
			plans = append(plans, planOrphan(e, in))
		}
	}
	// copytruncate holes: punch out the fully-zero hole blocks without moving
	// EOF — safe because holes already read as zeros.
	for _, w := range e.HostNS().Walk("/") {
		if in, ok := e.Device().Inode(w.Ino); ok && in.HasHole() {
			plans = append(plans, planPunchHole(in))
		}
	}
	return plans
}

func planOrphan(e *sim.Engine, in *vfs.Inode) ReclaimPlan {
	pid := 0
	for _, h := range e.Device().AllHandles() {
		if h.Ino == in.ID {
			pid = sim.PIDFromActor(h.Actor)
			break
		}
	}
	proc := findProc(e, pid)
	plan := ReclaimPlan{
		Ino:           in.ID,
		Namespace:     in.NS,
		Path:          in.OpenPath,
		PID:           pid,
		Action:        ActionTruncateOrphan,
		PredictedFree: in.AllocatedBytes(),
	}
	switch {
	case proc != nil && proc.SupportsSIGHUP():
		// Preferred: reopen onto a fresh file so future logs land on disk, then
		// the orphan can be closed/truncated. Here we model the reopen path.
		plan.Action = ActionSIGHUPReopen
		plan.Safety = Safe
		plan.RequiresSignal = true
		plan.RiskNote = "process supports SIGHUP; reopen moves writes to a new linked file; truncating the old orphan afterwards loses nothing still needed"
	case proc != nil && proc.Spec.Style == sim.StyleFixedOffset:
		plan.Safety = SafeWithLoss
		plan.RiskNote = "process writes at a fixed offset; truncate frees space but its next write re-creates a hole and any unflushed tail is discarded"
	default:
		// O_APPEND writer that ignores signals: truncating the orphan in place is
		// safe for the fd (append always seeks to EOF) and frees all blocks;
		// historical log content already unlinked is gone regardless.
		plan.Safety = SafeWithLoss
		plan.RiskNote = "O_APPEND writer ignores reopen signals; in-place truncate keeps the fd valid and frees all blocks, but the already-unlinked history cannot be recovered"
	}
	return plan
}

func planPunchHole(in *vfs.Inode) ReclaimPlan {
	var reclaimable int64
	last := (in.Size - 1) / vfs.BlockSize
	for b := int64(0); b <= last; b++ {
		if _, ok := in.Blocks[b]; !ok {
			// already a hole: nothing to reclaim. Punch only frees allocated
			// blocks, so holes contribute zero. Kept for plan completeness.
			continue
		}
	}
	// For copytruncate holes the blocks are already unallocated (that is what a
	// hole is), so punch adds nothing here. We still surface the plan so the UI
	// can explain why apparent size != disk usage.
	return ReclaimPlan{
		Ino: in.ID, Namespace: in.NS, Path: in.OpenPath,
		Action: ActionPunchHole, Safety: NotApplicable,
		PredictedFree: reclaimable,
		RiskNote:      "holes are already unallocated; punch cannot reclaim more — fix the writer to use O_APPEND instead",
	}
}

func findProc(e *sim.Engine, pid int) *sim.Process {
	for _, p := range e.Processes() {
		if p.PID == pid {
			return p
		}
	}
	return nil
}

// Execute applies a plan against the live engine without restarting any
// process, then measures the real released bytes against the prediction.
func Execute(e *sim.Engine, plan ReclaimPlan) ReclaimResult {
	res := ReclaimResult{Plan: plan}
	before := e.Device().Used()
	ns := namespaceOf(e, plan.Namespace)
	if ns == nil {
		res.Note = "namespace not found"
		return res
	}
	in, ok := e.Device().Inode(plan.Ino)
	if !ok {
		res.Note = "inode already gone"
		return res
	}

	switch plan.Action {
	case ActionTruncateOrphan:
		// Truncate the still-open orphan to zero. Blocks free immediately; the
		// handle stays valid, so no process restart.
		if err := ns.TruncateIno(plan.Ino, 0, "reclaim"); err != nil {
			res.Note = err.Error()
			return res
		}
		res.Applied = true
		if proc := findProc(e, plan.PID); proc != nil {
			res.DataLost = proc.BytesLost // already-accounted race losses, not new
		}

	case ActionSIGHUPReopen:
		proc := findProc(e, plan.PID)
		if proc == nil || !proc.SupportsSIGHUP() {
			res.Note = "process does not support SIGHUP; use truncate instead"
			res.Applied = false
			return res
		}
		// Reopen moves the process to a fresh linked file. The orphan then has no
		// holders and its blocks are reclaimed on handle close.
		e.ReopenProcess(proc.PID, "reclaim")
		res.Applied = true

	case ActionPunchHole:
		freed, err := ns.PunchHoleIno(plan.Ino, 0, in.Size, "reclaim")
		if err != nil {
			res.Note = err.Error()
			return res
		}
		res.Applied = true
		_ = freed
	}

	after := e.Device().Used()
	res.ActualFree = before - after
	res.PredictionOK = res.ActualFree == plan.PredictedFree
	if !res.PredictionOK {
		res.Note = fmt.Sprintf("predicted %d but freed %d (other allocations may have occurred)",
			plan.PredictedFree, res.ActualFree)
	}
	return res
}

func namespaceOf(e *sim.Engine, name string) *vfs.Namespace {
	if name == "host" || name == "" {
		return e.HostNS()
	}
	if ns, ok := e.Namespaces()[name]; ok {
		return ns
	}
	return nil
}
