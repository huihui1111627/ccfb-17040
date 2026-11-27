// Package fleet runs the simulation + analysis pipeline across many hosts and
// exposes a single snapshot the web layer can render.
package fleet

import (
	"sync"

	"disklab/internal/analyzer"
	"disklab/internal/harness"
	"disklab/internal/sim"
)

// HostView is everything the UI shows for one machine.
type HostView struct {
	Name      string                   `json:"name"`
	Gap       analyzer.GapReport       `json:"gap"`
	Issues    []analyzer.Issue         `json:"issues"`
	Forecast  analyzer.Forecast        `json:"forecast"`
	Plans     []analyzer.ReclaimPlan   `json:"reclaim_plans"`
	Results   []analyzer.ReclaimResult `json:"reclaim_results"`
	Samples   []sim.Sample             `json:"samples"`
	Processes []ProcessView            `json:"processes"`
	Score     *harness.Report          `json:"score,omitempty"`
	Capacity  int64                    `json:"capacity"`
	Used      int64                    `json:"used"`
	ENOSPC    int                      `json:"enospc_ticks"`
}

// ProcessView is the per-process handle/orphan detail for the UI.
type ProcessView struct {
	PID          int    `json:"pid"`
	Name         string `json:"name"`
	Namespace    string `json:"namespace"`
	LogPath      string `json:"log_path"`
	Style        string `json:"style"`
	CurrentIno   int    `json:"current_ino"`
	BytesWritten int64  `json:"bytes_written"`
	BytesLost    int64  `json:"bytes_lost"`
	Reopens      int    `json:"reopens"`
	Signals      int    `json:"signals"`
	// OrphanHandles lists unlinked inodes this pid still holds.
	OrphanHandles []OrphanHandle `json:"orphan_handles"`
}

// OrphanHandle pairs an open handle with the orphan inode it keeps alive.
type OrphanHandle struct {
	HandleID  int     `json:"handle_id"`
	Ino       int     `json:"ino"`
	Bytes     int64   `json:"allocated_bytes"`
	Logical   int64   `json:"logical_size"`
	GrowthBPS float64 `json:"growth_bps"`
}

// Fleet holds the built hosts and their latest views.
type Fleet struct {
	mu    sync.RWMutex
	hosts map[string]*HostView
	order []string
}

// New returns an empty fleet.
func New() *Fleet {
	return &Fleet{hosts: map[string]*HostView{}}
}

// BuildHost runs one host end-to-end. When validate is true it also runs the
// ground-truth harness and attaches the score.
func (f *Fleet) BuildHost(name string, seed int64, validate bool) (*HostView, error) {
	spec, _ := sim.BuildScenario(name, seed)
	engine, err := sim.NewEngine(spec, seed)
	if err != nil {
		return nil, err
	}
	if err := engine.Run(); err != nil {
		return nil, err
	}

	view := buildView(name, engine)
	if validate {
		// The harness rebuilds its own engine to keep scoring independent of the
		// display run; reuse its report but re-run on the same seed for parity.
		rep, _, err := harness.Run(name, seed)
		if err != nil {
			return nil, err
		}
		view.Score = rep
	}

	f.mu.Lock()
	if _, exists := f.hosts[name]; !exists {
		f.order = append(f.order, name)
	}
	f.hosts[name] = view
	f.mu.Unlock()
	return view, nil
}

// BuildAll constructs n hosts with deterministic per-host seeds derived from
// the given base seed.
func (f *Fleet) BuildAll(n int, baseSeed int64, validate bool) error {
	for i := 0; i < n; i++ {
		name := hostName(i)
		if _, err := f.BuildHost(name, baseSeed+int64(i), validate); err != nil {
			return err
		}
	}
	return nil
}

func hostName(i int) string {
	return "node-" + pad(i+1)
}

func pad(i int) string {
	if i < 10 {
		return "0" + itoa(i)
	}
	return itoa(i)
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	pos := len(b)
	neg := i < 0
	if neg {
		i = -i
	}
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}

// Hosts returns views in stable insertion order.
func (f *Fleet) Hosts() []*HostView {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]*HostView, 0, len(f.order))
	for _, n := range f.order {
		out = append(out, f.hosts[n])
	}
	return out
}

// Host fetches one view.
func (f *Fleet) Host(name string) (*HostView, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	v, ok := f.hosts[name]
	return v, ok
}

func buildView(name string, engine *sim.Engine) *HostView {
	gap := analyzer.AnalyzeGap(engine)
	issues := analyzer.DetectIssues(engine)
	forecast := analyzer.ForecastFit(engine, 24)
	plans := analyzer.PlanReclaims(engine)

	// Execute every actionable plan so the UI shows predicted vs actual release.
	var results []analyzer.ReclaimResult
	for _, plan := range plans {
		if plan.Safety == analyzer.NotApplicable {
			continue
		}
		results = append(results, analyzer.Execute(engine, plan))
	}

	// Precompute orphan growth per ino once.
	growth := map[int]float64{}
	for _, o := range gap.Orphans {
		growth[o.Ino] = o.GrowthBPS
	}

	var procs []ProcessView
	for _, p := range engine.Processes() {
		pv := ProcessView{
			PID: p.PID, Name: p.Spec.Name, Namespace: p.Spec.Namespace,
			LogPath: p.Spec.LogPath, Style: string(p.Spec.Style),
			CurrentIno: p.LogIno(), BytesWritten: p.BytesWritten,
			BytesLost: p.BytesLost, Reopens: p.Reopens, Signals: p.SignalsReceived,
		}
		want := "proc:" + itoa(p.PID)
		for _, h := range engine.Device().AllHandles() {
			if h.Actor != want {
				continue
			}
			in, ok := engine.Device().Inode(h.Ino)
			if !ok || in.Links != 0 {
				continue
			}
			pv.OrphanHandles = append(pv.OrphanHandles, OrphanHandle{
				HandleID: h.ID, Ino: in.ID, Bytes: in.AllocatedBytes(),
				Logical: in.Size, GrowthBPS: growth[in.ID],
			})
		}
		procs = append(procs, pv)
	}

	return &HostView{
		Name: name, Gap: gap, Issues: issues, Forecast: forecast,
		Plans: plans, Results: results, Samples: engine.Samples(), Processes: procs,
		Capacity: engine.Device().Capacity(), Used: engine.Device().Used(),
		ENOSPC: engine.ENOSPCTicks,
	}
}
