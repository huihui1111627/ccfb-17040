// Package run wires the simulation, analysis, planning and grading together so
// the CLI, the web server and the tests all exercise exactly the same path.
package run

import (
	"sync"

	"hostsim/internal/analyze"
	"hostsim/internal/fs"
	"hostsim/internal/grade"
	"hostsim/internal/remediate"
	"hostsim/internal/sim"
)

// Config controls a run.
type Config struct {
	Seed        int64
	Ticks       int // total ticks to simulate; 0 = scenario default
	WarmupTicks int // ticks before sampling begins; 0 = Ticks/2
	Samples     int
	SampleEvery int
	HorizonSec  int64
	Apply       bool
}

// Defaults fills zero fields.
func (c *Config) Defaults(sc sim.Scenario) {
	if c.Ticks <= 0 {
		c.Ticks = sc.Fleet.Ticks
	}
	if c.WarmupTicks <= 0 {
		c.WarmupTicks = c.Ticks / 2
	}
	if c.Samples <= 0 {
		c.Samples = 30
	}
	if c.SampleEvery <= 0 {
		c.SampleEvery = 3
	}
	if c.HorizonSec <= 0 {
		c.HorizonSec = 3600
	}
}

// Output is everything a run produces.
type Output struct {
	Scenario  sim.Scenario     `json:"scenario"`
	Analysis  analyze.Analysis `json:"analysis"`
	Plan      remediate.Plan   `json:"plan"`
	Grade     grade.Report     `json:"grade"`
	Fleet     *sim.Fleet       `json:"-"`
	Engine    *analyze.Engine  `json:"-"`
	lastViews map[string]analyze.MachineView
	mu        sync.Mutex
}

// Execute runs the full pipeline.
func Execute(cfg Config) (*Output, error) {
	sc := sim.BuildScenario(cfg.Seed)
	cfg.Defaults(sc)
	sc.Fleet.Ticks = cfg.Ticks
	fl := sim.New(sc.Fleet)
	if err := fl.Init(); err != nil {
		return nil, err
	}
	fl.TickN(cfg.WarmupTicks)
	eng := analyze.NewEngine(cfg.Samples + 2)
	for i := 0; i < cfg.Samples; i++ {
		fl.TickN(cfg.SampleEvery)
		eng.Observe(CaptureAll(fl), fl.Now())
	}
	an := eng.Analyze(cfg.HorizonSec)
	plan := remediate.NewPlanner(fl).Plan(an)
	out := &Output{Scenario: sc, Analysis: an, Plan: plan, Fleet: fl, Engine: eng}

	if cfg.Apply {
		inodeGrowth := PerInodeGrowth(fl, 10)
		res := remediate.ExecutePlan(fl, plan)
		for _, a := range plan.Actions {
			if a.Kind == remediate.ActSignalReopen && a.Inode != 0 {
				res = append(res, remediate.VerifyLeakStops(fl, a, inodeGrowth[a.Inode], 20))
			}
		}
		checks, ok, total := grade.GradeReclaim(res)
		out.Grade = grade.Grade(sc, an)
		out.Grade.Reclaim = checks
		out.Grade.ReclaimOK, out.Grade.ReclaimTotal = ok, total
		lc, ls, lt := grade.GradeLeakStops(res)
		out.Grade.LeakChecks, out.Grade.LeakStopped, out.Grade.LeakTotal = lc, ls, lt
	} else {
		out.Grade = grade.Grade(sc, an)
	}
	out.Grade.FillersFlagged = grade.FillersNotFlagged(sc, an)
	return out, nil
}

// CaptureAll captures every machine's observable view.
func CaptureAll(fl *sim.Fleet) map[string]analyze.MachineView {
	out := map[string]analyze.MachineView{}
	for _, id := range fl.MachineIDs() {
		m, _ := fl.Machine(id)
		out[id] = analyze.Capture(m)
	}
	return out
}

// PerInodeGrowth samples per-inode allocation twice over ticks and returns
// bytes/sec.
func PerInodeGrowth(fl *sim.Fleet, ticks int) map[fs.InodeID]int64 {
	before := map[fs.InodeID]int64{}
	for _, mv := range CaptureAll(fl) {
		for _, d := range mv.DF.Deleted {
			before[d.Inode] = d.Alloc
		}
		for _, p := range mv.Procs {
			for _, fd := range p.Fds {
				before[fd.Inode] = fd.Alloc
			}
		}
	}
	span := int64(ticks) * fl.TickMs() / 1000
	if span <= 0 {
		span = 1
	}
	fl.TickN(ticks)
	out := map[fs.InodeID]int64{}
	for _, mv := range CaptureAll(fl) {
		after := map[fs.InodeID]int64{}
		for _, d := range mv.DF.Deleted {
			after[d.Inode] = d.Alloc
		}
		for _, p := range mv.Procs {
			for _, fd := range p.Fds {
				after[fd.Inode] = fd.Alloc
			}
		}
		for inode, a := range after {
			if b, ok := before[inode]; ok {
				out[inode] = (a - b) / span
			}
		}
	}
	return out
}

// Step advances the live fleet and returns a fresh capture + analysis for the
// web UI's live mode.
func (o *Output) Step(ticks int) analyze.Analysis {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.Fleet.TickN(ticks)
	o.Engine.Observe(CaptureAll(o.Fleet), o.Fleet.Now())
	o.Analysis = o.Engine.Analyze(3600)
	o.Plan = remediate.NewPlanner(o.Fleet).Plan(o.Analysis)
	return o.Analysis
}

// Views returns per-machine captures for the UI.
func (o *Output) Views() map[string]analyze.MachineView {
	return CaptureAll(o.Fleet)
}
