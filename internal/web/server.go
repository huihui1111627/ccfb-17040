// Package web serves the interactive UI: per-machine accounting-gap breakdown,
// per-process held-deleted files, remediation proposals with safety grades, and
// live execution results.
package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"hostsim/internal/analyze"
	"hostsim/internal/fs"
	"hostsim/internal/remediate"
	"hostsim/internal/run"
)

// Server wraps a live run.
type Server struct {
	out *run.Output
	mu  sync.Mutex
	log []execLog
}

type execLog struct {
	At     int64  `json:"at"`
	Action string `json:"action"`
	Result string `json:"result"`
	Bytes  int64  `json:"bytes"`
	OK     bool   `json:"ok"`
}

// New builds a server around a completed run.
func New(out *run.Output) *Server { return &Server{out: out} }

// Handler returns the HTTP mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/machine/", s.handleMachine)
	mux.HandleFunc("/api/sample", s.handleSample)
	mux.HandleFunc("/api/execute", s.handleExecute)
	mux.HandleFunc("/api/step", s.handleStep)
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(indexHTML))
}

// stateJSON is the top-level dashboard payload.
type stateJSON struct {
	Scenario     string             `json:"scenario"`
	Title        string             `json:"title"`
	At           int64              `json:"at"`
	Ticks        int                `json:"ticks"`
	TickMs       int64              `json:"tick_ms"`
	Machines     []machineSummary   `json:"machines"`
	Grade        any                `json:"grade"`
	DeletedTotal int64              `json:"deleted_total"`
	Findings     []analyze.Finding  `json:"findings"`
	Forecasts    []analyze.Forecast `json:"forecasts"`
}

type machineSummary struct {
	ID       string  `json:"id"`
	Hostname string  `json:"hostname"`
	Role     string  `json:"role"`
	Capacity int64   `json:"capacity"`
	Used     int64   `json:"used"`
	Visible  int64   `json:"visible"`
	Deleted  int64   `json:"deleted"`
	Delta    int64   `json:"delta"`
	Pct      float64 `json:"pct"`
	FindingN int     `json:"finding_n"`
	EtaSec   int64   `json:"eta_sec"`
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	out := s.out
	an := out.Analysis
	s.mu.Unlock()
	writeJSON(w, stateJSON{
		Scenario:     out.Scenario.Name,
		Title:        out.Scenario.Title,
		At:           an.At,
		Ticks:        out.Fleet.TickCount(),
		TickMs:       out.Fleet.TickMs(),
		Machines:     summarize(out, an),
		Grade:        out.Grade,
		DeletedTotal: an.DeletedTotal,
		Findings:     nonNilFindings(an.Findings),
		Forecasts:    nonNilForecasts(an.Forecasts),
	})
}

func summarize(out *run.Output, an analyze.Analysis) []machineSummary {
	views := out.Views()
	var ms []machineSummary
	eta := map[string]int64{}
	for _, f := range an.Forecasts {
		eta[f.Machine] = f.EtaSec
	}
	fcount := map[string]int{}
	for _, f := range an.Findings {
		fcount[f.Machine]++
	}
	for _, g := range an.Machines {
		v := views[g.Machine]
		m := machineSummary{
			ID: g.Machine, Hostname: g.Hostname, Role: v.Role, Capacity: g.Capacity,
			Used: g.Used, Visible: g.VisibleAlloc, Deleted: g.Unreachable,
			Delta: g.Delta, FindingN: fcount[g.Machine], EtaSec: eta[g.Machine],
		}
		if g.Capacity > 0 {
			m.Pct = 100 * float64(g.Used) / float64(g.Capacity)
		}
		ms = append(ms, m)
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].ID < ms[j].ID })
	return ms
}

// machineDetail is the per-machine drill-down payload.
type machineDetail struct {
	Machine     string                 `json:"machine"`
	Hostname    string                 `json:"hostname"`
	Capacity    int64                  `json:"capacity"`
	Used        int64                  `json:"used"`
	Free        int64                  `json:"free"`
	Visible     int64                  `json:"visible"`
	VisibleSize int64                  `json:"visible_size"`
	Unreachable int64                  `json:"unreachable"`
	Delta       int64                  `json:"delta"`
	Components  []analyze.GapComponent `json:"components"`
	Files       []fileRow              `json:"files"`
	Procs       []procRow              `json:"procs"`
	Deleted     []deletedRow           `json:"deleted"`
	Findings    []analyze.Finding      `json:"findings"`
	Actions     []remediate.Action     `json:"actions"`
	Forecast    analyze.Forecast       `json:"forecast"`
}

type fileRow struct {
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	Alloc int64  `json:"alloc"`
	Hole  int64  `json:"hole"`
	Links uint32 `json:"links"`
	Dir   bool   `json:"dir"`
	Open  bool   `json:"open"`
}

type procRow struct {
	Pid     int      `json:"pid"`
	Name    string   `json:"name"`
	Fds     int      `json:"fds"`
	Held    int64    `json:"held"`    // sum of alloc across fds
	Deleted int64    `json:"deleted"` // sum of deleted-fd alloc
	Paths   []string `json:"paths"`
}

type deletedRow struct {
	Inode  fs.InodeID `json:"inode"`
	Name   string     `json:"name"`
	Pids   []int      `json:"pids"`
	Procs  []string   `json:"procs"`
	Size   int64      `json:"size"`
	Alloc  int64      `json:"alloc"`
	Hole   int64      `json:"hole"`
	Growth int64      `json:"growth_bps"`
	Linked bool       `json:"linked"`
}

func (s *Server) handleMachine(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Path[len("/api/machine/"):]
	s.mu.Lock()
	out := s.out
	an := out.Analysis
	s.mu.Unlock()
	view, ok := out.Views()[id]
	if !ok {
		http.Error(w, "unknown machine", 404)
		return
	}
	var gap analyze.Gap
	for _, g := range an.Machines {
		if g.Machine == id {
			gap = g
		}
	}
	det := machineDetail{
		Machine: id, Hostname: view.Hostname, Capacity: view.Capacity,
		Used: view.Used, Free: view.Free, Visible: gap.VisibleAlloc,
		VisibleSize: gap.VisibleSize, Unreachable: gap.Unreachable, Delta: gap.Delta,
		Components: nonNilComp(gap.Components),
		Files:      []fileRow{}, Procs: []procRow{}, Deleted: []deletedRow{},
		Findings: []analyze.Finding{}, Actions: []remediate.Action{},
	}
	openInodes := map[fs.InodeID]bool{}
	for _, p := range view.Procs {
		for _, fd := range p.Fds {
			openInodes[fd.Inode] = true
		}
	}
	for _, e := range view.Entries {
		if e.Dir {
			continue
		}
		det.Files = append(det.Files, fileRow{
			Path: e.Path, Size: e.Size, Alloc: e.Alloc, Hole: max64(e.Size-e.Alloc, 0),
			Links: e.Links, Dir: e.Dir, Open: openInodes[e.Inode],
		})
	}
	sort.Slice(det.Files, func(i, j int) bool { return det.Files[i].Alloc > det.Files[j].Alloc })
	for _, p := range view.Procs {
		pr := procRow{Pid: p.Pid, Name: p.Name}
		for _, fd := range p.Fds {
			pr.Fds++
			pr.Held += fd.Alloc
			if fd.Deleted {
				pr.Deleted += fd.Alloc
			}
			pr.Paths = append(pr.Paths, fd.Path)
		}
		det.Procs = append(det.Procs, pr)
	}
	// Deleted rows come from the analysis's DeletedFile list, filtered.
	for _, d := range an.Deleted {
		if d.Machine != id {
			continue
		}
		det.Deleted = append(det.Deleted, deletedRow{
			Inode: d.Inode, Name: d.Name, Pids: d.Pids, Procs: d.Procs,
			Size: d.Size, Alloc: d.Alloc, Growth: d.GrowthBps,
		})
	}
	for _, f := range an.Findings {
		if f.Machine == id {
			det.Findings = append(det.Findings, f)
		}
	}
	for _, a := range out.Plan.Actions {
		if a.Machine == id {
			det.Actions = append(det.Actions, a)
		}
	}
	for _, f := range an.Forecasts {
		if f.Machine == id {
			det.Forecast = f
		}
	}
	writeJSON(w, det)
}

// handleSample returns the growth sampling history for charts: per-machine used
// bytes and per-inode alloc for the top growing inodes.
func (s *Server) handleSample(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	type pt struct {
		T    int64            `json:"t"`
		Used map[string]int64 `json:"used"`
	}
	var pts []pt
	// Engine exposes no history getter; approximate by asking the live fleet.
	// For a static run, the UI uses the forecast + current numbers.
	writeJSON(w, map[string]any{"points": pts, "note": "use /api/step to advance live mode"})
}

func (s *Server) handleStep(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("ticks"))
	if n <= 0 {
		n = 5
	}
	s.mu.Lock()
	an := s.out.Step(n)
	s.mu.Unlock()
	writeJSON(w, map[string]any{"ok": true, "at": an.At, "findings": len(an.Findings)})
}

type execReq struct {
	IDs []string `json:"ids"`
}

func (s *Server) handleExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	var req execReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	want := map[string]bool{}
	for _, id := range req.IDs {
		want[id] = true
	}
	s.mu.Lock()
	var results []remediate.Result
	for _, a := range s.out.Plan.Actions {
		if len(want) > 0 && !want[a.ID] {
			continue
		}
		if a.Safety == remediate.Unsafe {
			results = append(results, remediate.Result{ActionID: a.ID, Machine: a.Machine, Kind: a.Kind, Safety: a.Safety, Err: "unsafe: not executed"})
			continue
		}
		res := remediate.Execute(s.out.Fleet, a)
		results = append(results, res)
		s.log = append(s.log, execLog{
			At: time.Now().UnixMilli(), Action: a.ID,
			Result: fmt.Sprintf("%s %s", a.Kind, a.Target), Bytes: res.Actual, OK: res.Ran,
		})
	}
	// Re-analyze after executing so the dashboard reflects freed space.
	s.out.Analysis = s.out.Engine.Analyze(3600)
	s.out.Plan = remediate.NewPlanner(s.out.Fleet).Plan(s.out.Analysis)
	logCopy := append([]execLog(nil), s.log...)
	s.mu.Unlock()
	writeJSON(w, map[string]any{"results": results, "log": logCopy})
}

func nonNilFindings(f []analyze.Finding) []analyze.Finding {
	if f == nil {
		return []analyze.Finding{}
	}
	return f
}

func nonNilForecasts(f []analyze.Forecast) []analyze.Forecast {
	if f == nil {
		return []analyze.Forecast{}
	}
	return f
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func nonNilComp(c []analyze.GapComponent) []analyze.GapComponent {
	if c == nil {
		return []analyze.GapComponent{}
	}
	return c
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
