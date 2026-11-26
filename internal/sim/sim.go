// Package sim builds the host fleet: machines, filesystems, processes that
// write logs in different ways, rotators with planted good and bad configs,
// and distractor files that legitimately fill a disk.
//
// The scenario is deterministic: given the same fleet spec and tick count,
// every byte of every filesystem transition is reproducible.
package sim

import (
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"

	"hostsim/internal/fs"
)

// Rate describes how a process generates log bytes.
type Rate struct {
	BytesPerTick int64 `json:"bytes_per_tick"`
	BurstEvery   int   `json:"burst_every,omitempty"` // every N ticks add BurstBytes
	BurstBytes   int64 `json:"burst_bytes,omitempty"`
}

// WriterKind enumerates the log-writing families the scenario covers.
type WriterKind string

const (
	// WAppend: O_APPEND, opens the path once and writes forever. Correct when
	// the rotator renames and the writer is told to reopen.
	WAppend WriterKind = "append"
	// WAppendReopen: O_APPEND, reopens on SIGHUP. Correct partner for rename.
	WAppendReopen WriterKind = "append-reopen"
	// WWriteReopen: reopens the path before every write. Never holds a stale
	// fd, so it is immune to every rotation bug (a distractor).
	WWriteReopen WriterKind = "write-reopen"
	// WInternalRotate: the app rotates its own log by size and truncates or
	// reopens itself. Clashes with any external rotator pointed at the same
	// file.
	WInternalRotate WriterKind = "internal-rotate"
	// WSeeker: non-O_APPEND, caches its own offset. A copytruncate under it
	// punches a sparse hole and drops the bytes in between.
	WSeeker WriterKind = "seeker"
	// WNoReopen: O_APPEND writer that ignores rotation entirely. This is the
	// classic "deleted but still open" leak.
	WNoReopen WriterKind = "no-reopen"
)

// ProcSpec describes one process.
type ProcSpec struct {
	Pid         int        `json:"pid"`
	Name        string     `json:"name"`
	User        string     `json:"user"`
	Kind        WriterKind `json:"kind"`
	Path        string     `json:"path"`
	Rate        Rate       `json:"rate"`
	RespondsHUP bool       `json:"responds_hup"` // SIGHUP handler reopens the log

	// Internal rotation knobs.
	InternalLimit int64  `json:"internal_limit,omitempty"`
	InternalMode  string `json:"internal_mode,omitempty"` // truncate | rename-reopen

	// Pairing with an external rotator (by rotator id).
	ExtRotator string `json:"ext_rotator,omitempty"`
}

// ExtSpec describes an external rotator (logrotate/cron wrapper) config.
type ExtSpec struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Dir           string   `json:"dir"`
	Prefix        string   `json:"prefix"` // member prefix, e.g. "app.log"
	Mode          string   `json:"mode"`   // rename | copytruncate | delete
	Keep          int      `json:"keep"`
	IntervalTicks int      `json:"interval_ticks"`
	Signal        bool     `json:"signal"` // SIGHUPs matched writers after rotating
	Members       []string `json:"members,omitempty"`
	Bug           string   `json:"bug,omitempty"` // planted misconfiguration label
	// CopyWindowTicks delays the truncate after the copy, modelling the
	// window in which a writer appends bytes that then vanish.
	CopyWindowTicks int `json:"copy_window_ticks,omitempty"`
}

// DistractorSpec is a pre-existing large file, no rotation involved.
type DistractorSpec struct {
	Path      string `json:"path"`
	Apparent  int64  `json:"apparent"`
	Allocated int64  `json:"allocated"` // 0 => fully allocated
	Owner     string `json:"owner"`
}

// MachineSpec is one host.
type MachineSpec struct {
	ID          string           `json:"id"`
	Hostname    string           `json:"hostname"`
	Role        string           `json:"role"`
	Capacity    int64            `json:"capacity"`
	Procs       []ProcSpec       `json:"procs"`
	Rotators    []ExtSpec        `json:"rotators"`
	Distractors []DistractorSpec `json:"distractors"`
}

// FleetSpec is the whole scenario.
type FleetSpec struct {
	Seed     int64         `json:"seed"`
	Ticks    int           `json:"ticks"`
	TickMs   int64         `json:"tick_ms"`
	Origin   int64         `json:"origin"` // wall clock ms at tick 0
	Machines []MachineSpec `json:"machines"`
}

// InternalRotation records one self-rotation.
type InternalRotation struct {
	T        int64  `json:"t"`
	Mode     string `json:"mode"`
	Rotated  string `json:"rotated_to,omitempty"`
	Reopened bool   `json:"reopened"`
}

// ProcRuntime is a process's live state.
type ProcRuntime struct {
	Spec              ProcSpec           `json:"spec"`
	Handle            fs.HandleID        `json:"handle"`
	Open              bool               `json:"open"`
	Written           int64              `json:"written"`
	Idle              bool               `json:"idle"`
	Offset            int64              `json:"offset"` // writer-side cached offset (WSeeker)
	OffsetInit        bool               `json:"offset_init"`
	Reopens           int                `json:"reopens"`
	InternalRotations []InternalRotation `json:"internal_rotations,omitempty"`
}

// RotationRun records one rotator execution.
type RotationRun struct {
	T         int64       `json:"t"`
	Tick      int         `json:"tick"`
	Members   []fs.Member `json:"members"`
	Freed     int64       `json:"freed"`
	Stranded  int64       `json:"stranded"`
	LostBytes int64       `json:"lost_bytes"`
	Signaled  []int       `json:"signaled,omitempty"`
	Error     string      `json:"error,omitempty"`
}

// pendingCopy is a copy phase waiting for its truncate.
type pendingCopy struct {
	srcInode fs.InodeID
	srcPath  string
	copiedAt int64
	copiedSz int64
	tick     int
}

// ExtRotation is a live rotator.
type ExtRotation struct {
	Spec    ExtSpec       `json:"spec"`
	Runs    []RotationRun `json:"runs,omitempty"`
	pending []pendingCopy
}

// PlantedDefect is one deliberately embedded problem, for grading.
type PlantedDefect struct {
	Kind        string   `json:"kind"`
	Description string   `json:"description"`
	Pids        []int    `json:"pids,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	RotatorID   string   `json:"rotator_id,omitempty"`
}

// Truth records planted defects and legitimate heavy usage.
type Truth struct {
	Defects     []PlantedDefect `json:"defects"`
	FillerFiles []string        `json:"filler_files,omitempty"`
}

// Machine is a live host.
type Machine struct {
	Spec     MachineSpec    `json:"spec"`
	FS       *fs.FS         `json:"-"`
	Procs    []*ProcRuntime `json:"procs"`
	Rotators []*ExtRotation `json:"rotators"`
	Truth    Truth          `json:"truth"`
}

// Fleet is the live simulation.
type Fleet struct {
	mu       sync.Mutex
	spec     FleetSpec
	order    []string
	machines map[string]*Machine
	tick     int
	now      int64
	rng      *rand.Rand
}

// New builds a live fleet from a spec.
func New(spec FleetSpec) *Fleet {
	if spec.TickMs == 0 {
		spec.TickMs = 1000
	}
	if spec.Origin == 0 {
		spec.Origin = time.Date(2026, 11, 27, 2, 0, 0, 0, time.UTC).UnixMilli()
	}
	fl := &Fleet{spec: spec, machines: map[string]*Machine{}, rng: rand.New(rand.NewSource(spec.Seed))}
	for _, ms := range spec.Machines {
		fl.order = append(fl.order, ms.ID)
		m := &Machine{Spec: ms, FS: fs.New(fl.clock, ms.Capacity)}
		for i := range ms.Procs {
			m.Procs = append(m.Procs, &ProcRuntime{Spec: ms.Procs[i]})
		}
		for i := range ms.Rotators {
			m.Rotators = append(m.Rotators, &ExtRotation{Spec: ms.Rotators[i]})
		}
		fl.machines[ms.ID] = m
	}
	return fl
}

func (fl *Fleet) clock() int64 { return fl.now }

// Init creates initial on-disk state. Run once before Tick.
func (fl *Fleet) Init() error {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	for _, id := range fl.order {
		if err := fl.initMachine(fl.machines[id]); err != nil {
			return err
		}
	}
	fl.now = fl.spec.Origin
	return nil
}

func (fl *Fleet) initMachine(m *Machine) error {
	dirs := map[string]bool{}
	mkdirs := func(p string) error {
		d := dirOf(p)
		if dirs[d] {
			return nil
		}
		dirs[d] = true
		_, err := m.FS.MkdirP(d)
		return err
	}
	for _, pr := range m.Procs {
		if pr.Spec.Path != "" {
			if err := mkdirs(pr.Spec.Path); err != nil {
				return err
			}
		}
	}
	for _, r := range m.Spec.Rotators {
		if err := mkdirs(r.Dir + "/x"); err != nil {
			return err
		}
	}
	for _, d := range m.Spec.Distractors {
		if err := mkdirs(d.Path); err != nil {
			return err
		}
	}
	// Distractors: pre-existing heavy usage.
	for _, d := range m.Spec.Distractors {
		h := &fs.Handle{Pid: 0, Pname: d.Owner, Role: "filler"}
		if _, err := m.FS.Create(d.Path, h); err != nil {
			return err
		}
		alloc := d.Allocated
		if alloc == 0 {
			alloc = d.Apparent
		}
		if err := m.FS.WriteBytesToPath(d.Path, 0, alloc); err != nil {
			return fmt.Errorf("%s: %w", d.Path, err)
		}
		if d.Apparent > alloc {
			m.FS.GrowSparse(d.Path, d.Apparent)
		}
		m.FS.Close(h.ID)
		m.Truth.FillerFiles = append(m.Truth.FillerFiles, d.Path)
	}
	// Seed each log so the first rotation has content and the baseline is
	// about half full.
	for _, pr := range m.Procs {
		if pr.Spec.Path == "" {
			continue
		}
		h := &fs.Handle{Pid: pr.Spec.Pid, Pname: pr.Spec.Name, Role: string(pr.Spec.Kind), Append: pr.Spec.Kind != WSeeker}
		if _, err := m.FS.Create(pr.Spec.Path, h); err != nil {
			return err
		}
		seed := int64(200_000 + fl.rng.Intn(800_000))
		if pr.Spec.InternalLimit > 0 && seed >= pr.Spec.InternalLimit {
			seed = pr.Spec.InternalLimit / 2
		}
		m.FS.Append(h.ID, seed)
		pr.Written = seed
		pr.Handle = h.ID
		pr.Open = true
		if pr.Spec.Kind == WSeeker {
			// A non-APPEND writer caches its offset from the file size at open.
			pr.Offset = seed
			pr.OffsetInit = true
			m.FS.Seek(h.ID, seed)
		}
	}
	// Record planted defects as truth.
	m.Truth.Defects = defectsFor(m.Spec)
	return nil
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			if i == 0 {
				return "/"
			}
			return p[:i]
		}
	}
	return "/"
}

func baseOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

// Tick advances one tick.
func (fl *Fleet) Tick() {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	fl.tick++
	fl.now += fl.spec.TickMs
	for _, id := range fl.order {
		fl.runMachine(fl.machines[id])
	}
}

// TickN advances n ticks.
func (fl *Fleet) TickN(n int) {
	for i := 0; i < n; i++ {
		fl.Tick()
	}
}

func (fl *Fleet) runMachine(m *Machine) {
	// Processes write first, in pid order for determinism.
	for _, pr := range m.Procs {
		if pr.Spec.Path != "" {
			fl.runWriter(m, pr)
		}
	}
	// Then finish any delayed copytruncate whose window has elapsed. The
	// writers above have already appended into the window, so those bytes are
	// exactly what the truncate destroys.
	for _, rot := range m.Rotators {
		fl.flushPendingCopies(m, rot)
	}
	// Then any rotator scheduled for this tick.
	for _, rot := range m.Rotators {
		if rot.Spec.IntervalTicks > 0 && fl.tick%rot.Spec.IntervalTicks == 0 {
			fl.runRotation(m, rot)
		}
	}
}

// flushPendingCopies performs the truncate half of a copytruncate whose copy
// was taken CopyWindowTicks ago, and books the bytes lost in between.
func (fl *Fleet) flushPendingCopies(m *Machine, rot *ExtRotation) {
	var keep []pendingCopy
	var lost int64
	for _, pc := range rot.pending {
		if fl.tick-pc.tick < rot.Spec.CopyWindowTicks {
			keep = append(keep, pc)
			continue
		}
		in, ok := m.FS.InodeByID(pc.srcInode)
		if !ok {
			continue
		}
		// Bytes the writer appended after the copy snapshot are destroyed.
		if in.Size > pc.copiedSz {
			lost += in.Size - pc.copiedSz
		}
		m.FS.TruncateInode(pc.srcInode)
	}
	rot.pending = keep
	if lost > 0 && len(rot.Runs) > 0 {
		rot.Runs[len(rot.Runs)-1].LostBytes += lost
	}
}

func (fl *Fleet) bytesThisTick(pr *ProcRuntime) int64 {
	r := pr.Spec.Rate
	n := r.BytesPerTick
	if r.BurstEvery > 0 && fl.tick%r.BurstEvery == 0 {
		n += r.BurstBytes
	}
	return n
}

func (fl *Fleet) runWriter(m *Machine, pr *ProcRuntime) {
	if pr.Idle {
		return
	}
	n := fl.bytesThisTick(pr)
	if n <= 0 {
		return
	}
	switch pr.Spec.Kind {
	case WInternalRotate:
		fl.maybeInternalRotate(m, pr)
	}
	if !pr.Open || pr.KindNeedsReopenPerWrite() {
		fl.openForWrite(m, pr)
	}
	if !pr.Open {
		return
	}
	var err error
	switch pr.Spec.Kind {
	case WSeeker:
		off := fl.seekerOffset(m, pr)
		_, err = m.FS.WriteAt(pr.Handle, off, n)
		if err == nil {
			pr.Offset = off + n
		}
	default:
		_, err = m.FS.Append(pr.Handle, n)
	}
	if err != nil {
		pr.Idle = true
		return
	}
	pr.Written += n
}

// KindNeedsReopenPerWrite is true for writers that re-stat/reopen each write.
func (p *ProcRuntime) KindNeedsReopenPerWrite() bool {
	return p.Spec.Kind == WWriteReopen
}

// seekerOffset returns the offset a non-APPEND writer believes it is at. It
// is initialized from the file size on first write and never refreshed, which
// is exactly what turns a foreign truncate into a hole.
func (fl *Fleet) seekerOffset(m *Machine, pr *ProcRuntime) int64 {
	if !pr.OffsetInit {
		if in, ok := m.FS.StatHandle(pr.Handle); ok {
			pr.Offset = in.Size
		}
		pr.OffsetInit = true
	}
	return pr.Offset
}

func (fl *Fleet) openForWrite(m *Machine, pr *ProcRuntime) {
	if pr.Open {
		if pr.Spec.Kind != WWriteReopen {
			return
		}
		m.FS.Close(pr.Handle)
		pr.Open = false
	}
	h := &fs.Handle{
		Pid: pr.Spec.Pid, Pname: pr.Spec.Name, Role: string(pr.Spec.Kind),
		Append: pr.Spec.Kind != WSeeker,
	}
	id, err := m.FS.Open(pr.Spec.Path, h)
	if err != nil {
		id, err = m.FS.Create(pr.Spec.Path, h)
		if err != nil {
			return
		}
	}
	pr.Handle = id
	pr.Open = true
}

func (fl *Fleet) reopen(m *Machine, pr *ProcRuntime) {
	if pr.Open {
		m.FS.Close(pr.Handle)
		pr.Open = false
	}
	fl.openForWrite(m, pr)
	pr.Reopens++
	// A seeker that reopens through the path re-syncs its offset; one that
	// does not will keep the stale offset (planted via Kind WSeeker without
	// reopen: we never call reopen for it except on SIGHUP).
	if pr.Spec.Kind == WSeeker {
		pr.OffsetInit = false
	}
}

// maybeInternalRotate implements an app that rotates its own file by size.
func (fl *Fleet) maybeInternalRotate(m *Machine, pr *ProcRuntime) {
	limit := pr.Spec.InternalLimit
	if limit <= 0 || !pr.Open {
		return
	}
	in, ok := m.FS.StatHandle(pr.Handle)
	if !ok || in.Size < limit {
		return
	}
	rec := InternalRotation{T: fl.now, Mode: pr.Spec.InternalMode}
	switch pr.Spec.InternalMode {
	case "rename-reopen":
		old := pr.Spec.Path + ".1"
		m.FS.Rename(pr.Spec.Path, old)
		rec.Rotated = old
		m.FS.Close(pr.Handle)
		pr.Open = false
		fl.openForWrite(m, pr)
		rec.Reopened = true
	default: // truncate
		m.FS.TruncateHandle(pr.Handle, 0)
		rec.Reopened = true
	}
	pr.InternalRotations = append(pr.InternalRotations, rec)
}

func (fl *Fleet) runRotation(m *Machine, rot *ExtRotation) {
	run := RotationRun{T: fl.now, Tick: fl.tick}
	dirID, err := m.FS.Resolve(rot.Spec.Dir)
	if err != nil {
		run.Error = "dir missing"
		rot.Runs = append(rot.Runs, run)
		return
	}
	var all []fs.Member
	for _, c := range m.FS.ReadDirInode(dirID) {
		if c.Dir {
			continue
		}
		all = append(all, fs.Member{Name: c.Name, Inode: c.Inode, Size: c.Size, Alloc: c.Alloc, Mtime: c.Mtime})
	}
	run.Members = all
	var sel []fs.Member
	for _, mem := range all {
		if rot.matches(mem.Name) {
			sel = append(sel, mem)
		}
	}
	for _, mem := range sel {
		path := rot.Spec.Dir + "/" + mem.Name
		switch rot.Spec.Mode {
		case "copytruncate":
			// Copy the whole file to a numbered sibling (name.1 is the newest,
			// shifted like logrotate), then truncate the original in place --
			// the writer's fd stays valid, which is the whole point.
			rot.shiftCopies(m, mem.Name)
			dst := path + ".1"
			m.FS.Clone(mem.Inode, dst)
			rot.enforceCopyRetention(m, path)
			if rot.Spec.CopyWindowTicks > 0 {
				rot.pending = append(rot.pending, pendingCopy{srcInode: mem.Inode, srcPath: path, copiedAt: fl.now, copiedSz: mem.Size, tick: fl.tick})
			} else {
				released, err := m.FS.TruncateInode(mem.Inode)
				if err == nil {
					run.Freed += released
				}
			}
		case "delete":
			// The worst config: unlink the active log and recreate it empty.
			// Any writer holding the old fd keeps writing to an inode with no
			// name -- space grows forever.
			m.FS.Unlink(path)
			h := &fs.Handle{Pid: 0, Pname: "logrotate", Role: "rotator"}
			if id, err := m.FS.Create(path, h); err == nil {
				m.FS.Close(id)
			}
		default: // rename
			rot.shiftRename(m, mem.Name)
			if err := m.FS.Rename(path, path+".1"); err != nil {
				run.Error = err.Error()
				continue
			}
			// recreate the active file so writers by path keep working
			h := &fs.Handle{Pid: 0, Pname: "logrotate", Role: "rotator"}
			if id, err := m.FS.Create(path, h); err == nil {
				m.FS.Close(id)
			}
		}
	}
	// Signal matched writers so they reopen onto the new file.
	if rot.Spec.Signal {
		for _, pr := range m.Procs {
			if pr.Spec.ExtRotator == rot.Spec.ID && pr.Spec.RespondsHUP {
				fl.reopen(m, pr)
				run.Signaled = append(run.Signaled, pr.Spec.Pid)
			}
		}
	}
	run.Stranded = strandedFor(m, sel)
	rot.Runs = append(rot.Runs, run)
}

// strandedFor is the allocation that no path reaches after a rotation.
func strandedFor(m *Machine, members []fs.Member) int64 {
	var stranded int64
	for _, mem := range members {
		if in, ok := m.FS.InodeByID(mem.Inode); ok {
			if in.Links == 0 && in.Open > 0 {
				stranded += in.Alloc()
			}
		}
	}
	return stranded
}

func (rot *ExtRotation) shiftCopies(m *Machine, name string) {
	keep := rot.Spec.Keep
	if keep <= 0 {
		keep = 1
	}
	m.FS.Unlink(fmt.Sprintf("%s/%s.%d", rot.Spec.Dir, name, keep))
	for i := keep - 1; i >= 1; i-- {
		from := fmt.Sprintf("%s/%s.%d", rot.Spec.Dir, name, i)
		if _, err := m.FS.StatPath(from); err != nil {
			continue
		}
		m.FS.Rename(from, fmt.Sprintf("%s/%s.%d", rot.Spec.Dir, name, i+1))
	}
}

func (rot *ExtRotation) shiftRename(m *Machine, name string) {
	keep := rot.Spec.Keep
	if keep <= 0 {
		return
	}
	// drop the oldest beyond retention
	m.FS.Unlink(fmt.Sprintf("%s/%s.%d", rot.Spec.Dir, name, keep+1))
	for i := keep; i >= 1; i-- {
		from := fmt.Sprintf("%s/%s.%d", rot.Spec.Dir, name, i)
		if _, err := m.FS.StatPath(from); err != nil {
			continue
		}
		m.FS.Rename(from, fmt.Sprintf("%s/%s.%d", rot.Spec.Dir, name, i+1))
	}
}

func (rot *ExtRotation) enforceCopyRetention(m *Machine, active string) {
	// shiftCopies already bounds the chain; kept for symmetry/logging.
}

// activeMembers returns members whose name is exactly a configured log.
func (rot *ExtRotation) activeMembers(all []fs.Member) []fs.Member {
	var sel []fs.Member
	for _, mem := range all {
		if rot.matches(mem.Name) {
			sel = append(sel, mem)
		}
	}
	return sel
}

func (rot *ExtRotation) matches(name string) bool {
	// Members are the *active* log files. Rotated copies (name.N or
	// name.<epoch>) are never members, otherwise each pass would rotate its
	// own archives into nested names.
	if len(rot.Spec.Members) > 0 {
		for _, m := range rot.Spec.Members {
			if m == name {
				return true
			}
		}
		return false
	}
	p := rot.Spec.Prefix
	if p == "" {
		return true
	}
	return name == p
}

// defectsFor derives the planted-defect truth from a machine spec. It is
// deterministic and describes only what was intentionally configured.
func defectsFor(ms MachineSpec) []PlantedDefect {
	var out []PlantedDefect
	rotByID := map[string]ExtSpec{}
	for _, r := range ms.Rotators {
		rotByID[r.ID] = r
	}
	for _, p := range ms.Procs {
		var rot *ExtSpec
		if p.ExtRotator != "" {
			if r, ok := rotByID[p.ExtRotator]; ok {
				rot = &r
			}
		}
		hupOK := p.RespondsHUP
		switch p.Kind {
		case WNoReopen:
			d := PlantedDefect{Kind: "rotate-no-reopen", Pids: []int{p.Pid}, Paths: []string{p.Path},
				Description: "rotator renames/unlinks the log but the writer ignores SIGHUP and keeps writing to the old inode"}
			if rot != nil {
				d.RotatorID = rot.ID
			}
			out = append(out, d)
		case WAppend:
			if rot != nil && rot.Signal && !hupOK {
				out = append(out, PlantedDefect{Kind: "rotate-no-reopen", Pids: []int{p.Pid}, Paths: []string{p.Path}, RotatorID: rot.ID,
					Description: "rotator signals writers to reopen but this process ignores SIGHUP"})
			}
		case WSeeker:
			if rot != nil && rot.Mode == "copytruncate" {
				out = append(out, PlantedDefect{Kind: "copytruncate-hole", Pids: []int{p.Pid}, Paths: []string{p.Path}, RotatorID: rot.ID,
					Description: "copytruncate under a non-O_APPEND writer: the cached offset leaves a sparse hole and the in-between bytes are lost"})
			}
		case WInternalRotate:
			if rot != nil {
				out = append(out, PlantedDefect{Kind: "dual-rotate", Pids: []int{p.Pid}, Paths: []string{p.Path}, RotatorID: rot.ID,
					Description: "the application rotates its own log while an external rotator also targets it: they race and double-rotate"})
			}
		}
	}
	return out
}

// ---- accessors (callers must not hold fl.mu) ----

// MachineIDs returns sorted machine ids.
func (fl *Fleet) MachineIDs() []string {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	return append([]string(nil), fl.order...)
}

// Machine returns a deep-enough copy of a machine for read-only use.
func (fl *Fleet) Machine(id string) (*Machine, bool) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	m := fl.machines[id]
	if m == nil {
		return nil, false
	}
	cp := &Machine{Spec: m.Spec, FS: m.FS, Truth: m.Truth}
	cp.Procs = make([]*ProcRuntime, len(m.Procs))
	for i, p := range m.Procs {
		q := *p
		q.InternalRotations = append([]InternalRotation(nil), p.InternalRotations...)
		cp.Procs[i] = &q
	}
	cp.Rotators = make([]*ExtRotation, len(m.Rotators))
	for i, r := range m.Rotators {
		q := &ExtRotation{Spec: r.Spec}
		q.Runs = append([]RotationRun(nil), r.Runs...)
		cp.Rotators[i] = q
	}
	return cp, true
}

// Spec returns the fleet spec.
func (fl *Fleet) Spec() FleetSpec { return fl.spec }

// TickCount is how many ticks have run.
func (fl *Fleet) TickCount() int {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	return fl.tick
}

// Now is simulation wall clock ms.
func (fl *Fleet) Now() int64 {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	return fl.now
}

// Origin is wall clock ms at tick zero.
func (fl *Fleet) Origin() int64 { return fl.spec.Origin }

// TickMs is the duration of a tick.
func (fl *Fleet) TickMs() int64 { return fl.spec.TickMs }

// ---- remediation primitives ----

// SignalReopen delivers SIGHUP to a process so it reopens its logs. It reports
// whether the process has a handler that actually reopens (observable on a
// real host via /proc/PID/status SigCgt) and how many bytes were released.
func (fl *Fleet) SignalReopen(machineID string, pid int) (released int64, supported bool, err error) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	m := fl.machines[machineID]
	if m == nil {
		return 0, false, fmt.Errorf("unknown machine %s", machineID)
	}
	var pr *ProcRuntime
	for _, p := range m.Procs {
		if p.Spec.Pid == pid {
			pr = p
			break
		}
	}
	if pr == nil {
		return 0, false, fmt.Errorf("unknown pid %d", pid)
	}
	if !pr.Spec.RespondsHUP {
		// No SIGHUP handler: on a real host the signal is ignored (default
		// action would terminate, but log daemons install a no-op handler).
		return 0, false, nil
	}
	if !pr.Open {
		fl.openForWrite(m, pr)
		return 0, true, nil
	}
	before := m.FS.Used()
	fl.reopen(m, pr)
	return before - m.FS.Used(), true, nil
}

// TruncateDeleted truncates an unlinked-but-open inode reached via
// /proc/PID/fd/N. It refuses to touch reachable files so it can never destroy
// a log that still has a path.
func (fl *Fleet) TruncateDeleted(machineID string, inode fs.InodeID) (freed int64, err error) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	m := fl.machines[machineID]
	if m == nil {
		return 0, fmt.Errorf("unknown machine %s", machineID)
	}
	in, ok := m.FS.InodeByID(inode)
	if !ok {
		return 0, fmt.Errorf("inode %d gone", inode)
	}
	if in.Links != 0 {
		return 0, fmt.Errorf("inode %d still linked (%d); refusing to truncate a reachable file", inode, in.Links)
	}
	before := m.FS.Used()
	if _, err := m.FS.TruncateInode(inode); err != nil {
		return 0, err
	}
	return before - m.FS.Used(), nil
}

// UnlinkIfUnopened removes a file only when no process holds it open, so the
// removal actually releases space instead of stranding it behind a handle.
func (fl *Fleet) UnlinkIfUnopened(machineID, path string) (freed int64, err error) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	m := fl.machines[machineID]
	if m == nil {
		return 0, fmt.Errorf("unknown machine %s", machineID)
	}
	id, err := m.FS.Resolve(path)
	if err != nil {
		return 0, err
	}
	for _, h := range m.FS.AllHandles() {
		if h.Inode == id {
			return 0, fmt.Errorf("%s is still open by pid %d", path, h.Pid)
		}
	}
	before := m.FS.Used()
	if err := m.FS.Unlink(path); err != nil {
		return 0, err
	}
	return before - m.FS.Used(), nil
}

// HandlesOn reports pids with an open handle on a path.
func (fl *Fleet) HandlesOn(machineID, path string) []int {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	m := fl.machines[machineID]
	if m == nil {
		return nil
	}
	id, err := m.FS.Resolve(path)
	if err != nil {
		return nil
	}
	var pids []int
	for _, h := range m.FS.AllHandles() {
		if h.Inode == id {
			pids = append(pids, h.Pid)
		}
	}
	return pids
}

// ProcInfo is an observable process fact bundle.
type ProcInfo struct {
	Pid         int
	Name        string
	RespondsHUP bool
	OpenPaths   []string
	AppendFds   map[string]bool // path -> O_APPEND
}

// ProcsInfo lists processes, including the signal-handler bit a real agent
// would read from /proc/PID/status.
func (fl *Fleet) ProcsInfo(machineID string) []ProcInfo {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	m := fl.machines[machineID]
	if m == nil {
		return nil
	}
	var out []ProcInfo
	appendByPid := map[int]map[string]bool{}
	for _, h := range m.FS.AllHandles() {
		am := appendByPid[h.Pid]
		if am == nil {
			am = map[string]bool{}
			appendByPid[h.Pid] = am
		}
		am[h.Path] = am[h.Path] || h.Append
	}
	seen := map[int]bool{}
	for _, pr := range m.Procs {
		p := ProcInfo{Pid: pr.Spec.Pid, Name: pr.Spec.Name, RespondsHUP: pr.Spec.RespondsHUP}
		if seen[p.Pid] {
			continue
		}
		seen[p.Pid] = true
		for _, h := range m.FS.OpenHandleByPID(p.Pid) {
			p.OpenPaths = append(p.OpenPaths, h.Path)
		}
		p.AppendFds = appendByPid[p.Pid]
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pid < out[j].Pid })
	return out
}
