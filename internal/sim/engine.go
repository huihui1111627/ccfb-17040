package sim

import (
	"fmt"
	"math/rand"
	"path"
	"time"

	"disklab/internal/vfs"
)

// TickSeconds is the virtual wall-clock time one tick represents. Growth
// rates in "bytes per second" use this divisor.
const TickSeconds = 10

// Engine runs one simulated host.
type Engine struct {
	Spec       Spec
	dev        *vfs.Device
	hostNS     *vfs.Namespace
	namespaces map[string]*vfs.Namespace
	procs      []*Process
	rotators   []*Rotator
	rng        *rand.Rand
	clock      time.Time
	tick       int
	samples    []Sample
	// enospcTicks counts ticks where at least one write failed ENOSPC.
	ENOSPCTicks int
}

// NewEngine builds every namespace, process and rotator from spec.
func NewEngine(spec Spec, seed int64) (*Engine, error) {
	base := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	dev := vfs.NewDevice(spec.Capacity)
	host := vfs.NewNamespace("host", dev)
	e := &Engine{
		Spec:       spec,
		dev:        dev,
		hostNS:     host,
		namespaces: map[string]*vfs.Namespace{"host": host},
		rng:        rand.New(rand.NewSource(seed)),
		clock:      base,
	}
	dev.Clock = func() time.Time { return e.clock }

	// Static big files (distractors).
	for _, bf := range spec.StaticBigFiles {
		ns := e.nsFor(bf.Namespace)
		if err := ns.MkdirAll(path.Dir(bf.Path), "seeder"); err != nil {
			return nil, err
		}
		h, err := ns.CreateOpen(bf.Path, false, "seeder")
		if err != nil {
			return nil, err
		}
		if err := writeAll(ns, h.ID, bf.Size); err != nil {
			return nil, fmt.Errorf("seed %s: %w", bf.Path, err)
		}
		if err := ns.Close(h.ID); err != nil {
			return nil, err
		}
	}

	// Processes.
	for i, ps := range spec.Processes {
		ns := e.nsFor(ps.Namespace)
		if err := ns.MkdirAll(path.Dir(ps.LogPath), "seeder"); err != nil {
			return nil, err
		}
		appendMode := ps.Style != StyleFixedOffset
		h, err := ns.CreateOpen(ps.LogPath, appendMode, fmt.Sprintf("proc:%d", 1000+i))
		if err != nil {
			return nil, err
		}
		in, _ := ns.Lookup(ps.LogPath)
		p := &Process{
			PID:         1000 + i,
			Spec:        ps,
			ns:          ns,
			handle:      h,
			logIno:      in.ID,
			alive:       true,
			supportsHUP: ps.Style == StyleAppendSIGHUP || ps.Style == StyleSelfRotate,
		}
		// Give every log some initial content so rotation has something to do.
		if err := writeAll(ns, h.ID, int64(vfs.BlockSize)*(2+e.rng.Int63n(4))); err != nil {
			return nil, err
		}
		p.BytesWritten = in.Size
		e.procs = append(e.procs, p)
	}

	// Rotators.
	for _, rs := range spec.Rotators {
		e.rotators = append(e.rotators, &Rotator{
			Spec: rs,
			ns:   e.nsFor(rs.Namespace),
		})
	}
	return e, nil
}

func (e *Engine) nsFor(name string) *vfs.Namespace {
	if name == "" || name == "host" {
		return e.hostNS
	}
	if ns, ok := e.namespaces[name]; ok {
		return ns
	}
	ns := vfs.NewNamespace(name, e.dev)
	e.namespaces[name] = ns
	return ns
}

func writeAll(ns *vfs.Namespace, hid int, n int64) error {
	remaining := n
	buf := make([]byte, vfs.BlockSize)
	for remaining > 0 {
		chunk := int64(len(buf))
		if remaining < chunk {
			chunk = remaining
		}
		_, err := ns.Write(hid, buf[:chunk])
		if err != nil {
			return err
		}
		remaining -= chunk
	}
	return nil
}

// Run advances the simulation for the configured number of ticks.
func (e *Engine) Run() error {
	e.recordSample()
	for t := 1; t <= e.Spec.Ticks; t++ {
		e.tick = t
		e.clock = e.clock.Add(TickSeconds * time.Second)
		e.dev.SetTick(t)
		hitENOSPC := false

		// 1. Processes write.
		for _, p := range e.procs {
			if !p.alive {
				continue
			}
			n, err := e.processWrite(p)
			if err == vfs.ErrENOSPC {
				hitENOSPC = true
			} else if err != nil {
				return err
			}
			_ = n
		}

		// 2. Self-rotating processes act before external rotators.
		for _, p := range e.procs {
			if p.alive && p.Spec.Style == StyleSelfRotate {
				e.maybeSelfRotate(p)
			}
		}

		// 3. External rotators.
		for _, r := range e.rotators {
			e.maybeRotate(r)
		}

		if hitENOSPC {
			e.ENOSPCTicks++
		}
		e.recordSample()
	}
	return nil
}

func (e *Engine) processWrite(p *Process) (int64, error) {
	rate := p.Spec.WriteRate
	if rate <= 0 {
		return 0, nil
	}
	before := e.dev.Used()
	err := writeAll(p.ns, p.handle.ID, rate)
	after := e.dev.Used()
	written := after - before
	p.BytesWritten += written
	p.lastWriteAt = e.clock
	return written, err
}

// maybeSelfRotate renames the current log and reopens a fresh one on the same
// path — the correct behavior when the process owns rotation.
func (e *Engine) maybeSelfRotate(p *Process) {
	every := p.Spec.RotateEvery
	size := p.Spec.RotateSize
	if every == 0 && size == 0 {
		return
	}
	in, ok := e.dev.Inode(p.logIno)
	if !ok {
		return
	}
	due := (every > 0 && e.tick%every == 0) || (size > 0 && in.Size >= size)
	if !due {
		return
	}
	actor := fmt.Sprintf("proc:%d", p.PID)
	rotated := p.Spec.LogPath + fmt.Sprintf(".%d", e.tick)
	// Close the old handle first. If the path still exists we rename it; if an
	// external rotator already moved it (the "fight" case), just recreate.
	_ = p.ns.Close(p.handle.ID)
	if _, err := p.ns.Lookup(p.Spec.LogPath); err == nil {
		if err := p.ns.Rename(p.Spec.LogPath, rotated, actor); err != nil {
			return
		}
	}
	h, err := p.ns.CreateOpen(p.Spec.LogPath, true, actor)
	if err != nil {
		return
	}
	p.handle = h
	newIn, _ := p.ns.Lookup(p.Spec.LogPath)
	p.logIno = newIn.ID
	p.Reopens++
	p.SelfRotations++
	p.ns.RecordEvent(vfs.EvRotateSelf, actor, p.Spec.LogPath, newIn.ID, 0, rotated)
}

// maybeRotate runs one external rotator when its schedule or size fires.
func (e *Engine) maybeRotate(r *Rotator) {
	rs := r.Spec
	in, err := r.ns.Lookup(rs.TargetPath)
	due := false
	if err == nil {
		due = (rs.Interval > 0 && e.tick%rs.Interval == 0) ||
			(rs.RotateSize > 0 && in.Size >= rs.RotateSize)
	}
	if !due {
		return
	}
	r.Runs++
	r.LastRun = e.tick
	actor := "rotator:" + rs.Name
	switch rs.Method {
	case RotateRename:
		e.rotateRename(r, actor)
	case RotateCopyTrunc:
		e.rotateCopyTruncate(r, actor)
	}
}

func (e *Engine) rotateRename(r *Rotator, actor string) {
	rs := r.Spec
	rotated := rs.TargetPath + fmt.Sprintf(".1")
	if err := r.ns.Rename(rs.TargetPath, rotated, actor); err != nil {
		return
	}
	// logrotate always leaves a fresh empty file behind so subsequent writes
	// have a valid path (and so the next rotation has something to move).
	if _, err := r.ns.Create(rs.TargetPath, actor); err != nil {
		return
	}
	// A healthy rotator signals the process to reopen the new file. Broken
	// ones skip the signal, so the process keeps writing the renamed orphan.
	if rs.SendSIGHUP && rs.TargetPID > 0 {
		if p := e.findProc(rs.TargetPID, rs.Namespace); p != nil {
			e.deliverSIGHUP(p, actor)
		}
	}
}

// deliverSIGHUP asks a process to reopen its log. Processes that understand
// SIGHUP close the orphan and open the current path; the rest ignore it.
func (e *Engine) deliverSIGHUP(p *Process, actor string) {
	p.SignalsReceived++
	p.ns.RecordEvent(vfs.EvSignal, actor, p.Spec.LogPath, p.logIno, 0, "SIGHUP")
	if !p.supportsHUP {
		return
	}
	_ = p.ns.Close(p.handle.ID)
	h, err := p.ns.CreateOpen(p.Spec.LogPath, true, fmt.Sprintf("proc:%d", p.PID))
	if err != nil {
		// Path missing: recreate. CreateOpen already creates, so this is fatal-ish.
		return
	}
	p.handle = h
	if in, err := p.ns.Lookup(p.Spec.LogPath); err == nil {
		p.logIno = in.ID
	}
	p.Reopens++
	p.ns.RecordEvent(vfs.EvReopen, fmt.Sprintf("proc:%d", p.PID), p.Spec.LogPath, p.logIno, 0, "")
}

func (e *Engine) rotateCopyTruncate(r *Rotator, actor string) {
	rs := r.Spec
	in, err := r.ns.Lookup(rs.TargetPath)
	if err != nil {
		return
	}
	cpSize := in.Size
	rotated := rs.TargetPath + ".1"
	// cp materializes holes; the destination fully backs the logical size.
	if _, err := r.ns.CopyFile(rs.TargetPath, rotated, actor); err != nil {
		return
	}
	// Race window: the holder writes between cp and truncate. Those bytes are
	// present in the live file but absent from the copy — lost on truncate.
	lost := e.modelRaceWindow(r)
	preTrunc, _ := r.ns.Lookup(rs.TargetPath)
	truncSize := cpSize
	if preTrunc.Size < truncSize {
		truncSize = preTrunc.Size
	}
	if err := r.ns.TruncatePath(rs.TargetPath, truncSize, actor); err != nil {
		return
	}
	if p := e.writerOf(rs.TargetPath, rs.Namespace); p != nil {
		p.BytesLost += lost
	}
}

// modelRaceWindow writes a small burst through the holder between cp and
// truncate and returns how many of those bytes the truncate discards. A
// fixed-offset writer additionally leaves a sparse hole on its next write.
func (e *Engine) modelRaceWindow(r *Rotator) int64 {
	p := e.writerOf(r.Spec.TargetPath, r.Spec.Namespace)
	if p == nil || !p.alive {
		return 0
	}
	// Deterministic 1..3 blocks of racing writes.
	burst := int64(1+e.rng.Intn(3)) * vfs.BlockSize
	if err := writeAll(p.ns, p.handle.ID, burst); err != nil {
		return 0
	}
	return burst
}

func (e *Engine) writerOf(logPath, namespace string) *Process {
	for _, p := range e.procs {
		if p.Spec.LogPath == logPath && p.Spec.Namespace == namespace && p.alive {
			return p
		}
	}
	return nil
}

func (e *Engine) findProc(pid int, namespace string) *Process {
	for _, p := range e.procs {
		if p.PID == pid && (namespace == "" || p.Spec.Namespace == namespace) {
			return p
		}
	}
	return nil
}

// PIDFromActor extracts the numeric pid from an actor id like "proc:1007".
// Non-process actors (rotator/seeder/reclaim) return 0.
func PIDFromActor(actor string) int {
	colon := -1
	for i, r := range actor {
		if r == ':' {
			colon = i
			break
		}
	}
	if colon < 0 || actor[:colon] != "proc" {
		return 0
	}
	var pid int
	for _, r := range actor[colon+1:] {
		if r < '0' || r > '9' {
			return 0
		}
		pid = pid*10 + int(r-'0')
	}
	return pid
}

func (e *Engine) recordSample() {
	var orphan, hidden int64
	for _, ino := range e.dev.AllInodes() {
		if ino.Links == 0 && ino.OpenCount > 0 {
			orphan += ino.AllocatedBytes()
		}
		if ino.NS != "host" && ino.Links > 0 {
			hidden += ino.AllocatedBytes()
		}
	}
	e.samples = append(e.samples, Sample{
		Tick:            e.tick,
		DeviceUsed:      e.dev.Used(),
		HostView:        e.hostNS.DirViewUsed("/"),
		OrphanBytes:     orphan,
		ContainerHidden: hidden,
	})
}

// AllInodes returns every live inode on the shared device.
func (e *Engine) AllInodes() []*vfs.Inode { return e.dev.AllInodes() }

// ---- accessors used by analyzer / web / harness ---------------------------

// LogIno returns the inode the process currently writes to.
func (p *Process) LogIno() int { return p.logIno }

// SupportsSIGHUP reports whether the process reopens its log on SIGHUP.
func (p *Process) SupportsSIGHUP() bool { return p.supportsHUP }

// Alive reports whether the process is still running.
func (p *Process) Alive() bool { return p.alive }

// ReopenProcess is invoked by an external operator (reclaim action): it asks
// the process to close its current handle and open the live log path. Returns
// false if the process cannot honor a reopen request.
func (e *Engine) ReopenProcess(pid int, actor string) bool {
	p := e.findProc(pid, "")
	if p == nil || !p.alive || !p.supportsHUP {
		return false
	}
	e.deliverSIGHUP(p, actor)
	return true
}

func (e *Engine) Device() *vfs.Device                   { return e.dev }
func (e *Engine) HostNS() *vfs.Namespace                { return e.hostNS }
func (e *Engine) Namespaces() map[string]*vfs.Namespace { return e.namespaces }
func (e *Engine) Processes() []*Process                 { return e.procs }
func (e *Engine) Rotators() []*Rotator                  { return e.rotators }
func (e *Engine) Samples() []Sample                     { return e.samples }
func (e *Engine) Tick() int                             { return e.tick }
func (e *Engine) Clock() time.Time                      { return e.clock }
