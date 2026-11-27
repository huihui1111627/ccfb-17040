package vfs

import (
	"sort"
	"sync"
	"time"
)

// Device is the shared block device. Every mount namespace (host plus each
// container) allocates blocks on the same Device, so container-private files
// consume real capacity even though the host's directory tree cannot see them.
type Device struct {
	mu       sync.RWMutex
	capacity int64
	used     int64 // bytes actually allocated on the block device

	inodes  map[int]*Inode
	handles map[int]*Handle
	events  []Event

	nextIno    int
	nextHandle int
	nextSeq    int
	tick       int

	// Clock returns virtual time. Defaults to time.Now; the simulator injects
	// its own clock so runs are deterministic.
	Clock func() time.Time
}

// NewDevice creates a block device of the given capacity in bytes.
func NewDevice(capacityBytes int64) *Device {
	return &Device{
		capacity: capacityBytes,
		inodes:   map[int]*Inode{},
		handles:  map[int]*Handle{},
		Clock:    timeNow,
	}
}

// SetTick stamps subsequent events with the simulator tick.
func (d *Device) SetTick(t int) { d.mu.Lock(); d.tick = t; d.mu.Unlock() }

// Capacity / Used / Avail report block-device level numbers.
func (d *Device) Capacity() int64 { d.mu.RLock(); defer d.mu.RUnlock(); return d.capacity }
func (d *Device) Used() int64     { d.mu.RLock(); defer d.mu.RUnlock(); return d.used }
func (d *Device) Avail() int64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.capacity - d.used
}

// Inode returns a live inode by id.
func (d *Device) Inode(ino int) (*Inode, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	in, ok := d.inodes[ino]
	return in, ok
}

// Handle returns an open handle by id.
func (d *Device) Handle(hid int) (*Handle, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	h, ok := d.handles[hid]
	return h, ok
}

// AllHandles snapshots every open handle across all namespaces.
func (d *Device) AllHandles() []Handle {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Handle, 0, len(d.handles))
	for _, h := range d.handles {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Events returns events with sequence number greater than sinceSeq.
func (d *Device) Events(sinceSeq int) []Event {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Event, 0, len(d.events))
	for _, e := range d.events {
		if e.Seq > sinceSeq {
			out = append(out, e)
		}
	}
	return out
}

// AllEvents returns the full retained ring.
func (d *Device) AllEvents() []Event {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]Event, len(d.events))
	copy(out, d.events)
	return out
}

// AllInodes snapshots every live inode across all namespaces, including
// unlinked orphans (Links==0) that still have open handles.
func (d *Device) AllInodes() []*Inode {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]*Inode, 0, len(d.inodes))
	for _, in := range d.inodes {
		out = append(out, in)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// allocInode creates an inode owned by namespace ns.
func (d *Device) allocInode(ns string, t InodeType) *Inode {
	in := &Inode{
		ID:        d.nextIno,
		NS:        ns,
		Type:      t,
		Blocks:    map[int64][]byte{},
		CreatedAt: d.Clock(),
	}
	d.nextIno++
	d.inodes[in.ID] = in
	return in
}

// freeInode drops every block the inode owned and removes it from the table.
func (d *Device) freeInode(in *Inode) {
	d.used -= in.AllocatedBytes()
	delete(d.inodes, in.ID)
}

func (d *Device) record(kind EventKind, actor, ns, p string, ino int, n int64, detail string) {
	e := Event{
		Seq:    d.nextSeq,
		Time:   d.Clock(),
		Tick:   d.tick,
		Kind:   kind,
		Actor:  actor,
		Path:   nsPath(ns, p),
		Ino:    ino,
		Bytes:  n,
		Detail: detail,
	}
	d.nextSeq++
	d.events = append(d.events, e)
	if len(d.events) > eventRingCap {
		d.events = d.events[len(d.events)-eventRingCap:]
	}
}

// nsPath prefixes container paths with the namespace so one event stream stays
// unambiguous. Host paths are returned unchanged.
func nsPath(ns, p string) string {
	if ns == "host" || ns == "" {
		return p
	}
	return "[" + ns + "] " + p
}
