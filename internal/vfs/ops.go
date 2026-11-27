package vfs

import (
	"path"
	"strings"
	"time"
)

const eventRingCap = 200000

func timeNow() time.Time { return time.Now() }

// Write writes through an open handle. O_APPEND handles always write at EOF;
// ordinary handles write at their current offset and advance it. Writes beyond
// EOF create sparse holes. The whole write fails with ENOSPC if the device
// cannot satisfy all newly required blocks.
func (ns *Namespace) Write(hid int, data []byte) (int, error) {
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	h, ok := ns.dev.handles[hid]
	if !ok {
		return 0, &PathError{Op: "write", Path: "", Err: "bad handle"}
	}
	in := ns.dev.inodes[h.Ino]
	off := h.Offset
	if h.Append {
		off = in.Size
	}
	if err := ns.writeLocked(in, off, data); err != nil {
		ns.dev.record(EvWriteFail, h.Actor, ns.Name, h.Path, in.ID, int64(len(data)), err.Error())
		return 0, err
	}
	if !h.Append {
		h.Offset = off + int64(len(data))
	}
	in.ModifiedAt = ns.dev.Clock()
	ns.dev.record(EvWrite, h.Actor, ns.Name, h.Path, in.ID, int64(len(data)), "")
	return len(data), nil
}

func (ns *Namespace) writeLocked(in *Inode, off int64, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	d := ns.dev
	start, end := off, off+int64(len(data))
	first, last := start/BlockSize, (end-1)/BlockSize
	var need int64
	for b := first; b <= last; b++ {
		if _, ok := in.Blocks[b]; !ok {
			need++
		}
	}
	if d.used+need*BlockSize > d.capacity {
		return ErrENOSPC
	}
	for b := first; b <= last; b++ {
		bo := b * BlockSize
		lo := max64(start, bo)
		hi := min64(end, bo+BlockSize)
		blk, ok := in.Blocks[b]
		if !ok {
			blk = make([]byte, BlockSize)
			in.Blocks[b] = blk
			d.used += BlockSize
		}
		copy(blk[lo-bo:hi-bo], data[lo-start:hi-start])
	}
	if end > in.Size {
		in.Size = end
	}
	return nil
}

// TruncatePath truncates a linked file by path (logrotate copytruncate phase).
func (ns *Namespace) TruncatePath(p string, size int64, actor string) error {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	p = clean(p)
	in, err := ns.lookupLocked(p)
	if err != nil {
		return err
	}
	return ns.truncateLocked(in, size, actor, p)
}

// TruncateIno truncates any inode in this namespace, including an unlinked
// orphan (the reclaim action that frees space without restarting the holder).
func (ns *Namespace) TruncateIno(ino int, size int64, actor string) error {
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	in, ok := ns.dev.inodes[ino]
	if !ok || in.NS != ns.Name {
		return &PathError{Op: "truncate", Path: "", Err: "no such inode"}
	}
	return ns.truncateLocked(in, size, actor, in.OpenPath)
}

func (ns *Namespace) truncateLocked(in *Inode, size int64, actor, p string) error {
	if size < 0 {
		return &PathError{Op: "truncate", Path: p, Err: "negative size"}
	}
	d := ns.dev
	old := in.Size
	if size == old {
		return nil
	}
	if size < old {
		// Blocks starting at or beyond size are fully outside the new EOF.
		for b := range in.Blocks {
			if b*BlockSize >= size {
				delete(in.Blocks, b)
				d.used -= BlockSize
			}
		}
	} else {
		last := (size - 1) / BlockSize
		var need int64
		for b := int64(0); b <= last; b++ {
			if _, ok := in.Blocks[b]; !ok {
				need++
			}
		}
		if d.used+need*BlockSize > d.capacity {
			return ErrENOSPC
		}
		for b := int64(0); b <= last; b++ {
			if _, ok := in.Blocks[b]; !ok {
				in.Blocks[b] = make([]byte, BlockSize)
				d.used += BlockSize
			}
		}
	}
	in.Size = size
	in.ModifiedAt = d.Clock()
	d.record(EvTruncate, actor, ns.Name, p, in.ID, old-size, "")
	return nil
}

// PunchHoleIno frees whole blocks fully inside [off, off+length) while keeping
// logical size unchanged — fallocate(FALLOC_FL_PUNCH_HOLE). Partial boundary
// blocks are not touched, matching the kernel's alignment rules.
func (ns *Namespace) PunchHoleIno(ino int, off, length int64, actor string) (int64, error) {
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	in, ok := ns.dev.inodes[ino]
	if !ok || in.NS != ns.Name {
		return 0, &PathError{Op: "punch", Path: "", Err: "no such inode"}
	}
	if length <= 0 {
		return 0, nil
	}
	end := off + length
	var freed int64
	for b := range in.Blocks {
		bo := b * BlockSize
		if bo >= off && bo+BlockSize <= end {
			delete(in.Blocks, b)
			ns.dev.used -= BlockSize
			freed += BlockSize
		}
	}
	if freed > 0 {
		ns.dev.record(EvPunchHole, actor, ns.Name, in.OpenPath, ino, freed, "")
	}
	return freed, nil
}

// RecordEvent lets outer layers (rotators, processes) append semantic events
// such as signals and self-rotation into the shared audit stream.
func (ns *Namespace) RecordEvent(kind EventKind, actor, p string, ino int, n int64, detail string) {
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	ns.dev.record(kind, actor, ns.Name, p, ino, n, detail)
}

func pathDirBase(p string) (string, string) {
	p = clean(p)
	if p == "/" {
		return "", "/"
	}
	d, b := path.Split(p) // d ends with "/"
	d = strings.TrimPrefix(strings.TrimSuffix(d, "/"), "/")
	return d, b
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
