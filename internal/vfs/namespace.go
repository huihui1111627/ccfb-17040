package vfs

import (
	"path"
	"sort"
	"strings"
	"sync"
)

// Namespace is one mount name space with its own directory tree sharing a
// Device. "host" is the node's root file system; each container gets its own.
type Namespace struct {
	Name string
	dev  *Device

	mu      sync.RWMutex // per-namespace tree lock; block accounting takes dev.mu
	dirs    map[string]map[string]int
	rootIno int
}

// FS is retained as the conventional name for the host namespace.
type FS = Namespace

// NewFS creates a block device of the given capacity and its host namespace.
func NewFS(capacityBytes int64) *FS {
	dev := NewDevice(capacityBytes)
	return NewNamespace("host", dev)
}

// NewNamespace attaches a fresh mount namespace to an existing device.
func NewNamespace(name string, dev *Device) *Namespace {
	ns := &Namespace{
		Name: name,
		dev:  dev,
		dirs: map[string]map[string]int{},
	}
	ns.dirs[""] = map[string]int{}
	root := dev.allocInode(name, TypeDir)
	root.Links = 2
	ns.rootIno = root.ID
	return ns
}

// Device exposes the underlying block device.
func (ns *Namespace) Device() *Device { return ns.dev }

// Capacity / Used / Avail / SetTick / Inode / Handle / AllHandles / Events /
// AllEvents are convenience pass-throughs to the shared block device.
func (ns *Namespace) Capacity() int64                { return ns.dev.Capacity() }
func (ns *Namespace) Used() int64                    { return ns.dev.Used() }
func (ns *Namespace) Avail() int64                   { return ns.dev.Avail() }
func (ns *Namespace) SetTick(t int)                  { ns.dev.SetTick(t) }
func (ns *Namespace) Inode(ino int) (*Inode, bool)   { return ns.dev.Inode(ino) }
func (ns *Namespace) Handle(hid int) (*Handle, bool) { return ns.dev.Handle(hid) }
func (ns *Namespace) AllHandles() []Handle           { return ns.dev.AllHandles() }
func (ns *Namespace) Events(since int) []Event       { return ns.dev.Events(since) }
func (ns *Namespace) AllEvents() []Event             { return ns.dev.AllEvents() }

func clean(p string) string {
	return path.Clean("/" + strings.TrimPrefix(p, "/"))
}

// Lookup resolves a path to a linked inode. Deleted files are not found here.
func (ns *Namespace) Lookup(p string) (*Inode, error) {
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	return ns.lookupLocked(clean(p))
}

func (ns *Namespace) lookupLocked(p string) (*Inode, error) {
	if p == "/" {
		return ns.dev.inodes[ns.rootIno], nil
	}
	dir, base := pathDirBase(p)
	entries, ok := ns.dirs[dir]
	if !ok {
		return nil, &PathError{Op: "lookup", Path: p, Err: "no such file or directory"}
	}
	ino, ok := entries[base]
	if !ok {
		return nil, &PathError{Op: "lookup", Path: p, Err: "no such file or directory"}
	}
	return ns.dev.inodes[ino], nil
}

// MkdirAll creates every missing directory component on p.
func (ns *Namespace) MkdirAll(p, actor string) error {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	p = clean(p)
	cur := ""
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if seg == "" {
			continue
		}
		var next string
		if cur == "" {
			next = seg
		} else {
			next = cur + "/" + seg
		}
		if _, ok := ns.dirs[next]; ok {
			cur = next
			continue
		}
		if ino, ok := ns.dirs[cur][seg]; ok {
			if ns.dev.inodes[ino].Type != TypeDir {
				return &PathError{Op: "mkdir", Path: next, Err: "not a directory"}
			}
		}
		in := ns.dev.allocInode(ns.Name, TypeDir)
		in.Links = 2
		ns.dirs[next] = map[string]int{}
		ns.dirs[cur][seg] = in.ID
		ns.dev.record(EvCreate, actor, ns.Name, next, in.ID, 0, "mkdir")
		cur = next
	}
	return nil
}

// Create makes a new empty regular file. It is an error if the path exists.
func (ns *Namespace) Create(p, actor string) (*Inode, error) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	return ns.createLocked(clean(p), actor)
}

func (ns *Namespace) createLocked(p, actor string) (*Inode, error) {
	dir, base := pathDirBase(p)
	entries, ok := ns.dirs[dir]
	if !ok {
		return nil, &PathError{Op: "create", Path: p, Err: "no such file or directory"}
	}
	if _, exists := entries[base]; exists {
		return nil, &PathError{Op: "create", Path: p, Err: "file exists"}
	}
	in := ns.dev.allocInode(ns.Name, TypeFile)
	in.Links = 1
	in.OpenPath = p
	entries[base] = in.ID
	ns.dev.record(EvCreate, actor, ns.Name, p, in.ID, 0, "")
	return in, nil
}

// CreateOpen opens p, creating it (empty) if it does not exist. Existing files
// are opened without truncation, matching O_CREATE|O_APPEND/O_WRONLY.
func (ns *Namespace) CreateOpen(p string, appendMode bool, actor string) (*Handle, error) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	p = clean(p)
	in, err := ns.lookupLocked(p)
	if err != nil {
		in, err = ns.createLocked(p, actor)
		if err != nil {
			return nil, err
		}
	} else if in.Type != TypeFile {
		return nil, &PathError{Op: "open", Path: p, Err: "is a directory"}
	}
	return ns.openLocked(in, appendMode, actor, p), nil
}

// Open opens an existing file.
func (ns *Namespace) Open(p string, appendMode bool, actor string) (*Handle, error) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	p = clean(p)
	in, err := ns.lookupLocked(p)
	if err != nil {
		return nil, err
	}
	if in.Type != TypeFile {
		return nil, &PathError{Op: "open", Path: p, Err: "is a directory"}
	}
	return ns.openLocked(in, appendMode, actor, p), nil
}

// OpenIno opens an inode in this namespace that may already be unlinked.
func (ns *Namespace) OpenIno(ino int, appendMode bool, actor, shownPath string) (*Handle, error) {
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	in, ok := ns.dev.inodes[ino]
	if !ok || in.NS != ns.Name {
		return nil, &PathError{Op: "open", Path: shownPath, Err: "no such file or directory"}
	}
	return ns.openLocked(in, appendMode, actor, shownPath), nil
}

func (ns *Namespace) openLocked(in *Inode, appendMode bool, actor, p string) *Handle {
	h := &Handle{
		ID:     ns.dev.nextHandle,
		Ino:    in.ID,
		NS:     ns.Name,
		Append: appendMode,
		Actor:  actor,
		Path:   p,
	}
	ns.dev.nextHandle++
	ns.dev.handles[h.ID] = h
	in.OpenCount++
	ns.dev.record(EvOpen, actor, ns.Name, p, in.ID, 0, "")
	return h
}

// Close releases a handle. When it was the last reference to an unlinked inode,
// the blocks are finally freed — this is the space a process restart reclaims.
func (ns *Namespace) Close(hid int) error {
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	h, ok := ns.dev.handles[hid]
	if !ok {
		return &PathError{Op: "close", Path: "", Err: "bad handle"}
	}
	delete(ns.dev.handles, hid)
	in := ns.dev.inodes[h.Ino]
	in.OpenCount--
	ns.dev.record(EvClose, h.Actor, ns.Name, h.Path, in.ID, 0, "")
	if in.OpenCount == 0 && in.Links == 0 {
		ns.dev.freeInode(in)
	}
	return nil
}

// Unlink removes the directory entry. Allocated blocks survive while handles
// remain open (the classic logrotate "deleted but still growing" case).
func (ns *Namespace) Unlink(p, actor string) error {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	return ns.unlinkLocked(clean(p), actor, "")
}

func (ns *Namespace) unlinkLocked(p, actor, detail string) error {
	dir, base := pathDirBase(p)
	entries, ok := ns.dirs[dir]
	if !ok {
		return &PathError{Op: "unlink", Path: p, Err: "no such file or directory"}
	}
	ino, ok := entries[base]
	if !ok {
		return &PathError{Op: "unlink", Path: p, Err: "no such file or directory"}
	}
	delete(entries, base)
	in := ns.dev.inodes[ino]
	in.Links--
	ns.dev.record(EvUnlink, actor, ns.Name, p, ino, in.AllocatedBytes(), detail)
	if in.Links == 0 && in.OpenCount == 0 {
		ns.dev.freeInode(in)
	}
	return nil
}

// Rename moves a directory entry, replacing an existing destination file the
// way rename(2) does (destination is unlinked first).
func (ns *Namespace) Rename(oldp, newp, actor string) error {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	oldp, newp = clean(oldp), clean(newp)
	od, ob := pathDirBase(oldp)
	nd, nb := pathDirBase(newp)
	oEntries, ok := ns.dirs[od]
	if !ok {
		return &PathError{Op: "rename", Path: oldp, Err: "no such file or directory"}
	}
	ino, ok := oEntries[ob]
	if !ok {
		return &PathError{Op: "rename", Path: oldp, Err: "no such file or directory"}
	}
	nEntries, ok := ns.dirs[nd]
	if !ok {
		return &PathError{Op: "rename", Path: newp, Err: "no such file or directory"}
	}
	if dst, exists := nEntries[nb]; exists {
		din := ns.dev.inodes[dst]
		delete(nEntries, nb)
		din.Links--
		ns.dev.record(EvUnlink, actor, ns.Name, newp, dst, din.AllocatedBytes(), "rename-replace")
		if din.Links == 0 && din.OpenCount == 0 {
			ns.dev.freeInode(din)
		}
	}
	delete(oEntries, ob)
	nEntries[nb] = ino
	ns.dev.record(EvRename, actor, ns.Name, oldp+" -> "+newp, ino, 0, "")
	return nil
}

// CopyFile copies src to dst as cp(1) would: it reads logical bytes, so holes
// in a sparse source are materialized as real zero blocks at the destination.
// An existing destination is replaced.
func (ns *Namespace) CopyFile(srcp, dstp, actor string) (int64, error) {
	ns.mu.Lock()
	defer ns.mu.Unlock()
	ns.dev.mu.Lock()
	defer ns.dev.mu.Unlock()
	srcp, dstp = clean(srcp), clean(dstp)
	src, err := ns.lookupLocked(srcp)
	if err != nil {
		return 0, err
	}
	if _, err := ns.lookupLocked(dstp); err == nil {
		if err := ns.unlinkLocked(dstp, actor, "copy-replace"); err != nil {
			return 0, err
		}
	}
	dst, err := ns.createLocked(dstp, actor)
	if err != nil {
		return 0, err
	}
	var copied int64
	buf := make([]byte, BlockSize)
	for off := int64(0); off < src.Size; off += BlockSize {
		for i := range buf {
			buf[i] = 0
		}
		n := int(BlockSize)
		if src.Size-off < BlockSize {
			n = int(src.Size - off)
		}
		blk := off / BlockSize
		if data, ok := src.Blocks[blk]; ok {
			copy(buf, data)
		}
		if err := ns.writeLocked(dst, off, buf[:n]); err != nil {
			return copied, err
		}
		copied += int64(n)
	}
	ns.dev.record(EvCopy, actor, ns.Name, srcp+" -> "+dstp, dst.ID, copied, "")
	return copied, nil
}

// WalkEntry describes one linked regular file under a directory prefix.
type WalkEntry struct {
	Path          string
	NS            string
	Ino           int
	Size          int64
	Allocated     int64
	AllocatedBlks int64
}

// Walk lists every linked regular file whose path starts with prefix.
func (ns *Namespace) Walk(prefix string) []WalkEntry {
	ns.mu.RLock()
	defer ns.mu.RUnlock()
	ns.dev.mu.RLock()
	defer ns.dev.mu.RUnlock()
	pref := strings.TrimPrefix(clean(prefix), "/")
	var out []WalkEntry
	dirs := make([]string, 0, len(ns.dirs))
	for d := range ns.dirs {
		if pref == "" || d == pref || strings.HasPrefix(d, pref+"/") {
			dirs = append(dirs, d)
		}
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		names := make([]string, 0, len(ns.dirs[d]))
		for n := range ns.dirs[d] {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			ino := ns.dirs[d][n]
			in := ns.dev.inodes[ino]
			if in == nil || in.Type != TypeFile {
				continue
			}
			p := "/" + n
			if d != "" {
				p = "/" + d + "/" + n
			}
			out = append(out, WalkEntry{
				Path: p, NS: ns.Name, Ino: ino, Size: in.Size,
				Allocated:     in.AllocatedBytes(),
				AllocatedBlks: in.AllocatedBlocks(),
			})
		}
	}
	return out
}

// DirViewUsed sums allocated bytes of every linked regular file under prefix —
// what "du" walking this namespace's tree can see. Orphans and other namespaces
// are invisible to it.
func (ns *Namespace) DirViewUsed(prefix string) int64 {
	var sum int64
	for _, e := range ns.Walk(prefix) {
		sum += e.Allocated
	}
	return sum
}

// PathError is a minimal stand-in for fs.PathError.
type PathError struct {
	Op   string
	Path string
	Err  string
}

func (e *PathError) Error() string { return e.Op + " " + e.Path + ": " + e.Err }
