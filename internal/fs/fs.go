// Package fs simulates a POSIX-ish filesystem with the allocation semantics
// that matter for log-rotation disk leaks:
//
//   - a directory entry references an inode; the inode and its blocks live
//     until the link count AND the open-handle count both reach zero, so an
//     unlinked-but-open file keeps holding space;
//   - writes are sparse: only byte ranges actually written are allocated, so a
//     writer that keeps a stale offset after a truncate punches a hole
//     (apparent size >> allocated blocks);
//   - truncate drops allocation at or beyond the new size and allocates
//     nothing, exactly like truncate(2) on a hole-friendly filesystem;
//   - directories allocate one 4 KiB block per 128 bytes of entries;
//   - every mutation emits an event with the inode state afterwards, so an
//     analyzer can reconstruct what `ls`, `du` and `df` would report.
//
// The "plausible view" (Listing) is deliberately separable from the truth
// (DF): Listing returns what a directory walk sees; DF returns filesystem
// allocation including files no path can reach.
package fs

import (
	"errors"
	"sort"
	"sync"
)

const (
	PageSize      = 4096
	DirEntryBytes = 128
	MaxFileSize   = int64(1) << 40
)

var (
	ErrNotFound = errors.New("fs: no such file or directory")
	ErrNotDir   = errors.New("fs: not a directory")
	ErrIsDir    = errors.New("fs: is a directory")
	ErrNoSpace  = errors.New("fs: no space left on device")
	ErrClosed   = errors.New("fs: handle closed")
)

type InodeID uint64
type HandleID uint64

// Member is one directory entry a rotator acted on.
type Member struct {
	Name  string  `json:"name"`
	Inode InodeID `json:"inode"`
	Size  int64   `json:"size"`
	Alloc int64   `json:"alloc"`
	Mtime int64   `json:"mtime"`
}

// ext is an allocated byte range. Extents are kept sorted, disjoint, merged.
type ext struct{ off, end int64 }

// Inode is the metadata object.
type Inode struct {
	ID      InodeID `json:"id"`
	Dir     bool    `json:"dir"`
	Size    int64   `json:"size"`
	Links   uint32  `json:"links"`
	Open    int     `json:"open"`
	Mtime   int64   `json:"mtime"`
	Name    string  `json:"name"` // last linked name, for forensics
	extents []ext
	openers map[int]int // pid -> open handle count
}

// Alloc is the inode's allocated byte count.
func (i *Inode) Alloc() int64 {
	var n int64
	for _, e := range i.extents {
		n += e.end - e.off
	}
	return n
}

// Hole is apparent size not backed by allocation.
func (i *Inode) Hole() int64 {
	if h := i.Size - i.Alloc(); h > 0 {
		return h
	}
	return 0
}

// Held is what the inode still charges the filesystem.
func (i *Inode) Held() int64 {
	if i.Links == 0 && i.Open == 0 {
		return 0
	}
	return i.Alloc()
}

// Handle is an open file description. A handle pins an inode across unlink and
// recreation.
type Handle struct {
	ID     HandleID
	Inode  InodeID
	Pid    int
	Pname  string
	Role   string
	Path   string // path it was opened through
	Append bool   // O_APPEND: writes go to the kernel's EOF
	Off    int64  // process-side offset for non-O_APPEND writers
	Closed bool
	Opened int64
}

// FS is one machine's filesystem.
type FS struct {
	mu       sync.Mutex
	now      func() int64
	seq      InodeID
	hseq     HandleID
	inodes   map[InodeID]*Inode
	entries  map[InodeID]map[string]InodeID
	handles  map[HandleID]*Handle
	used     int64
	capacity int64
}

// New creates an empty filesystem with the given capacity in bytes.
func New(now func() int64, capacity int64) *FS {
	f := &FS{
		now: now, seq: 1, capacity: capacity,
		inodes: map[InodeID]*Inode{}, entries: map[InodeID]map[string]InodeID{},
		handles: map[HandleID]*Handle{},
	}
	root := f.newInode(true)
	root.Links = 2
	f.growDir(root.ID)
	return f
}

func (f *FS) Capacity() int64 { return f.capacity }

func (f *FS) newInode(dir bool) *Inode {
	id := f.seq
	f.seq++
	in := &Inode{ID: id, Dir: dir, Mtime: f.now(), openers: map[int]int{}}
	f.inodes[id] = in
	return in
}

// ---- paths ----

func split(p string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '/' {
			if start >= 0 {
				out = append(out, p[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	return out
}

func dirBase(p string) (base, dir string) {
	i := len(p) - 1
	for i >= 0 && p[i] != '/' {
		i--
	}
	if i < 0 {
		return p, "/"
	}
	base = p[i+1:]
	dir = p[:i]
	if dir == "" {
		dir = "/"
	}
	return base, dir
}

func (f *FS) resolve(path string) (InodeID, error) {
	cur := InodeID(1)
	for _, p := range split(path) {
		in := f.inodes[cur]
		if in == nil || !in.Dir {
			return 0, ErrNotDir
		}
		id, ok := f.entries[cur][p]
		if !ok {
			return 0, ErrNotFound
		}
		cur = id
	}
	return cur, nil
}

// Resolve maps a path to an inode ID.
func (f *FS) Resolve(path string) (InodeID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resolve(path)
}

// MkdirP creates every missing component and returns the directory inode.
func (f *FS) MkdirP(path string) (InodeID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cur := InodeID(1)
	for _, p := range split(path) {
		if f.entries[cur] == nil {
			f.entries[cur] = map[string]InodeID{}
		}
		id, ok := f.entries[cur][p]
		if !ok {
			child := f.newInode(true)
			child.Links = 2
			child.Name = p
			f.entries[cur][p] = child.ID
			f.growDir(cur)
			id = child.ID
		}
		cur = id
	}
	return cur, nil
}

type dirMeta struct{ pages int64 }

// growDir allocates a 4 KiB block if the entry table outgrew allocation.
func (f *FS) growDir(dir InodeID) {
	in := f.inodes[dir]
	if in == nil || !in.Dir {
		return
	}
	need := int64(len(f.entries[dir]) * DirEntryBytes)
	have := in.Alloc()
	for have < need {
		f.addExtent(in, have, have+PageSize)
		f.used += PageSize
		have += PageSize
	}
	in.Size = need
}

func (f *FS) addExtent(in *Inode, off, end int64) {
	if end <= off {
		return
	}
	in.extents = append(in.extents, ext{off, end})
	f.normalize(in)
}

// normalize sorts, merges touching/overlapping extents and drops empty ones.
func (f *FS) normalize(in *Inode) {
	if len(in.extents) < 2 {
		return
	}
	sort.Slice(in.extents, func(a, b int) bool { return in.extents[a].off < in.extents[b].off })
	out := in.extents[:1]
	for _, e := range in.extents[1:] {
		last := &out[len(out)-1]
		if e.off <= last.end {
			if e.end > last.end {
				last.end = e.end
			}
			continue
		}
		out = append(out, e)
	}
	in.extents = out
}

// ---- open / create / write ----

// Create makes a file (or opens the existing one) and returns a handle.
func (f *FS) Create(path string, h *Handle) (HandleID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	base, dpath := dirBase(path)
	dir, err := f.resolve(dpath)
	if err != nil {
		return 0, err
	}
	if f.entries[dir] == nil {
		f.entries[dir] = map[string]InodeID{}
	}
	id, ok := f.entries[dir][base]
	if ok {
		if f.inodes[id].Dir {
			return 0, ErrIsDir
		}
	} else {
		in := f.newInode(false)
		in.Links = 1
		in.Name = base
		f.entries[dir][base] = in.ID
		f.growDir(dir)
		id = in.ID
	}
	return f.openLocked(h, id, path), nil
}

// Open opens an existing file.
func (f *FS) Open(path string, h *Handle) (HandleID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, err := f.resolve(path)
	if err != nil {
		return 0, err
	}
	if f.inodes[id].Dir {
		return 0, ErrIsDir
	}
	return f.openLocked(h, id, path), nil
}

func (f *FS) openLocked(h *Handle, id InodeID, path string) HandleID {
	f.hseq++
	h.ID = f.hseq
	h.Inode = id
	h.Path = path
	h.Closed = false
	h.Opened = f.now()
	f.handles[h.ID] = h
	in := f.inodes[id]
	in.Open++
	in.openers[h.Pid]++
	return h.ID
}

func (f *FS) handleByID(h HandleID) (*Handle, error) {
	hh := f.handles[h]
	if hh == nil || hh.Closed {
		return nil, ErrClosed
	}
	return hh, nil
}

// Append writes at the kernel's EOF (O_APPEND). After a truncate the write
// lands at the new EOF: no hole. This is why copytruncate is safe only for
// pure O_APPEND writers.
func (f *FS) Append(h HandleID, n int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	hh, err := f.handleByID(h)
	if err != nil {
		return 0, err
	}
	in := f.inodes[hh.Inode]
	return f.writeLocked(in, hh, in.Size, n)
}

// WriteAt writes at an explicit offset (a writer with its own bookkeeping).
// After a foreign truncate this punches a sparse hole.
func (f *FS) WriteAt(h HandleID, off, n int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	hh, err := f.handleByID(h)
	if err != nil {
		return 0, err
	}
	hh.Off = off + n
	return f.writeLocked(f.inodes[hh.Inode], hh, off, n)
}

// Seek sets the handle's process-side offset.
func (f *FS) Seek(h HandleID, off int64) {
	f.mu.Lock()
	if hh := f.handles[h]; hh != nil {
		hh.Off = off
	}
	f.mu.Unlock()
}

func (f *FS) writeLocked(in *Inode, h *Handle, off, n int64) (int64, error) {
	if off < 0 || off+n > MaxFileSize {
		return 0, ErrNoSpace
	}
	// Cost of pages newly touched by this write (sparse accounting).
	newAlloc := int64(0)
	for start := off; start < off+n; {
		pgStart := start / PageSize * PageSize
		pgEnd := min(pgStart+PageSize, MaxFileSize)
		lo, hi := max(pgStart, off), min(pgEnd, off+n)
		if !f.allocatedIn(in, lo, hi) {
			newAlloc += hi - lo
		}
		start = pgEnd
	}
	if f.used+newAlloc > f.capacity {
		return 0, ErrNoSpace
	}
	before := in.Alloc()
	f.addExtent(in, off, off+n)
	in.Size = max(in.Size, off+n)
	in.Mtime = f.now()
	f.used += in.Alloc() - before
	if d := in.Alloc() - before; d > 0 {
	}
	if h != nil && h.Append {
		// O_APPEND keeps the kernel offset at EOF for seek accounting.
		h.Off = in.Size
	}
	return n, nil
}

// allocatedIn reports whether [lo,hi) is fully covered by an extent.
func (f *FS) allocatedIn(in *Inode, lo, hi int64) bool {
	i := sort.Search(len(in.extents), func(k int) bool { return in.extents[k].end > lo })
	return i < len(in.extents) && in.extents[i].off <= lo && in.extents[i].end >= hi
}

// TruncatePath truncates the file at path to size (0 for the log case).
func (f *FS) TruncatePath(path string, size int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, err := f.resolve(path)
	if err != nil {
		return 0, err
	}
	in := f.inodes[id]
	if in.Dir {
		return 0, ErrIsDir
	}
	return f.truncateLocked(in, size), nil
}

// TruncateHandle truncates the inode behind a handle (ftruncate).
func (f *FS) TruncateHandle(h HandleID, size int64) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	hh, err := f.handleByID(h)
	if err != nil {
		return 0, err
	}
	in := f.inodes[hh.Inode]
	return f.truncateLocked(in, size), nil
}

func (f *FS) truncateLocked(in *Inode, size int64) int64 {
	before := in.Alloc()
	var out []ext
	for _, e := range in.extents {
		if e.off >= size {
			continue
		}
		if e.end > size {
			e.end = size
		}
		out = append(out, e)
	}
	in.extents = out
	in.Size = size
	in.Mtime = f.now()
	after := in.Alloc()
	released := before - after
	f.used -= released
	return released
}

// TruncateInode truncates an inode reached via /proc/PID/fd/N (the standard
// space-recovery move). Returns bytes released.
func (f *FS) TruncateInode(id InodeID) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	in := f.inodes[id]
	if in == nil {
		return 0, ErrNotFound
	}
	return f.truncateLocked(in, 0), nil
}

// Close drops a handle, freeing the inode if it was already unlinked.
func (f *FS) Close(h HandleID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	hh := f.handles[h]
	if hh == nil || hh.Closed {
		return
	}
	hh.Closed = true
	delete(f.handles, h)
	in := f.inodes[hh.Inode]
	if in == nil {
		return
	}
	in.Open--
	in.openers[hh.Pid]--
	if in.openers[hh.Pid] <= 0 {
		delete(in.openers, hh.Pid)
	}
	if in.Open <= 0 && in.Links == 0 {
		held := in.Alloc()
		f.used -= held
		delete(f.inodes, in.ID)
	}
}

// Unlink removes a directory entry. An open inode survives with Links==0 and
// keeps charging space (and growing) with no path to it.
func (f *FS) Unlink(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	base, dpath := dirBase(path)
	dir, err := f.resolve(dpath)
	if err != nil {
		return err
	}
	id, ok := f.entries[dir][base]
	if !ok {
		return ErrNotFound
	}
	in := f.inodes[id]
	if in.Dir {
		return ErrIsDir
	}
	delete(f.entries[dir], base)
	in.Links--
	in.Name = base
	f.growDir(dir)
	if in.Links == 0 && in.Open == 0 {
		held := in.Alloc()
		f.used -= held
		delete(f.inodes, id)
	}
	return nil
}

// Rename moves a path. A writer holding the old inode keeps writing there.
func (f *FS) Rename(oldp, newp string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	obase, odirp := dirBase(oldp)
	nbase, ndirp := dirBase(newp)
	odir, err := f.resolve(odirp)
	if err != nil {
		return err
	}
	ndir, err := f.resolve(ndirp)
	if err != nil {
		return err
	}
	id, ok := f.entries[odir][obase]
	if !ok {
		return ErrNotFound
	}
	if f.entries[ndir] == nil {
		f.entries[ndir] = map[string]InodeID{}
	}
	if old, exist := f.entries[ndir][nbase]; exist {
		oin := f.inodes[old]
		oin.Links--
		if oin.Links == 0 && oin.Open == 0 {
			held := oin.Alloc()
			f.used -= held
			delete(f.inodes, old)
		}
	}
	delete(f.entries[odir], obase)
	f.entries[ndir][nbase] = id
	in := f.inodes[id]
	in.Name = nbase
	f.growDir(odir)
	f.growDir(ndir)
	return nil
}

// Clone copies an inode's allocation into a new file (the "copy" phase of
// copytruncate). Returns the new inode.
func (f *FS) Clone(src InodeID, dstPath string) (InodeID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	srcIn := f.inodes[src]
	if srcIn == nil {
		return 0, ErrNotFound
	}
	base, dpath := dirBase(dstPath)
	dir, err := f.resolve(dpath)
	if err != nil {
		return 0, err
	}
	if f.entries[dir] == nil {
		f.entries[dir] = map[string]InodeID{}
	}
	var dst *Inode
	if id, ok := f.entries[dir][base]; ok {
		dst = f.inodes[id]
		held := dst.Alloc()
		f.used -= held
		dst.extents = nil
		dst.Links = 1
	} else {
		dst = f.newInode(false)
		dst.Links = 1
		dst.Name = base
		f.entries[dir][base] = dst.ID
		f.growDir(dir)
	}
	srcAddr := srcIn
	dst.extents = append([]ext(nil), srcAddr.extents...)
	dst.Size = srcAddr.Size
	dst.Mtime = f.now()
	f.used += dst.Alloc()
	return dst.ID, nil
}

// GrowSparse grows apparent size without allocating (a sparse file).
func (f *FS) GrowSparse(path string, size int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, err := f.resolve(path)
	if err != nil {
		return err
	}
	in := f.inodes[id]
	in.Size = max(in.Size, size)
	return nil
}

// WriteBytes writes n bytes at offset off to an inode directly, bypassing a
// handle (used for filling distractor files without a fake process).
func (f *FS) WriteBytesToPath(path string, off, n int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, err := f.resolve(path)
	if err != nil {
		return err
	}
	f.writeLocked(f.inodes[id], nil, off, n)
	return nil
}

// ---- queries ----

// StatPath stats a path.
func (f *FS) StatPath(path string) (Inode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, err := f.resolve(path)
	if err != nil {
		return Inode{}, err
	}
	return *f.inodes[id], nil
}

// StatHandle stats the inode behind a handle.
func (f *FS) StatHandle(h HandleID) (Inode, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	hh := f.handles[h]
	if hh == nil || hh.Closed {
		return Inode{}, false
	}
	in := f.inodes[hh.Inode]
	if in == nil {
		return Inode{}, false
	}
	return *in, true
}

// InodeByID returns a snapshot.
func (f *FS) InodeByID(id InodeID) (Inode, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	in := f.inodes[id]
	if in == nil {
		return Inode{}, false
	}
	return *in, true
}

// FirstAlloc is the offset of the first allocated byte (a hole at the front
// means a writer kept a stale offset across a truncate).
func (i *Inode) FirstAlloc() int64 {
	if len(i.extents) == 0 {
		return 0
	}
	return i.extents[0].off
}

// HandlesOfPath lists handles open on the inode at path.
func (f *FS) HandlesOfPath(path string) []Handle {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, err := f.resolve(path)
	if err != nil {
		return nil
	}
	var out []Handle
	for _, h := range f.handles {
		if h.Inode == id && !h.Closed {
			out = append(out, *h)
		}
	}
	return out
}

// OpenHandleByPID lists a pid's open handles.
func (f *FS) OpenHandleByPID(pid int) []Handle {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Handle
	for _, h := range f.handles {
		if h.Pid == pid && !h.Closed {
			out = append(out, *h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// AllHandles lists every open handle.
func (f *FS) AllHandles() []Handle {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Handle, 0, len(f.handles))
	for _, h := range f.handles {
		if !h.Closed {
			out = append(out, *h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Entry is one row of a directory walk.
type Entry struct {
	Path  string  `json:"path"`
	Inode InodeID `json:"inode"`
	Size  int64   `json:"size"`
	Alloc int64   `json:"alloc"`
	Dir   bool    `json:"dir"`
	Mtime int64   `json:"mtime"`
	Links uint32  `json:"links"`
}

// Child is one direct directory entry.
type Child struct {
	Name  string  `json:"name"`
	Inode InodeID `json:"inode"`
	Size  int64   `json:"size"`
	Alloc int64   `json:"alloc"`
	Dir   bool    `json:"dir"`
	Mtime int64   `json:"mtime"`
	Links uint32  `json:"links"`
}

// ReadDir lists a directory's direct children.
func (f *FS) ReadDir(path string) ([]Child, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, err := f.resolve(path)
	if err != nil {
		return nil, err
	}
	in := f.inodes[id]
	if !in.Dir {
		return nil, ErrNotDir
	}
	names := make([]string, 0, len(f.entries[id]))
	for n := range f.entries[id] {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Child, 0, len(names))
	for _, n := range names {
		cid := f.entries[id][n]
		ci := f.inodes[cid]
		out = append(out, Child{Name: n, Inode: cid, Size: ci.Size, Alloc: ci.Alloc(), Dir: ci.Dir, Mtime: ci.Mtime, Links: ci.Links})
	}
	return out, nil
}

// ReadDirInode lists direct children by directory inode.
func (f *FS) ReadDirInode(id InodeID) []Child {
	f.mu.Lock()
	defer f.mu.Unlock()
	in := f.inodes[id]
	if in == nil || !in.Dir {
		return nil
	}
	names := make([]string, 0, len(f.entries[id]))
	for n := range f.entries[id] {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Child, 0, len(names))
	for _, n := range names {
		cid := f.entries[id][n]
		ci := f.inodes[cid]
		out = append(out, Child{Name: n, Inode: cid, Size: ci.Size, Alloc: ci.Alloc(), Dir: ci.Dir, Mtime: ci.Mtime, Links: ci.Links})
	}
	return out
}

// List returns every reachable entry under /.
func (f *FS) List() []Entry {
	return f.ListUnder(nil)
}

// ListUnder walks the given roots (all of / when roots is empty).
func (f *FS) ListUnder(roots []string) []Entry {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Entry
	if len(roots) == 0 {
		f.walk(1, "", &out)
		return out
	}
	for _, r := range roots {
		id, err := f.resolve(r)
		if err != nil || !f.inodes[id].Dir {
			continue
		}
		f.walk(id, r, &out)
	}
	return out
}

func (f *FS) walk(dir InodeID, prefix string, out *[]Entry) {
	names := make([]string, 0, len(f.entries[dir]))
	for n := range f.entries[dir] {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		id := f.entries[dir][n]
		in := f.inodes[id]
		p := prefix + "/" + n
		if prefix == "" {
			p = "/" + n
		}
		*out = append(*out, Entry{Path: p, Inode: in.ID, Size: in.Size, Alloc: in.Alloc(), Dir: in.Dir, Mtime: in.Mtime, Links: in.Links})
		if in.Dir {
			f.walk(in.ID, p, out)
		}
	}
}

// DeletedOpen is an unlinked inode still pinned by open handles.
type DeletedOpen struct {
	Inode InodeID `json:"inode"`
	Name  string  `json:"name"`
	Size  int64   `json:"size"`
	Alloc int64   `json:"alloc"`
	Hole  int64   `json:"hole"`
	Pids  []int   `json:"pids"`
}

// DF is filesystem truth.
type DF struct {
	Capacity   int64         `json:"capacity"`
	Used       int64         `json:"used"`
	Free       int64         `json:"free"`
	Deleted    []DeletedOpen `json:"deleted"`
	DeletedSum int64         `json:"deleted_sum"`
	Inodes     int           `json:"inodes"`
	Handles    int           `json:"handles"`
}

// DF computes allocation truth plus deleted-but-open inodes.
func (f *FS) DF() DF {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := DF{Capacity: f.capacity, Used: f.used, Free: f.capacity - f.used, Inodes: len(f.inodes), Handles: len(f.handles)}
	for _, in := range f.inodes {
		if in.Links > 0 || in.Open == 0 {
			continue
		}
		do := DeletedOpen{Inode: in.ID, Name: in.Name, Size: in.Size, Alloc: in.Alloc(), Hole: in.Hole()}
		for pid := range in.openers {
			do.Pids = append(do.Pids, pid)
		}
		sort.Ints(do.Pids)
		d.Deleted = append(d.Deleted, do)
		d.DeletedSum += do.Alloc
	}
	sort.Slice(d.Deleted, func(i, j int) bool { return d.Deleted[i].Alloc > d.Deleted[j].Alloc })
	return d
}

// Used is a fast allocation read.
func (f *FS) Used() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.used
}

// Hist returns events at or after since.

// Now returns the clock.
func (f *FS) Now() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now()
}

// EventCount returns total recorded events.
