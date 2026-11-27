// Package vfs is a small in-memory file system that reproduces the disk-accounting
// semantics of a POSIX-ish file system well enough to reason about deleted-but-open
// files, sparse files and truncation.
//
// Semantics implemented:
//   - Space is accounted in fixed-size blocks (default 4 KiB). A 1-byte file costs
//     one block; bytes beyond EOF in the last block are still allocated.
//   - Writes at offsets beyond EOF allocate blocks, leaving unallocated blocks in
//     between (sparse holes). Holes cost no blocks.
//   - unlink drops the directory entry but blocks stay allocated while any open
//     handle references the inode. The inode (and its blocks) is freed only when
//     the last handle closes.
//   - truncate shrinks or grows the file; shrinking frees fully-reclaimed blocks,
//     growing may allocate zero-filled blocks. punchHole frees whole blocks in a
//     range without changing logical size (fallocate(FALLOC_FL_PUNCH_HOLE)).
//   - Write fails with ENOSPC when the block device cannot satisfy every new block
//     the write needs (all-or-nothing, like a real write returning -ENOSPC).
package vfs

import (
	"errors"
	"time"
)

// BlockSize is the allocation unit, in bytes.
const BlockSize = 4096

// ErrENOSPC mirrors write(2) failing with errno ENOSPC.
var ErrENOSPC = errors.New("no space left on device")

// EventKind enumerates the file-system events recorded for evidence.
type EventKind string

const (
	EvCreate     EventKind = "create"
	EvWrite      EventKind = "write"
	EvWriteFail  EventKind = "write_fail" // ENOSPC
	EvUnlink     EventKind = "unlink"
	EvRename     EventKind = "rename"
	EvTruncate   EventKind = "truncate"
	EvPunchHole  EventKind = "punch_hole"
	EvOpen       EventKind = "open"
	EvClose      EventKind = "close"
	EvCopy       EventKind = "copy"   // rotation copy phase (cp)
	EvSignal     EventKind = "signal" // SIGHUP / copytruncate notification
	EvReopen     EventKind = "reopen" // process reopened its log
	EvRotateSelf EventKind = "rotate_self"
)

// Event is one recorded file-system event. Actor identifies who did it
// ("proc:<pid>", "rotator:<name>", "reclaim", ...).
type Event struct {
	Seq    int       `json:"seq"`
	Time   time.Time `json:"time"`
	Tick   int       `json:"tick"`
	Kind   EventKind `json:"kind"`
	Actor  string    `json:"actor"`
	Path   string    `json:"path"`
	Ino    int       `json:"ino"`
	Bytes  int64     `json:"bytes"`
	Detail string    `json:"detail,omitempty"`
}

// InodeType distinguishes regular files and directories.
type InodeType int

const (
	TypeFile InodeType = iota
	TypeDir
)

// Inode is one file-system object. Blocks are indexed by logical block number;
// a missing key means the block is a hole (never allocated or punched out).
type Inode struct {
	ID         int
	NS         string // owning namespace ("host" or a container id)
	Type       InodeType
	Mode       uint32
	Links      int              // hard-link count (directory entries)
	Size       int64            // logical size in bytes
	Blocks     map[int64][]byte // allocated blocks: logical block index -> data
	OpenCount  int              // number of open handles
	CreatedAt  time.Time
	ModifiedAt time.Time

	// OpenPath is the path used at open(2) time. After unlink the file has no
	// directory path, so this is how the UI shows "/var/log/app.log (deleted)".
	OpenPath string
}

// AllocatedBlocks is the number of blocks currently backed by storage.
func (in *Inode) AllocatedBlocks() int64 { return int64(len(in.Blocks)) }

// AllocatedBytes is storage actually consumed by this inode.
func (in *Inode) AllocatedBytes() int64 { return int64(len(in.Blocks)) * BlockSize }

// HasHole reports whether the logical size spans unallocated blocks.
func (in *Inode) HasHole() bool {
	if in.Size <= 0 {
		return false
	}
	last := (in.Size - 1) / BlockSize
	for b := int64(0); b <= last; b++ {
		if _, ok := in.Blocks[b]; !ok {
			return true
		}
	}
	return false
}

// Handle is an open file description. Offset semantics mirror the kernel:
// O_APPEND ignores Offset and always writes at current EOF.
type Handle struct {
	ID     int
	Ino    int
	NS     string // namespace the path was opened in
	Offset int64
	Append bool
	Actor  string // who holds it (proc:<pid>)
	Path   string // path as seen at open time (may now be deleted)
}

// DirEntry is one entry in a directory.
type DirEntry struct {
	Name string
	Ino  int
}
