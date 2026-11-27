package vfs

import (
	"testing"
)

func TestBlockAllocationAndDirView(t *testing.T) {
	fs := NewFS(1 << 30)
	if err := fs.MkdirAll("/var/log", "test"); err != nil {
		t.Fatal(err)
	}
	h, err := fs.CreateOpen("/var/log/app.log", true, "test")
	if err != nil {
		t.Fatal(err)
	}
	// 1 byte must still cost a full block.
	if _, err := fs.Write(h.ID, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if got := fs.Used(); got != BlockSize {
		t.Fatalf("used=%d, want %d", got, BlockSize)
	}
	// Fill 3 more blocks.
	buf := make([]byte, BlockSize*3)
	if _, err := fs.Write(h.ID, buf); err != nil {
		t.Fatal(err)
	}
	if got := fs.Used(); got != 4*BlockSize {
		t.Fatalf("used=%d, want %d", got, 4*BlockSize)
	}
	if got := fs.DirViewUsed("/var"); got != 4*BlockSize {
		t.Fatalf("dir view=%d, want %d", got, 4*BlockSize)
	}
}

func TestUnlinkedOpenFileKeepsBlocks(t *testing.T) {
	fs := NewFS(1 << 20)
	_ = fs.MkdirAll("/log", "test")
	h, _ := fs.CreateOpen("/log/a.log", true, "proc:1")
	_, _ = fs.Write(h.ID, make([]byte, BlockSize*3))
	if err := fs.Unlink("/log/a.log", "rotator:r"); err != nil {
		t.Fatal(err)
	}
	// Directory tree is now empty, but blocks remain because the handle is open.
	if fs.DirViewUsed("/") != 0 {
		t.Fatalf("dir view should be 0 after unlink")
	}
	if fs.Used() != 3*BlockSize {
		t.Fatalf("used=%d, blocks must survive unlink while open", fs.Used())
	}
	// The orphan keeps growing.
	_, _ = fs.Write(h.ID, make([]byte, BlockSize))
	if fs.Used() != 4*BlockSize {
		t.Fatalf("orphan growth not accounted: used=%d", fs.Used())
	}
	// Closing the last handle finally frees everything (what a restart does).
	_ = fs.Close(h.ID)
	if fs.Used() != 0 {
		t.Fatalf("used=%d, should be 0 after last close", fs.Used())
	}
}

func TestSparseHolesAndPunch(t *testing.T) {
	fs := NewFS(1 << 30)
	_ = fs.MkdirAll("/s", "test")
	h, _ := fs.CreateOpen("/s/f", false, "test")
	// Write at block 0, then jump 10 blocks ahead: 10 hole blocks in between.
	_, _ = fs.Write(h.ID, []byte("hello"))
	if err := fs.TruncatePath("/s/f", BlockSize*12, "test"); err != nil {
		t.Fatal(err)
	}
	in, _ := fs.Lookup("/s/f")
	if in.AllocatedBlocks() != 12 {
		t.Fatalf("truncate-grow allocates full blocks: got %d", in.AllocatedBlocks())
	}
	// Punch blocks 2..10: logical size unchanged, 9 blocks freed.
	freed, err := fs.PunchHoleIno(in.ID, BlockSize*2, BlockSize*9, "test")
	if err != nil {
		t.Fatal(err)
	}
	if freed != 9*BlockSize || !in.HasHole() {
		t.Fatalf("punch freed=%d hole=%v", freed, in.HasHole())
	}
	if fs.Used() != 3*BlockSize {
		t.Fatalf("used=%d after punch", fs.Used())
	}
	// Copying materializes holes as real allocated blocks (cp semantics).
	if _, err := fs.CopyFile("/s/f", "/s/f.copy", "test"); err != nil {
		t.Fatal(err)
	}
	cp, _ := fs.Lookup("/s/f.copy")
	if cp.AllocatedBlocks() != 12 {
		t.Fatalf("cp must fill holes, got %d blocks", cp.AllocatedBlocks())
	}
}

func TestTruncateShrinkFreesBlocks(t *testing.T) {
	fs := NewFS(1 << 30)
	_ = fs.MkdirAll("/s", "test")
	h, _ := fs.CreateOpen("/s/f", true, "proc:9")
	_, _ = fs.Write(h.ID, make([]byte, BlockSize*10))
	in, _ := fs.Lookup("/s/f")
	// Reclaim the orphan-style file: truncate to zero frees all but keeps the fd.
	if err := fs.TruncateIno(in.ID, 0, "reclaim"); err != nil {
		t.Fatal(err)
	}
	if fs.Used() != 0 {
		t.Fatalf("truncate to 0 must free all blocks, used=%d", fs.Used())
	}
	// Handle remains valid and the process can keep appending.
	if _, err := fs.Write(h.ID, []byte("after")); err != nil {
		t.Fatalf("write after truncate failed: %v", err)
	}
	if fs.Used() != BlockSize {
		t.Fatalf("used=%d after re-write", fs.Used())
	}
}

func TestFixedOffsetWriteAfterTruncateMakesHole(t *testing.T) {
	fs := NewFS(1 << 30)
	_ = fs.MkdirAll("/s", "test")
	h, _ := fs.CreateOpen("/s/f", false, "proc:5") // non-append, offset tracked
	_, _ = fs.Write(h.ID, make([]byte, BlockSize*8))
	// External copytruncate zeroes the file while the process keeps its offset.
	if err := fs.TruncatePath("/s/f", 0, "rotator"); err != nil {
		t.Fatal(err)
	}
	// Next write lands at the old offset -> 8 blocks of logical hole.
	_, _ = fs.Write(h.ID, []byte("late"))
	in, _ := fs.Lookup("/s/f")
	if !in.HasHole() || in.AllocatedBlocks() != 1 {
		t.Fatalf("expected 1 allocated block + hole, got %d blocks, hole=%v size=%d",
			in.AllocatedBlocks(), in.HasHole(), in.Size)
	}
	if in.Size != BlockSize*8+4 {
		t.Fatalf("size=%d", in.Size)
	}
}

func TestENOSPC(t *testing.T) {
	fs := NewFS(BlockSize * 3)
	_ = fs.MkdirAll("/s", "test")
	h, _ := fs.CreateOpen("/s/f", true, "test")
	if _, err := fs.Write(h.ID, make([]byte, BlockSize*2)); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Write(h.ID, make([]byte, BlockSize*2)); err != ErrENOSPC {
		t.Fatalf("want ENOSPC, got %v", err)
	}
	// Failed write must not mutate anything.
	if fs.Used() != 2*BlockSize {
		t.Fatalf("used=%d after failed write", fs.Used())
	}
}

func TestRenameReplaceAndEvents(t *testing.T) {
	fs := NewFS(1 << 20)
	_ = fs.MkdirAll("/s", "test")
	h1, _ := fs.CreateOpen("/s/cur", true, "proc:1")
	_, _ = fs.Write(h1.ID, make([]byte, BlockSize*2))
	_, _ = fs.CreateOpen("/s/old", true, "proc:2")
	if err := fs.Rename("/s/cur", "/s/old", "rotator"); err != nil {
		t.Fatal(err)
	}
	// old is unlinked (2 blocks freed entry-wise; cur's handle still holds its blocks).
	if _, err := fs.Lookup("/s/cur"); err == nil {
		t.Fatal("cur should be gone from namespace")
	}
	in, _ := fs.Lookup("/s/old")
	if in.AllocatedBlocks() != 2 {
		t.Fatalf("renamed inode keeps its blocks: %d", in.AllocatedBlocks())
	}
	var kinds []EventKind
	for _, e := range fs.AllEvents() {
		kinds = append(kinds, e.Kind)
	}
	want := map[EventKind]bool{EvRename: true, EvUnlink: true, EvCreate: true}
	for k := range want {
		found := false
		for _, got := range kinds {
			if got == k {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing event %s in %v", k, kinds)
		}
	}
}
