package fs

import (
	"fmt"
	"testing"
)

func clock() int64 { return 1000 }

func mk(t *testing.T) *FS {
	t.Helper()
	f := New(clock, 1<<40)
	if _, err := f.MkdirP("/var/log/app"); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestUnlinkOpenKeepsSpace(t *testing.T) {
	f := mk(t)
	w := &Handle{Pid: 1, Pname: "w", Append: true}
	h, err := f.Create("/var/log/app/a.log", w)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Append(h, 1<<20); err != nil {
		t.Fatal(err)
	}
	base := f.Used()
	if err := f.Unlink("/var/log/app/a.log"); err != nil {
		t.Fatal(err)
	}
	if got := f.Used(); got != base {
		t.Fatalf("unlink of open file freed space: used %d, want %d", got, base)
	}
	// Still growing.
	if _, err := f.Append(h, 1<<20); err != nil {
		t.Fatal(err)
	}
	if f.Used() <= base {
		t.Fatalf("open unlinked file did not grow: %d <= %d", f.Used(), base)
	}
	// Deleted-but-open must be reported.
	df := f.DF()
	if len(df.Deleted) != 1 || df.Deleted[0].Alloc != 2<<20 {
		t.Fatalf("deleted list wrong: %+v", df.Deleted)
	}
	// Close frees the file's blocks; directory metadata legitimately remains,
	// including the root directory block (not returned by List, which walks
	// children only).
	dirBytes := int64(PageSize) // root
	for _, e := range f.List() {
		if e.Dir {
			dirBytes += e.Alloc
		}
	}
	f.Close(h)
	if got := f.Used(); got != dirBytes {
		t.Fatalf("close left %d bytes, directory metadata is %d", got, dirBytes)
	}
	if len(f.DF().Deleted) != 0 {
		t.Fatalf("deleted list not empty after close")
	}
}

func TestTruncateFreesImmediately(t *testing.T) {
	f := mk(t)
	w := &Handle{Pid: 1}
	h, _ := f.Create("/var/log/app/a.log", w)
	f.Append(h, 1<<20)
	base := f.Used()
	freed, err := f.TruncatePath("/var/log/app/a.log", 0)
	if err != nil {
		t.Fatal(err)
	}
	if freed != 1<<20 {
		t.Fatalf("truncate freed %d, want %d", freed, 1<<20)
	}
	if f.Used() != base-(1<<20) {
		t.Fatalf("used %d, want %d", f.Used(), base-(1<<20))
	}
}

func TestSparseHole(t *testing.T) {
	f := mk(t)
	w := &Handle{Pid: 1, Append: false}
	h, _ := f.Create("/var/log/app/s.log", w)
	// Write at offset 0 and at 64 MiB: 64 MiB hole in the middle.
	f.WriteAt(h, 0, 4096)
	f.WriteAt(h, 64<<20, 4096)
	in, _ := f.StatPath("/var/log/app/s.log")
	if in.Size != 64<<20+4096 {
		t.Fatalf("size %d", in.Size)
	}
	if in.Alloc() != 8192 {
		t.Fatalf("alloc %d, want 8192 (sparse)", in.Alloc())
	}
	if in.Hole() != in.Size-8192 {
		t.Fatalf("hole %d", in.Hole())
	}
}

func TestTruncateThenStaleWriteHole(t *testing.T) {
	// The copytruncate bug: a non-APPEND writer caches its offset, the file is
	// truncated by someone else, then the writer writes at the old offset.
	f := mk(t)
	w := &Handle{Pid: 1, Append: false}
	h, _ := f.Create("/var/log/app/c.log", w)
	f.Append(h, 8<<20) // seeded 8 MiB
	f.Seek(h, 8<<20)
	// External copytruncate.
	f.TruncatePath("/var/log/app/c.log", 0)
	// Writer writes at its cached 8 MiB offset.
	f.WriteAt(h, 8<<20, 4096)
	in, _ := f.StatPath("/var/log/app/c.log")
	if in.Alloc() != 4096 {
		t.Fatalf("alloc %d, want 4096 (hole remains)", in.Alloc())
	}
	if in.Size != 8<<20+4096 {
		t.Fatalf("size %d", in.Size)
	}
}

func TestAppendAfterTruncateNoHole(t *testing.T) {
	// O_APPEND writer under copytruncate: no hole, no loss of structure.
	f := mk(t)
	w := &Handle{Pid: 1, Append: true}
	h, _ := f.Create("/var/log/app/a.log", w)
	f.Append(h, 8<<20)
	f.TruncatePath("/var/log/app/a.log", 0)
	f.Append(h, 4096)
	in, _ := f.StatPath("/var/log/app/a.log")
	if in.Size != 4096 || in.Alloc() != 4096 {
		t.Fatalf("append-after-truncate size=%d alloc=%d, want 4096/4096", in.Size, in.Alloc())
	}
}

func TestDirectoryAllocation(t *testing.T) {
	f := New(clock, 1<<40)
	base := f.Used()
	if _, err := f.MkdirP("/a/b/c"); err != nil {
		t.Fatal(err)
	}
	if f.Used() <= base {
		t.Fatalf("directories allocated nothing")
	}
	// Many files grow directory blocks.
	before := f.Used()
	for i := 0; i < 200; i++ {
		h := &Handle{Pid: i}
		f.Create(fmt.Sprintf("/a/b/c/f%03d", i), h)
		f.Close(h.ID)
	}
	if f.Used() <= before {
		t.Fatalf("directory did not grow")
	}
}

func TestCapacityEnforced(t *testing.T) {
	f := New(clock, 1<<20) // 1 MiB
	f.MkdirP("/x")
	h := &Handle{Pid: 1}
	hd, _ := f.Create("/x/big", h)
	if _, err := f.Append(hd, 2<<20); err == nil {
		t.Fatalf("expected ENOSPC")
	}
}

func TestRenameKeepsHandleOnOldInode(t *testing.T) {
	f := mk(t)
	w := &Handle{Pid: 1, Append: true}
	h, _ := f.Create("/var/log/app/r.log", w)
	f.Append(h, 1<<20)
	if err := f.Rename("/var/log/app/r.log", "/var/log/app/r.log.1"); err != nil {
		t.Fatal(err)
	}
	// The handle still points at the old inode, now named r.log.1.
	f.Append(h, 1<<20)
	old, _ := f.StatPath("/var/log/app/r.log.1")
	if old.Size != 2<<20 {
		t.Fatalf("old inode size %d, want 2 MiB (writer still appending)", old.Size)
	}
	// New file at original path.
	h2 := &Handle{Pid: 2}
	f.Create("/var/log/app/r.log", h2)
	nw, _ := f.StatPath("/var/log/app/r.log")
	if nw.Size != 0 {
		t.Fatalf("recreated file should be empty, is %d", nw.Size)
	}
}
