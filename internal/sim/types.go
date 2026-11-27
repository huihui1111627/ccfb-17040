// Package sim builds simulated hosts: a shared block device, mount namespaces
// (host + containers), processes that keep log handles open, and log rotators
// with a mix of correct and deliberately broken configurations.
package sim

import (
	"time"

	"disklab/internal/vfs"
)

// LogStyle is how a process writes its log.
type LogStyle string

const (
	// StyleAppendSIGHUP: O_APPEND, handles SIGHUP by reopening. Healthy with a
	// create+rename+SIGHUP rotator.
	StyleAppendSIGHUP LogStyle = "append_sighup"
	// StyleAppendNoSignal: O_APPEND but ignores every signal. Rename rotation
	// leaves it writing an orphan forever.
	StyleAppendNoSignal LogStyle = "append_nosignal"
	// StyleFixedOffset: plain O_WRONLY without O_APPEND. copytruncate produces
	// a sparse hole and lost bytes on the next write.
	StyleFixedOffset LogStyle = "fixed_offset"
	// StyleSelfRotate: process rotates its own log (rename + reopen). An
	// external rotator fighting it causes double rotation / orphan churn.
	StyleSelfRotate LogStyle = "self_rotate"
	// StyleSilentAppend: healthy O_APPEND process that never rotates; only
	// present so growth-forecast and benign big-file paths have something to see.
	StyleSilentAppend LogStyle = "silent_append"
	// StyleContainerHidden: lives in a container namespace; its files consume
	// device blocks but never appear in the host directory tree.
	StyleContainerHidden LogStyle = "container_hidden"
)

// RotateMethod is the external rotator's strategy.
type RotateMethod string

const (
	RotateNone      RotateMethod = ""             // process self-rotates or never rotates
	RotateRename    RotateMethod = "rename"       // mv + optional SIGHUP
	RotateCopyTrunc RotateMethod = "copytruncate" // cp then : > file
)

// IssueTag is the ground-truth label planted on a scenario element.
type IssueTag string

const (
	TagOrphanNoReopen   IssueTag = "orphan_no_reopen"   // deleted-but-open, no signal support
	TagOrphanSignaled   IssueTag = "orphan_signaled_ok" // deleted-but-open transient, reopens correctly
	TagCopyTruncateHole IssueTag = "copytruncate_hole"  // sparse hole after truncate
	TagCopyTruncateLoss IssueTag = "copytruncate_loss"  // bytes raced during cp/truncate
	TagRotateFight      IssueTag = "rotate_fight"       // self vs external rotator conflict
	TagContainerHidden  IssueTag = "container_hidden"   // host tree cannot see the file
	TagHealthyReopen    IssueTag = "healthy_reopen"     // correctly handled rename+SIGHUP
	TagBenignBigFile    IssueTag = "benign_big_file"    // just a big file, no problem
	TagBenignNoRotation IssueTag = "benign_no_rotation" // growing log, not yet a problem
)

// ProcessSpec declares one process.
type ProcessSpec struct {
	Name      string
	Namespace string // "host" or a container id
	LogPath   string // inside its namespace
	Style     LogStyle
	WriteRate int64      // bytes per tick (block-rounded actual writes)
	Tags      []IssueTag // planted ground truth
	// RotateEvery / RotateSize control self-rotation (StyleSelfRotate).
	RotateEvery int
	RotateSize  int64
}

// RotatorSpec declares one external log-rotation program.
type RotatorSpec struct {
	Name       string
	Namespace  string
	TargetPath string
	Method     RotateMethod
	SendSIGHUP bool
	TargetPID  int // process to signal; 0 = none configured
	// Interval in ticks; rotation also fires once the file exceeds RotateSize.
	Interval   int
	RotateSize int64
	Tags       []IssueTag
}

// Spec is one simulated host.
type Spec struct {
	HostName  string
	Capacity  int64
	Ticks     int
	Processes []ProcessSpec
	Rotators  []RotatorSpec
	// StaticBigFiles are plain large files (database, core dump) — distractors.
	StaticBigFiles []BigFileSpec
}

// BigFileSpec is a non-log file that simply consumes space.
type BigFileSpec struct {
	Namespace string
	Path      string
	Size      int64
	Tag       IssueTag
}

// Process is the runtime state of one simulated process.
type Process struct {
	PID         int
	Spec        ProcessSpec
	ns          *vfs.Namespace
	handle      *vfs.Handle
	logIno      int
	alive       bool
	supportsHUP bool
	// Counters for evidence and validation.
	BytesWritten    int64
	BytesLost       int64 // bytes that never made it into the current linked file
	SignalsReceived int
	Reopens         int
	SelfRotations   int
	lastWriteAt     time.Time
}

// Rotator is the runtime state of one rotation program.
type Rotator struct {
	Spec    RotatorSpec
	ns      *vfs.Namespace
	Runs    int
	LastRun int
}

// Sample is one point in the per-tick growth history.
type Sample struct {
	Tick            int   `json:"tick"`
	DeviceUsed      int64 `json:"device_used"`
	HostView        int64 `json:"host_dir_view"`
	OrphanBytes     int64 `json:"orphan_bytes"`
	ContainerHidden int64 `json:"container_hidden"`
}
