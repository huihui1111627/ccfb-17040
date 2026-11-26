package sim

import (
	"fmt"
	"sort"
)

// Scenario is a named fleet plus a human-readable description of what is
// planted where. Scenarios are generated deterministically from a seed.
type Scenario struct {
	Name        string      `json:"name"`
	Title       string      `json:"title"`
	Summary     string      `json:"summary"`
	Fleet       FleetSpec   `json:"fleet"`
	GroundTruth GroundTruth `json:"ground_truth"`
}

// GroundTruth aggregates the planted defects.
type GroundTruth struct {
	Defects  []GTDefect `json:"defects"`
	Fillers  []GTFiller `json:"fillers"`
	Machines int        `json:"machines"`
	Procs    int        `json:"procs"`
	Rotators int        `json:"rotators"`
}

// GTDefect is one planted problem.
type GTDefect struct {
	ID          string   `json:"id"`
	Machine     string   `json:"machine"`
	Kind        string   `json:"kind"`
	Description string   `json:"description"`
	Pids        []int    `json:"pids,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	RotatorID   string   `json:"rotator_id,omitempty"`
	ExpectHole  bool     `json:"expect_hole,omitempty"`
	ExpectLoss  bool     `json:"expect_loss,omitempty"`
}

// GTFiller is a legitimate large file that must NOT be reported as a defect.
type GTFiller struct {
	Machine string `json:"machine"`
	Path    string `json:"path"`
	Alloc   int64  `json:"alloc"`
	Sparse  bool   `json:"sparse"`
}

// Defect kinds planted by scenarios.
const (
	KindNoReopen      = "rotate-no-reopen"   // deleted/renamed out from under an open fd
	KindCopyTruncHole = "copytruncate-hole"  // sparse hole from a stale offset
	KindCopyTruncLoss = "copytruncate-loss"  // bytes written during the copy window are destroyed
	KindDualRotate    = "dual-rotate"        // app self-rotates + external rotator races it
	KindDeleteOpen    = "delete-open-leak"   // log unlinked, writer never reopens
	KindIgnoreHUP     = "signal-but-ignored" // rotator signals, writer ignores it
	KindNoNotify      = "rotate-no-notify"   // rotator forgets to signal a writer that *would* reopen
)

const gib = int64(1) << 30

// BuildScenario generates the default fleet: hourly workload across ten hosts
// with a mix of correct and broken rotation configs plus heavy legitimate
// files.
func BuildScenario(seed int64) Scenario {
	const cap = 8 * gib
	s := Scenario{
		Name:    "midnight-rotation",
		Title:   "Midnight rotation fleet",
		Summary: "Ten hosts, dozens of log writers, a mix of correct and misconfigured rotation, plus legitimate large files that fill the disk.",
	}

	machines := []MachineSpec{
		// web-01: correct nginx rotation with SIGHUP; a copytruncate under a
		// non-append writer (hole bug); a legit 2 GiB InnoDB data file.
		{
			ID: "web-01", Hostname: "web-01.prod", Role: "web", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 1101, Name: "nginx", Kind: WAppendReopen, Path: "/var/log/nginx/access.log",
					Rate: Rate{BytesPerTick: 380_000, BurstEvery: 7, BurstBytes: 900_000}, RespondsHUP: true, ExtRotator: "web01-nginx-access"},
				{Pid: 1102, Name: "nginx", Kind: WAppendReopen, Path: "/var/log/nginx/error.log",
					Rate: Rate{BytesPerTick: 40_000}, RespondsHUP: true, ExtRotator: "web01-nginx-error"},
				{Pid: 1150, Name: "app-seeker", Kind: WSeeker, Path: "/var/log/app/app.log",
					Rate: Rate{BytesPerTick: 220_000}, ExtRotator: "web01-app-ct"},
			},
			Rotators: []ExtSpec{
				{ID: "web01-nginx-access", Name: "logrotate/nginx-access", Dir: "/var/log/nginx", Prefix: "access.log",
					Mode: "rename", Keep: 5, IntervalTicks: 45, Signal: true},
				{ID: "web01-nginx-error", Name: "logrotate/nginx-error", Dir: "/var/log/nginx", Prefix: "error.log",
					Mode: "rename", Keep: 5, IntervalTicks: 45, Signal: true},
				{ID: "web01-app-ct", Name: "logrotate/app-copytruncate", Dir: "/var/log/app", Prefix: "app.log",
					Mode: "copytruncate", Keep: 3, IntervalTicks: 38},
			},
			Distractors: []DistractorSpec{
				{Path: "/var/lib/mysql/ibdata1", Apparent: 2 * gib, Owner: "mysqld"},
			},
		},
		// db-01: mysqld reopens by path each write (immune); a copytruncate
		// on a seeker with a 2-tick copy window (hole + lost bytes); big
		// redo log and undo tablespace as legit usage.
		{
			ID: "db-01", Hostname: "db-01.prod", Role: "db", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 2101, Name: "mysqld", Kind: WWriteReopen, Path: "/var/log/mysql/slow.log",
					Rate: Rate{BytesPerTick: 90_000}},
				{Pid: 2110, Name: "java-batch", Kind: WSeeker, Path: "/opt/batch/logs/batch.log",
					Rate: Rate{BytesPerTick: 300_000, BurstEvery: 11, BurstBytes: 1_500_000}, ExtRotator: "db01-batch-ct"},
			},
			Rotators: []ExtSpec{
				{ID: "db01-batch-ct", Name: "logrotate/batch", Dir: "/opt/batch/logs", Prefix: "batch.log",
					Mode: "copytruncate", Keep: 4, IntervalTicks: 40, CopyWindowTicks: 2},
			},
			Distractors: []DistractorSpec{
				{Path: "/var/lib/mysql/ib_logfile0", Apparent: 3 * gib, Owner: "mysqld"},
				{Path: "/var/lib/mysql/undo_001", Apparent: 512 << 20, Owner: "mysqld"},
			},
		},
		// app-01: the delete-then-recreate leak (writer ignores HUP); plus an
		// app that self-rotates while an external rotator also targets it.
		{
			ID: "app-01", Hostname: "app-01.prod", Role: "app", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 3101, Name: "orders-svc", Kind: WNoReopen, Path: "/srv/orders/logs/orders.log",
					Rate: Rate{BytesPerTick: 260_000, BurstEvery: 13, BurstBytes: 2_000_000}, ExtRotator: "app01-orders-del"},
				{Pid: 3120, Name: "audit-svc", Kind: WInternalRotate, Path: "/srv/audit/logs/audit.log",
					Rate: Rate{BytesPerTick: 150_000}, InternalLimit: 6 << 20, InternalMode: "truncate", ExtRotator: "app01-audit-ext"},
			},
			Rotators: []ExtSpec{
				{ID: "app01-orders-del", Name: "logrotate/orders(delete)", Dir: "/srv/orders/logs", Prefix: "orders.log",
					Mode: "delete", IntervalTicks: 50, Signal: true},
				{ID: "app01-audit-ext", Name: "logrotate/audit", Dir: "/srv/audit/logs", Prefix: "audit.log",
					Mode: "rename", Keep: 10, IntervalTicks: 60, Signal: true},
			},
		},
		// app-02: fully correct reference host. It also has an
		// internally-rotating app that is fine because no rotator touches it,
		// and a reopens-per-write app. Included to test false positives.
		{
			ID: "app-02", Hostname: "app-02.prod", Role: "app", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 4101, Name: "checkout-svc", Kind: WAppendReopen, Path: "/srv/checkout/logs/app.log",
					Rate: Rate{BytesPerTick: 200_000}, RespondsHUP: true, ExtRotator: "app02-checkout-app"},
				{Pid: 4110, Name: "worker", Kind: WAppendReopen, Path: "/srv/checkout/logs/worker.log",
					Rate: Rate{BytesPerTick: 120_000}, RespondsHUP: true, ExtRotator: "app02-checkout-worker"},
				{Pid: 4120, Name: "metrics", Kind: WInternalRotate, Path: "/srv/checkout/logs/metrics.log",
					Rate: Rate{BytesPerTick: 60_000}, InternalLimit: 4 << 20, InternalMode: "rename-reopen"},
			},
			Rotators: []ExtSpec{
				{ID: "app02-checkout-app", Name: "logrotate/checkout-app", Dir: "/srv/checkout/logs", Prefix: "app.log",
					Mode: "rename", Keep: 7, IntervalTicks: 42, Signal: true},
				{ID: "app02-checkout-worker", Name: "logrotate/checkout-worker", Dir: "/srv/checkout/logs", Prefix: "worker.log",
					Mode: "rename", Keep: 7, IntervalTicks: 42, Signal: true},
			},
		},
		// cache-01: disk dominated by legit Redis persistence; redis log is
		// rotated by rename with a SIGHUP that redis ignores -> leak.
		{
			ID: "cache-01", Hostname: "cache-01.prod", Role: "cache", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 5101, Name: "redis", Kind: WAppend, Path: "/var/log/redis/redis.log",
					Rate: Rate{BytesPerTick: 70_000}, RespondsHUP: false, ExtRotator: "cache01-redis"},
			},
			Rotators: []ExtSpec{
				{ID: "cache01-redis", Name: "logrotate/redis", Dir: "/var/log/redis", Prefix: "redis.log",
					Mode: "rename", Keep: 3, IntervalTicks: 55, Signal: true},
			},
			Distractors: []DistractorSpec{
				{Path: "/var/lib/redis/dump.rdb", Apparent: 5 * gib, Owner: "redis"},
				{Path: "/var/lib/redis/appendonly.aof", Apparent: 1800 << 20, Allocated: 1200 << 20, Owner: "redis"},
			},
		},
		// batch-01: pure distractor host, a 6 GiB tarball; must not be flagged.
		{
			ID: "batch-01", Hostname: "batch-01.prod", Role: "batch", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 6101, Name: "cron", Kind: WAppendReopen, Path: "/var/log/cron.log",
					Rate: Rate{BytesPerTick: 20_000}, RespondsHUP: true, ExtRotator: "batch01-cron"},
			},
			Rotators: []ExtSpec{
				{ID: "batch01-cron", Name: "logrotate/cron", Dir: "/var/log", Prefix: "cron.log",
					Mode: "rename", Keep: 4, IntervalTicks: 48, Signal: true},
			},
			Distractors: []DistractorSpec{
				{Path: "/data/archive/2025-11.tar", Apparent: 6 * gib, Owner: "backup"},
			},
		},
		// edge-01: two writers that ignore rotation behind rename rotators
		// with Keep=1; plus a reopen-per-write helper that is safe.
		{
			ID: "edge-01", Hostname: "edge-01.prod", Role: "edge", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 7101, Name: "haproxy", Kind: WNoReopen, Path: "/var/log/haproxy/haproxy.log",
					Rate: Rate{BytesPerTick: 180_000}, ExtRotator: "edge01-haproxy"},
				{Pid: 7102, Name: "haproxy-capture", Kind: WNoReopen, Path: "/var/log/haproxy/capture.log",
					Rate: Rate{BytesPerTick: 40_000}, ExtRotator: "edge01-capture"},
				{Pid: 7150, Name: "klog-helper", Kind: WWriteReopen, Path: "/var/log/misc/helper.log",
					Rate: Rate{BytesPerTick: 30_000}},
			},
			Rotators: []ExtSpec{
				{ID: "edge01-haproxy", Name: "logrotate/haproxy", Dir: "/var/log/haproxy", Prefix: "haproxy.log",
					Mode: "rename", Keep: 1, IntervalTicks: 36, Signal: true},
				{ID: "edge01-capture", Name: "logrotate/haproxy-capture", Dir: "/var/log/haproxy", Prefix: "capture.log",
					Mode: "rename", Keep: 1, IntervalTicks: 36, Signal: true},
			},
		},
		// mon-01: copytruncate under an O_APPEND writer (safe, but the writer
		// ignores HUP -> no leak since append tracks the new EOF); a
		// copytruncate under a seeker with a 1-tick window (hole); plus a
		// huge sparse core dump to fool naive apparent-size accounting.
		{
			ID: "mon-01", Hostname: "mon-01.prod", Role: "mon", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 8101, Name: "prometheus", Kind: WAppend, Path: "/var/log/prom/prom.log",
					Rate: Rate{BytesPerTick: 400_000, BurstEvery: 9, BurstBytes: 1_200_000}, ExtRotator: "mon01-prom-ct"},
				{Pid: 8110, Name: "vector", Kind: WSeeker, Path: "/var/log/prom/vector.log",
					Rate: Rate{BytesPerTick: 110_000}, ExtRotator: "mon01-vector-ct"},
			},
			Rotators: []ExtSpec{
				{ID: "mon01-prom-ct", Name: "logrotate/prom-copytruncate", Dir: "/var/log/prom", Prefix: "prom.log",
					Mode: "copytruncate", Keep: 5, IntervalTicks: 44},
				{ID: "mon01-vector-ct", Name: "logrotate/vector-copytruncate", Dir: "/var/log/prom", Prefix: "vector.log",
					Mode: "copytruncate", Keep: 5, IntervalTicks: 44, CopyWindowTicks: 1},
			},
			Distractors: []DistractorSpec{
				{Path: "/var/crash/core.prom.1234", Apparent: 9 * gib, Allocated: 900 << 20, Owner: "prometheus"},
			},
		},
		// search-01: a writer that ignores rotation behind a delete rotator
		// (worst leak), and a correctly-rotated deprecation log alongside.
		{
			ID: "search-01", Hostname: "search-01.prod", Role: "search", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 9101, Name: "elasticsearch", Kind: WNoReopen, Path: "/var/log/es/es.log",
					Rate: Rate{BytesPerTick: 220_000}, ExtRotator: "search01-es-del"},
				{Pid: 9110, Name: "es-deprecation", Kind: WAppendReopen, Path: "/var/log/es/deprecation.log",
					Rate: Rate{BytesPerTick: 50_000}, RespondsHUP: true, ExtRotator: "search01-es-dep"},
			},
			Rotators: []ExtSpec{
				{ID: "search01-es-del", Name: "logrotate/es(delete)", Dir: "/var/log/es", Prefix: "es.log",
					Mode: "delete", IntervalTicks: 47, Signal: true},
				{ID: "search01-es-dep", Name: "logrotate/es-deprecation", Dir: "/var/log/es", Prefix: "deprecation.log",
					Mode: "rename", Keep: 5, IntervalTicks: 47, Signal: true},
			},
		},
		// api-01: the "rotated but forgot to notify" case. The writer has a
		// working SIGHUP handler, but the rotator's stanza lacks `postrotate
		// kill -HUP`, so nobody tells it to reopen. Space is fully recoverable
		// by signalling -- the safe remediation.
		{
			ID: "api-01", Hostname: "api-01.prod", Role: "api", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 11101, Name: "gateway", Kind: WAppendReopen, Path: "/srv/gateway/logs/gateway.log",
					Rate: Rate{BytesPerTick: 240_000, BurstEvery: 8, BurstBytes: 1_400_000}, RespondsHUP: true, ExtRotator: "api01-gateway"},
				{Pid: 11110, Name: "auth-proxy", Kind: WAppendReopen, Path: "/srv/gateway/logs/auth.log",
					Rate: Rate{BytesPerTick: 90_000}, RespondsHUP: true, ExtRotator: "api01-auth"},
			},
			Rotators: []ExtSpec{
				// Signal: false is the planted mistake -- no postrotate HUP.
				{ID: "api01-gateway", Name: "logrotate/gateway(no-postrotate)", Dir: "/srv/gateway/logs", Prefix: "gateway.log",
					Mode: "rename", Keep: 5, IntervalTicks: 41, Signal: false},
				{ID: "api01-auth", Name: "logrotate/auth", Dir: "/srv/gateway/logs", Prefix: "auth.log",
					Mode: "rename", Keep: 5, IntervalTicks: 41, Signal: true},
			},
		},
		// hot-01: the 3 a.m. page. A fast no-reopen leak plus an almost-full
		// disk means it will hit ENOSPC within the hour. Forecast must catch
		// this and name the leaking writer.
		{
			ID: "hot-01", Hostname: "hot-01.prod", Role: "edge", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 12101, Name: "renderer", Kind: WNoReopen, Path: "/srv/render/logs/render.log",
					Rate: Rate{BytesPerTick: 900_000, BurstEvery: 5, BurstBytes: 3_000_000}, ExtRotator: "hot01-render"},
			},
			Rotators: []ExtSpec{
				{ID: "hot01-render", Name: "logrotate/render", Dir: "/srv/render/logs", Prefix: "render.log",
					Mode: "delete", IntervalTicks: 33, Signal: true},
			},
			Distractors: []DistractorSpec{
				{Path: "/data/models/weights.bin", Apparent: 7400 << 20, Owner: "renderer"},
			},
		},
		// build-01: correct host with ordinary logs.
		{
			ID: "build-01", Hostname: "build-01.prod", Role: "build", Capacity: cap,
			Procs: []ProcSpec{
				{Pid: 10101, Name: "jenkins", Kind: WAppendReopen, Path: "/var/log/jenkins/jenkins.log",
					Rate: Rate{BytesPerTick: 130_000}, RespondsHUP: true, ExtRotator: "build01-jenkins"},
				{Pid: 10110, Name: "build-agent", Kind: WWriteReopen, Path: "/var/log/jenkins/agent.log",
					Rate: Rate{BytesPerTick: 80_000}},
			},
			Rotators: []ExtSpec{
				{ID: "build01-jenkins", Name: "logrotate/jenkins", Dir: "/var/log/jenkins", Prefix: "jenkins.log",
					Mode: "rename", Keep: 6, IntervalTicks: 39, Signal: true},
			},
			Distractors: []DistractorSpec{
				{Path: "/var/lib/jenkins/cache.bin", Apparent: 2 * gib, Owner: "jenkins"},
			},
		},
	}

	s.Fleet = FleetSpec{Seed: seed, Ticks: 180, TickMs: 20_000, Machines: machines}
	s.GroundTruth = deriveGroundTruth(s.Fleet)
	return s
}

// deriveGroundTruth enumerates exactly the defects the generator planted.
func deriveGroundTruth(f FleetSpec) GroundTruth {
	gt := GroundTruth{Machines: len(f.Machines)}
	seq := 0
	for _, ms := range f.Machines {
		gt.Procs += len(ms.Procs)
		gt.Rotators += len(ms.Rotators)
		// A rotator covers a path when it lives in that directory and its
		// prefix/members match the file's base name.
		findRot := func(p ProcSpec) (ExtSpec, bool) {
			for _, r := range ms.Rotators {
				if r.Dir != dirOf(p.Path) {
					continue
				}
				if r.CoversBase(baseOf(p.Path)) {
					return r, true
				}
			}
			return ExtSpec{}, false
		}
		for _, p := range ms.Procs {
			rot, hasRot := findRot(p)
			emit := func(kind, desc string, hole, loss bool) {
				seq++
				d := GTDefect{
					ID:          fmt.Sprintf("%s-%02d", ms.ID, seq),
					Machine:     ms.ID,
					Kind:        kind,
					Description: desc,
					Pids:        []int{p.Pid},
					Paths:       []string{p.Path},
					ExpectHole:  hole,
					ExpectLoss:  loss,
				}
				if hasRot {
					d.RotatorID = rot.ID
				}
				gt.Defects = append(gt.Defects, d)
			}
			switch p.Kind {
			case WNoReopen:
				if !hasRot {
					continue
				}
				if rot.Mode == "delete" {
					emit(KindDeleteOpen, "rotator unlinks the log; the writer keeps the unlinked inode open and never reopens", false, false)
				} else {
					emit(KindNoReopen, "rotator renames the log; the writer ignores SIGHUP and keeps writing to the rotated inode", false, false)
				}
			case WAppend, WAppendReopen:
				if hasRot && rot.Signal && !p.RespondsHUP {
					emit(KindIgnoreHUP, "rotator sends SIGHUP but the writer has no reopen handler, so its fd goes stale", false, false)
				}
				if hasRot && !rot.Signal && rot.Mode == "rename" && p.RespondsHUP {
					emit(KindNoNotify, "rotator renames the log but its stanza has no postrotate HUP; the writer could reopen but is never told, so its fd goes stale", false, false)
				}
			case WSeeker:
				if hasRot && rot.Mode == "copytruncate" {
					emit(KindCopyTruncHole, "copytruncate under a non-O_APPEND writer: the cached offset leaves a sparse hole and the bytes in between are lost",
						true, rot.CopyWindowTicks > 0)
				}
			case WInternalRotate:
				if hasRot {
					emit(KindDualRotate, "the application rotates its own log while an external rotator targets the same file; they race", false, false)
				}
			}
		}
		for _, d := range ms.Distractors {
			alloc := d.Allocated
			if alloc == 0 {
				alloc = d.Apparent
			}
			gt.Fillers = append(gt.Fillers, GTFiller{Machine: ms.ID, Path: d.Path, Alloc: alloc, Sparse: d.Apparent > alloc})
		}
	}
	sort.Slice(gt.Defects, func(i, j int) bool { return gt.Defects[i].ID < gt.Defects[j].ID })
	return gt
}

// CoversBase reports whether this rotator config selects a file base name.
func (r ExtSpec) CoversBase(base string) bool {
	if len(r.Members) > 0 {
		for _, m := range r.Members {
			if m == base {
				return true
			}
		}
		return false
	}
	p := r.Prefix
	if p == "" {
		return true
	}
	if len(base) < len(p) || base[:len(p)] != p {
		return false
	}
	return len(base) == len(p) || base[len(p)] == '.'
}
