# Disk Leak Forensics

A Go simulator of the "disk full but `du` says half-empty" incident, plus the
diagnostic tool that would find and fix it. It models a small host fleet where
log rotation strands space in ways that plain `du` cannot see.

## The incident this reproduces

At 3 a.m. the root filesystem fills, but every directory sums to half the disk.
The missing space is in files that no path reaches:

- a rotator deleted or renamed a log while the writer kept the old inode open,
  so it keeps growing with no name;
- a rotator copied a log then truncated it while a non-`O_APPEND` writer kept
  its old offset, leaving a sparse hole and losing the lines in between;
- an application rotated its own log while an external rotator ran on the same
  file, so the two raced;
- a rotator renamed old copies into a pile that never aged out.

## What it does

Four things, each backed by real filesystem semantics:

1. **Account for the gap.** Compare `statfs` usage against what a directory
   walk sees, and attribute the difference to deleted-but-open inodes, sparse
   holes, directory metadata, or anything left over. Each held-deleted file is
   listed with its holders, size, and growth rate.
2. **Diagnose the misconfigurations.** Classify findings into the four failure
   families above, each with the evidence that proves it (fd inode vs. resolved
   path, link count, hole size, same-inode truncation history, copy-window
   byte loss).
3. **Recover space without restarting processes.** Propose truncating the
   deleted inode, signalling the writer to reopen, deleting an unopened copy, or
   fixing the rotator config. Every action is graded safe / risky / unsafe with
   a predicted release and a statement of what it loses and whether the problem
   recurs.
4. **Forecast the fill.** Project time-to-`ENOSPC` per host from per-inode
   growth, and name the writers driving it.

## Filesystem model

`internal/fs` is a from-scratch POSIX-ish filesystem with the allocation rules
that matter here:

| Rule | Where |
|------|-------|
| An inode lives until `links == 0` **and** `open == 0`; unlinked-but-open files keep charging space | `Close`, `Unlink` |
| Writes are sparse: only written byte ranges allocate | `writeLocked` + `extents` |
| `truncate` drops allocation at/after the new size and allocates nothing | `truncateLocked` |
| Directories allocate one 4 KiB block per 128 bytes of entries | `growDir` |
| A writer's fd can point at an inode its path no longer resolves to | `Handle` + `Rename` |

Allocation uses sorted, merged byte extents, so multi-GiB simulated files cost
bytes of RAM, not GiB.

## Diagnosis without cheating

`internal/analyze` is limited to what a host agent could observe: a directory
walk, a `/proc/PID/fd` walk, `statfs` totals, parsed logrotate configs, and two
samples for growth. It never reads the simulator's event log or planted truth,
so a plausible-but-wrong tool is possible and the grader compares against
truth.

The key detector is **stale fd**: an open fd whose inode is not the inode its
recording path currently resolves to. That catches both unlink (`links == 0`)
and rename-behind-the-writer (`links > 0`), which are the two dominant leaks.

## Layout

```
cmd/hostsim          CLI: run, grade, serve the dashboard
internal/fs          filesystem with POSIX allocation semantics
internal/sim         fleet, processes, writer families, rotators, scenario
internal/analyze     observable-only diagnostic engine
internal/remediate   recovery actions, safety grading, measured results
internal/grade       planted-truth comparison + reclaim accuracy
internal/run         shared pipeline (CLI, web, tests)
internal/web         dashboard
```

## Running

```sh
go run ./cmd/hostsim                 # diagnose, print report
go run ./cmd/hostsim -apply          # also execute safe/risky fixes, measure
go run ./cmd/hostsim -seed 42        # different scenario instance
go run ./cmd/hostsim -json           # machine-readable output
go run ./cmd/hostsim -serve :8099    # dashboard at http://localhost:8099
go test ./...                        # determinism, accuracy, safety tests
```

## Scenario

Twelve hosts, dozens of writers across six families (`append`, `append-reopen`,
`write-reopen`, `internal-rotate`, `seeker`, `no-reopen`), six rotator modes
(`rename`, `copytruncate` with and without a copy window, `delete`), and large
legitimate files (dense, sparse, and a near-full host that fills within hours).
Correctly configured hosts sit alongside broken ones so false positives are
punished. The default run finds 11/11 planted defects at 100% precision, and
executed fixes release the predicted bytes to within measurement error.

## Dashboard

- **Machines**: per-host used / visible / deleted-but-open, bars, fill ETA.
- **Overview**: gap bar (visible vs. deleted-open vs. holes vs. other), findings
  with expandable evidence, remediation actions with safety grade and a run
  button.
- **Deleted-but-open**: every unlinked inode still held, its holders, size, and
  growth.
- **Processes**: every pid, its held bytes and deleted bytes.
- **Files**: apparent vs. allocated vs. hole for each file.
- **Forecast**: projection, confidence, and the top writers driving growth.
