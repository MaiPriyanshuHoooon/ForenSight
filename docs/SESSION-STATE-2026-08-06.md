# Session state — 2026-08-06 (Gateway #11 FileVault + fallout)

Written before a context compaction. Authoritative for "where were we".

## STATUS: Gateway #11 FileVault mount tier is NOT accepted yet

Committed: `e608d10`, `841442d`, `cc952a8`. All later fixes are **working tree only**.
Test baseline: **766/766** (744 + 22 new).

### Verified GOOD (independently re-audited, empirically, on real hardware)
- **`CheckLiveness` (fix #4)** — `File.GetAttributes` + typed exceptions. Proven against a hostile
  matrix: `000`/`--x`/`r--` parents, dangling symlink, ELOOP, ENAMETOOLONG, names with `*`/`?`/newline/
  unicode, TCC-protected dirs. **No input makes it say ProvablyAbsent for a present file.** Do not touch.
- **Snapshot walk** — `EnumerationOptions{RecurseSubdirectories, IgnoreInaccessible, AttributesToSkip=ReparsePoint}`.
  Measured: `SearchOption.AllDirectories` DOES follow dir symlinks AND DOES abort on the first unreadable
  dir; `IgnoreInaccessible` alone still escapes; `AttributesToSkip` closes it.
- **Real-host no-fabrication run PASSED** — symlink-to-live trap and unreadable-parent trap both clean,
  true positive fired (so not vacuous). Requires `--output` on a separate container.

### BLOCKING — being fixed now (agent `aeba970fc12579600`)
- **B1 — the RAW tier still fabricates.** `live.Count == 0` is not the only fabricating condition.
  `ParseBTreeLeafEntries` silently drops out-of-bounds entries → those inodes all get path `"/"` →
  dictionary **overwrite** collapses N losses into 1 → guard passes → every unmatched snapshot path is
  emitted `recoverable=true`. Reproduced: 3-file volume, all present, 2 fabricated deletions.
  Adversarial route (crafted `kvloc` offsets on a seized image) AND innocent route (`ReadAt` zero-pads
  short reads, so a truncated `dd` image does it).
  **APPROVED FIX (user, 2026-08-06): prove-completeness-or-refuse.** Invert the default — the diff runs
  ONLY when the live tree is provably complete. Not a fifth guard.
- **B2 — a symlinked `--output` defeats F7.** `stat -f %Sd` is lstat; `Path.GetFullPath` doesn't resolve
  links. A symlinked `--output` pointing into the target volume passes the container check and creates a
  directory **on the seized disk**. Also fails OPEN when resolution fails.
- **B3 — unmount resilience.** Root-caused: **not our handle** (lsof = 0 at full/truncated/cancelled/
  post-GC exits). Likely Spotlight — `nobrowse` is Finder-visibility only, not an indexing exclusion.
  Single `umount` attempt, no retry, no `diskutil unmount force` fallback. Recovery text exists but
  recommends `umount` first — the command that just failed.

## Operator facts discovered (must reach docs/CLI help)
- **The mount tier REQUIRES external output media.** F7 refuses when `--output` shares an APFS container
  with `--target`; on a Mac everything internal is `disk3`, so an internal `--output` genuinely would
  write to the target volume.
- **A surviving mount inside `report/` is an operational hazard** — the operator's `zip -r`/drag-copy of
  the report folder silently pulls in the ENTIRE target volume.

## Separately BLOCKED (not this feature)
- **FSEvents yields ZERO facts on modern macOS.** Path bug fixed (`/System/Volumes/Data/.fseventsd`),
  but `FsEventsParser` accepts only `1SLD`/`2SLD` and the first page signature of every real file is
  unrecognized. 174 files → 0 records. The Live-tier amendment
  (`filesystem-system-artifacts-fsevents-live-amendment.md`) is BLOCKED on this; its measured bounds were
  also wrong (50 files ≈ 4h, not 72h). Next step: run `dls-magic.sh` to identify the real page format.
- **QuickLook thumbnails** — spec corrected (§15): live path is DataVault-sealed against root, but READABLE
  through a snapshot mount (verified: `index.sqlite` 1.6 MB, `thumbnails.data` ~99 MB). Buildable only as a
  consumer of the mount tier. Needs re-approval since it changed shape.

## Process change made today (the durable outcome)
**CLAUDE.md now carries the Real-Host Verification Gate.** Rationale: this codebase's correct-for-forensics
"degrade to empty and disclose, never throw" rule makes a broken collector and a legitimately-empty one
indistinguishable, so a green suite proves nothing. Demonstrated three times today — a collector broken for
a week through all three gates, a demo that surfaced two more bugs, and two expert reviewers contradicting
each other until a five-line probe settled it.

## Remaining backlog
WAL test flake (intermittent); strike Critical #5 once accepted; QuickLook re-approval; survey what else is
DataVault-sealed and now reachable via snapshot mount; Critical #4 licensing release guard.
