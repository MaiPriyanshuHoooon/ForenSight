# Plan — hash every file the final results name (MD5 + SHA-256)

Approved by the operator 2026-10-25. **Amended 2026-11-23 (operator): OPT-IN, default OFF** in Live Triage and Lab Mode — a checkbox on the starting (Case) screen, CLI `--hash-collected`; `--no-file-hashing` is dropped. Existing per-module hashing (dedup/content identity, carve/RAM digests, `hashes/<module>.csv`) is unchanged and keeps running. Status at amendment: NOT BUILT; anchors below are stale (against `3969d38`) and must be re-checked.
**Further operator decisions 2026-11-23:** (1) **SHA-256 only** for this pass — no MD5: drop `file_md5` and the MD5 half of the streaming loop for this stage (§6 fields become `file_sha256` + status/path/size/time). (2) **Hash All Files (`--hash-all`) is no longer Lab-only**: it runs in Live Triage too (remove the `--hash-all needs --lab` CLI refusal, the `context.LabMode` term in `HighValueHashTargets` and ScanSettings, and the Lab gate in the GUI). (3) Both checkboxes move to the starting (Case) screen, directly below "Save Case Database (case.sqlite)": "Hash Collected Files (SHA-256)" then "Hash All Files"; "Hash All Files" leaves the Modules screen's Malware options. Both default off. **Final (operator, 2026-11-23): only "Hash Collected Files" is built; Hash All Files is removed from the GUI and stays a Lab-only CLI option (`--hash-all`) unchanged; items (2)-(3) above and the CLAUDE.md edit are dropped.** Earlier same-day note: ONE switch on the Case screen only — "Hash Collected Files" (MD5 + SHA-256, both in one read); "Hash All Files" stays on the Modules screen, Live and Lab. Update CLAUDE.md's Content identity row ("Live Triage never hashes the walk" → unless the operator opts in to Hash All Files).
Planner: Opus (Fable credits out). Anchors are against `3969d38`.

## Operator decisions (2026-10-25)

| Question | Decision |
|---|---|
| Which files | Every file the final output shows: the object each row names **and** the artifact store a row was parsed from (`source_file`, `source_log_files` split on `; `, journald/auth.log/history files). Directories are never hashed. |
| Store files | Hashed ONCE each and written to `hashes/<module>.csv` as Object Hashed = "artifact store this module parsed". NOT stamped onto every row (one journald file feeds thousands of rows — stamping would inflate facts.json). |
| Command lines (Run keys, tasks, cron, systemd) | Skip in v1 — Binary Integrity already hashes persistence executables. |
| Time limit | None. Cancel and `--no-file-hashing` remain. |
| FSEvents row says Deleted but a file of that name exists now | Hash it, status "may be a later file of the same name". |

## Measured target (M1, real `macos.artifacts.lab`, 2026-10-25)
152,927 distinct paths → 61,158 regular files (25.3 GB), 77,917 gone, 13,685 dirs, 2 over cap. Scan 275 s; estimate +30–60 s.

## 1. Seam and position
- Core delegate `NamedFileHashDelegate(IReadOnlyList<Fact> facts, CollectionContext ctx, IReadOnlyDictionary<string, Lazy<object>>? scanMemo, CancellationToken ct)` beside `NoiseClassifierDelegate` (ScanRunner.cs:14-16). Core never references Modules.
- Implementation `src/ForenSight.Modules/common/NamedFileHasher.cs` (collector-side; the only code touching target bytes). Reuse FileHashProvider's 500 MB cap and its streaming MD5+SHA-256 loop (refactor to take an open stream). No per-file footprint line.
- `RunAsync(..., bool hashNamedFiles = false, NamedFileHashDelegate? namedFileHasher = null)` — in-process default off like `saveCaseDatabase`; CLI and GUI default ON. `CollectionContext.HashNamedFilesEnabled` init property for ScanSettings.
- Position: after DropSystemNoise (ScanRunner ~:664), before the content-index export / facts.json / case.sqlite / HashExport / report. Move the scan-memo dispose loop (~:568-570) to after this stage so the loaded `HashMatcher` is still alive. If findings were added: ThumbnailStage.Attach on them only, re-run `OrderByModule`, re-stamp `ScanEndUtc`, `RecordStageTime`. Content index is built from the earlier snapshot — disclose that index.db carries no file digests.

## 2. Known-bad matching (Option A)
Static `KeywordHashAnalyzerModule.MatchLateDigests(...)` using the memo's `HashMatcher` only if already created (else disclose "not matched — no hashset loaded", never reload). Keep MatchFact's md5/sha256 conflict rule. ONE Hash Match finding per distinct file (BuildHashFinding made internal static), `path` = absolute path read, source module/sub from the first fact naming it, `named_by_count`. Disclose: not correlated, YARA candidacy not widened, facts dropped as noise were not hashed (count).

## 3. Path resolution — `src/ForenSight.Modules/common/FactFilePaths.cs`
Explicit (module/sub-artifact, field, resolver) table + `NoLiveFile` list with a reason each. **Tripwire test**: every `sub-artifact-briefs.json` key is in one or the other (pattern: `CorrelationTable.Coverage`). Do not reuse JoinKeys normalisers (they lowercase).
- Accept only one fully-qualified path: reject newline, `" | "`, leading `(`, URI schemes (decode `file://`).
- Facts already carrying an object digest (`HashExport.Map` returns a row: File Hash, Binary Integrity, Document Content, carve, RAM, page export, Hash Match) are not re-read; a "target file read at its path" digest seeds a path→digest cache so other facts get "Hashed earlier in this scan (module / sub)".
- Dedupe by path, then by lstat (st_dev, st_ino) on Unix (folds firmlinked `/Users/x` and `/System/Volumes/Data/Users/x`); Windows case-insensitive path.
- Skip deleted-object records: `IsDeletedFileFact`, MFT orphan `"Path unknown ("`, Spotlight not-Present, `original_path`.
- Seed table: Spotlight `liveness_checked_at` when `liveness=Present`; FSEvents `GetFullPath(Combine(volume, path))` must stay under volume; Recent Items `path` (reject joined list); QuickLook `source_path`; Trash/Recycle `content_pointer`; persistence `program` if absolute; Live IoC `image`/`app_path`; Windows MFT Timeline / $UsnJrnl volume-relative `path` joined to the target drive letter (skip `"\0ref:"`); Amcache/Shimcache `path` (strip `\??\`, `\\?\C:\`→`C:\`); LNK/JumpLists `target_path` (PathLocality.IsRemote first); ShellBags `resolved_path`; EVTX `data_NewProcessName`; auditd `file_path`/`executable`; XBEL `href` via Uri.LocalPath; File Category/Wallet/VM/Encryption `path`/`config_path`/`volume_path`; browser downloads `target_path`; cloud-sync `local_path`; torrent `save_path`; analyzer findings with `path`; plus each module's store field (`source_file`, `source_log_files`, …). NoLiveFile v1: BAM/DAM and Prefetch NT device paths, Run keys/tasks/services/systemd/cron command lines, MFT deleted, ext4/XFS/Btrfs deleted, Docker/Podman container-internal paths (until verified).
- Refuse Windows `\\?\UNC\`, `\\`, `\\.\`, `\Device\`, `\??\GLOBALROOT`; Linux `/proc`, `/sys`, `/dev` by prefix. No env-var expansion in v1.

## 4. Safety
- `ReadOnlyOpen.TryOpenRegularFile`: Unix — lstat must be S_ISREG (take dev/ino/size/mtime/ctime, macOS `st_flags & SF_DATALESS`); `open(O_RDONLY|O_NONBLOCK|O_CLOEXEC [|O_NOATIME on Linux with the existing EPERM fallback counter])`; fstat must match dev/ino; clear O_NONBLOCK via fcntl. Per-ABI bindings as HostFileStat.cs:9-17; st_flags offset as CloudSyncCollector.cs:439-441. O_NONBLOCK = 0x4 macOS, 0x800 Linux. No O_NOFOLLOW (differs on Linux arm64) — lstat + dev/ino replaces it. Windows — skip ReparsePoint / Offline / RecallOnOpen / RecallOnDataAccess / Device attributes and reserved device names; require CanSeek.
- **Cloud-only placeholders are skipped** (reading downloads them = a network call): reuse CloudSyncCollector.cs:404-426.
- Symlinks never followed ("symbolic link — target not read").
- Exclude OwnRunPaths (+ ToolMedium.Root(), SidecarBaseDirectory), `.forensight-snapshot-mount-`, `SystemPathExclusions.IsOwnReportOutput`, network drives (`DriveType.Network`, PathLocality.IsRemote).
- 500 MB cap from lstat size, before any open.
- Hang control: `context.Workers` long-lived workers on a queue, progress tick per 80 KB chunk; a file with no chunk for 15 s is "timed out", its worker abandoned and replaced (posture as ThumbnailStage.cs:225-241); 2 stalls on one st_dev skip that device; more than Workers abandoned threads stops the pass, disclosed. lstat runs inside the watched worker (NFS stat can hang). `ponytail:` on the constants. Cancellation per chunk.
- Changed/vanished: fstat size/mtime/ctime before vs after; differ → digest discarded, "changed while being read". ENOENT → gone. `file_hashed_utc` at end of read.

## 5. Parallelism
Degree `context.Workers` (2 on HDD). Phase 1 resolve + lstat in parallel; phase 2 read ordered by (st_dev, st_ino) on Unix, ordinal path on Windows. Only stamped facts are copied (`fact with { Fields = new Dictionary(old) {…} }`), never mutated in place (indexSnapshot shares Fact objects).

## 6. Fields (new keys — never reuse `md5`/`sha256`, which the report labels "Extracted Content SHA-256")
`file_md5` File MD5 · `file_sha256` File SHA-256 · `file_hashed_path` File Read for Hash · `file_hashed_size_bytes` Size Hashed · `file_hashed_utc` Hashed At · `file_hash_status` File Hash Status.
Stamped statuses: Hashed; Hashed earlier in this scan (…); may be a later file of the same name (FSEvents deleted); Not hashed — over the 500 MB cap / access denied or locked / changed while being read / read stalled (timed out) / cloud-only placeholder / on a network share. Footprint-only (no field): gone, directory, special file, link, own output/medium/snapshot, pseudo-filesystem, not a path, deleted-object record, already digested.
HashExport: new `Map` arm before the regex fallback. Object Hashed = "file named by this record, read in full at its path after collection (final-list hash pass)"; store files = "artifact store this module parsed". Update README.txt.

## 7. Footprint (module "scan", no per-file lines)
Summary (files, facts stamped, stores hashed, bytes, wall, MB/s, workers, reused digests); skips by reason with counts (zeros printed); per module/sub stamped counts + "facts naming a file that noise removal dropped: N"; atime posture (Linux O_NOATIME fallback count; macOS/Windows atime may move, mtime/ctime cannot); matching line; residual-thread line if any; `RecordStageTime("Final-list file hashing (...)")`.

## 8. Surfaces
- CLI `--no-file-hashing` beside `--no-db` in Program.cs.
- GUI: "FILE HASHING" checkbox on TemplateSelectorView beside CASE DATABASE, default checked ("Hash the files named in the results (MD5 + SHA-256)"); ScanSession default/reset true; wire through MainWindowViewModel and LiveScanViewModel.
- ScanSettings row after `--hash-all`: "File hashing of files named in the results" — On / Off ("absence is not a clearance").
- No template key (CLI OR-merges template flags).
- `field-labels.js` labels → rebuild template.html and copy to Resources/.

## 9. Tests
Functional: FactFilePaths tripwire; resolver per row; dedupe (alias + dev/ino); digest reuse; cap (sparse 501 MB); change-during-read seam; late matching (one per file, conflict, no-sets disclosure); facts.json order kept; HashExport arm; off path; cancel leaves no partial hashes/; store files hashed once and listed once.
ForensicIntegrity `NamedFileHashIntegrityTests`: no writes; mtime/ctime unchanged (Linux atime too); FIFO, post-lstat FIFO swap, UNIX socket all finish fast and count as special; stalled read times out and is disclosed; output/snapshot/sidecar paths never opened; no socket; macOS dataless file skipped (skip cleanly if one cannot be made).

## 10. Verification and docs
Real host: elevated macos.artifacts.lab on the M1 — ~61k files, stage time 30–60 s, spot-check 20 rows with shasum/md5, planted FIFO + symlink in ~/Downloads, `stat -f "%a %m %c"` before/after, iCloud dataless skipped with no traffic. Windows/Linux VMs via tools/vm-seed.
Docs: manual 04/06/12, report-data-contract.md, FEATURES-LIVE-TRIAGE/LAB-MODE, MODULE-INTELLIGENCE-PASS back-fill, CLAUDE.md global-standards row ("File-path declaration in FactFilePaths or NoLiveFile, tripwire"), gateway amendment `docs/gateways/keyword-hash-named-file-hashing-amendment.md` (reverses keyword-hash.md's "almost no file is ever content-read" premise; records approval, bound, Live default, zero-network refusals, late-matching trade).

## Build order
1 TryOpenRegularFile + FIFO tests · 2 FactFilePaths + tripwire · 3 NamedFileHasher (resolve, exclude, dedupe, watchdog, stamp, stores) · 4 MatchLateDigests · 5 Core wiring · 6 HashExport arm · 7 CLI + GUI · 8 labels + template rebuild · 9 integrity suite · 10 docs + amendment · 11 real-host sweeps.
