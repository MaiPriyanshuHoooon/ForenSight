# Handoff — 2026-10-02: scan-speed programme (Live done on Windows, Lab + macOS + Linux next)

## 1. The goal (operator's words, condensed)

ForenSight is an on-scene triage tool: **every second on site matters**. Live Triage must be as fast
as a tier-1 tool (Magnet OUTRIDER, KAPE, Velociraptor) on a real machine. Lab Mode may take longer, but
anything that can be optimised must be. The method, every time:

1. Measure on the **real host** (per-module and per-sub-module timings from `footprint.json`).
2. Research how tier-1 paid and open-source tools solve that specific cost.
3. Fix the ROOT cause, re-run the real scan, compare fact counts before/after (evidence must not change).
4. Do it for **Windows, macOS and Linux**. This session did Windows Live only.

The operator also wants the live scan screen to feel alive: every count animates (odometer), each
running module shows the sub-module (or file) it is on, and nothing ever sits at "0" with a spinner.

## 2. Results so far (Windows laptop, Live, all modules, no RAM)

Same laptop, same data. Fact totals identical (8,575 → 8,574; differences are live churn only:
processes, sockets, our own Prefetch, Firefox safe-browsing files being deleted/reused).

| Run | Wall (footprint) | Note |
|---|---|---|
| Baseline `perf-base-01` | **133 s** | Windows Live alone 115 s, one tier at a time |
| After all Windows fixes `perf-08`/`perf-09` (on AC) | **41–43 s** | Windows Live 25 s |
| `perf-11`..`perf-13` | 95–100 s | **laptop on BATTERY** (Win32_Battery.BatteryStatus=1) — throttled 2–3×, not comparable |

**Measure only on AC power.** Check with
`powershell (Get-CimInstance Win32_Battery).BatteryStatus` (2 = on AC). Defender (MsMpEng) also scans
every file we open; that is a real field condition, never something we touch on a target.

## 3. What was changed this session (all uncommitted work is in the commit after this doc)

### Collection (Windows)
| Change | Where | Measured effect |
|---|---|---|
| **Single MFT-record reads were going through a 1 MiB read-ahead buffer** → every record lookup was a 1 MiB device read | `WindowsRawVolumeReader.ReadRawFileRecord` now uses the run stream unbuffered | LNK 34→3.7 s, Scheduled Tasks 11.4→2.0 s, Prefetch 5.5→2.6 s (alone). Helps every raw-route read |
| **$I30 directory walk re-scanned every directory per lookup** | `WindowsRawVolumeReader.TryFindChildInDirectory` caches each directory's parsed index per (record, sequence) — Velociraptor's NTFS accessor does the same | part of the above |
| Parsed hives re-read/re-parsed per tier (SYSTEM ×4) | `WindowsHiveAccess.TryOpenHive` caches on the module's reader (`ParsedHives`, freed on Dispose) | ~1 s per repeat |
| Authenticode verification serial (each call hashes the whole binary) | `AuthenticodeVerifier.Prewarm` (Parallel.ForEach into the existing cache), called by Amcache + Shimcache | Amcache 46→11 s |
| Windows Live's 11 tiers ran one after another | `WindowsArtifactsModule` runs 3 lanes (signatures / plain files / SYSTEM+NTUSER), each with its OWN raw reader (the reader is not thread-safe) | Windows Live 33→25 s in a full run |

### Live-screen UX
| Change | Where |
|---|---|
| Every artifact tier now **publishes its facts the moment it ends** and names itself as the activity line (several at once: "Amcache · Prefetch") | `ArtifactTierRunner` (all 9 Win/Mac/Linux artifact parents), plus a per-tier "N facts in X s" footprint line |
| **Odometer on every count**: artifacts, hits, each running module's count, each activity-table row, and the result screen totals | `Odometer` class in `LiveScanViewModel.cs`; `ResultHandoffViewModel` |
| **RAM capture shows progress**: ring shows "x.xx GiB / MEMORY WRITTEN" then "MEMORY HASHED"; activity line from the growing image file | `MemoryAcquirerRunner.ReportImageGrowthAsync`, `LiveScanViewModel.UpdateRamRing` |
| RAM image hash pipelined: read-ahead + SHA-256 and MD5 on two cores (was read→sha→md5 serially; 42 s for 11.5 GB) | `ImageHasher.HashFileAsync` — **not yet measured on host** |
| "Verifying licence" phase shown instead of a blank screen | `LiveScanViewModel.RunAsync` |
| **Licence serial read prewarmed** at GUI start and memoised per process (PowerShell spawn ~5 s on Windows). Failures never memoised; footprint entries replayed into each scan, stamped with when they really happened | `DeviceFingerprint.ReadToolMediaSerialAsync`, `LicenseService.PrewarmMediumRead`, `App.axaml.cs` |

### Analysis / report
| Change | Where | Effect |
|---|---|---|
| Keyword/regex/PII matching parallel (pure), bookkeeping serial in fact order → identical output | `KeywordHashAnalyzerModule` | 5.9→3.8 s on host |
| Identical (field, sub-artifact, value) matched once (66% of values repeat) | same | −30% on top (0.92→0.65 s on Mac) |
| MalwareBazaar parsed ONCE per scan, shared by both analyzers | `AnalysisContext.ScanMemo`, `HashMatcher.Load(ctx, id, out owned)`, ScanRunner disposes | Threat Signals 3.6→0.1 s |
| **NSRL (known-good) not consulted in Live** — it only feeds YARA candidacy (Lab). Also skipped from the per-scan background SHA-256 of the 2.3 GB index | `HashMatcher.Load(includeKnownGood: LabMode)`, `SidecarDigests.StartFor(includeKnownGood)` | footprint discloses it |
| **Size-less known-bad set no longer hashes category files in Live** (operator decision: "running processes only"). Running process/persistence images are still hashed → the Critical "known malware RUNNING" alert stays | `FileCategoryModule` | footprint discloses it |
| Per-analyzer duration in the footprint | `ScanRunner` | profiling aid |

### Lab (started, not measured)
- Tesseract now runs with `OMP_THREAD_LIMIT=1` (Tesseract docs: required when running instances in
  parallel — we run cores−1 at once, each spawning a thread per core = cores² threads).
  `OcrSidecarRunner`, `ProcessRunner.RunAsync(environment:)`. **Not yet measured.**

### Module-selection screen
- **Bug fixed:** the Scope step pre-selected the drive holding the *current directory* — the T7 itself when
  launched from it. Now pre-selects the system drive; the tool's drive is labelled "ForenSight drive".
- Folder pickers grouped by drive (heading = label · root), each row shows name + full path.
- Pre-ticked defaults: Document Text = each user's Desktop/Documents/Downloads (Pictures off — photo OCR
  was 17 of 37 Lab minutes); Malware = Users/ProgramData (Applications/Library/home/opt/tmp elsewhere);
  Deleted = nothing (report filter, saves no time, pre-narrowing only hides deleted files).
- Malware with nothing ticked = the selected drives (was: every fixed drive on the host, which on
  Windows includes a USB SSD such as the T7).

### Tried and reverted (do not retry)
- Longest-job-first dispatch (`ModuleLoad.LongRunning`): no gain (disk contention), and it pushed
  Live System's volatile snapshot to +28 s — violates order of volatility.
- Dedicated threads for LNK probes: probes were 0.3 s total; it made a deadline test racy.
- `RegexOptions.Compiled` on keyword/regex lists: no measurable gain.

## 4. NOT verified on the real host (do this first)

- **GUI build launched via a scheduled task exits immediately with code 0** and no Application-log entry.
  The operator should double-click `E:\ForenSight\dev-gui\ForenSight.Gui.exe` and pick
  `dev-t7.forensight` in the Licensing tab. Then verify: default drive = C:, T7 labelled, grouped
  pickers + defaults, odometers, sub-module lines, RAM ring, "Verifying licence", and that the licence
  step no longer adds ~5 s.
- RAM capture with the new progress + pipelined hash (before: 112 s = 70 s write + 42 s hash).
- Lab scan end to end (OCR fix).

## 5. What is left — the next session's work

### 5.1 Windows Live — remaining costs (measured, on AC unless noted)
| Cost | Number | Lead |
|---|---|---|
| Amcache Authenticode | 11–19 s | Each verify hashes the whole binary. Ideas: verify only paths that exist & are not under a catalog-signed OS dir? (careful: ExecutionSignerRule R3-2 needs the verdict), dedupe by file ID, check `CryptCATAdminAcquireContext2` per call cost (acquire once per thread) |
| Run Keys | 5.7 s for 9 facts | almost certainly the SOFTWARE hive raw read + EZ Registry parse; OS Artifacts parses SOFTWARE too (separate module/reader) — share a parse across modules? |
| OS Artifacts | 22–25 s | not profiled yet |
| Deleted Files | 13 s (40 s on battery) | reads 7,249 deleted records' clusters back to hash them — is that needed in Live? |
| File Types | 6–8 s | profile |
| Licence at CLI launch | ~5 s | PowerShell child for the USB serial. Native replacement (IOCTL_STORAGE_GET_DEVICE_NUMBER → SetupDi → CM_Get_Parent → device instance ID) must produce the BYTE-IDENTICAL serial; licensing = security change, verify on the T7 |
| Background SHA-256 of sidecar hashsets every scan | 72 MB in Live now (2.3 GB in Lab) | operator decision pending: cache digest by (path, size, mtime) on the tool medium, or cite the signed update-bundle manifest |
| RAM write | 70 s for 10.76 GiB to exFAT T7 | driver-side (native/winram) — check write size/queue depth vs T7 throughput |

### 5.2 Lab — measured on `windows_lab_test_01` (37 min total, before this session's fixes)
| Stage | Time | Lead |
|---|---|---|
| Document Text | 1,022 s (operator skipped it) | 951 tesseract spawns on phone photos: 573 screens + 378 full OCRs. OMP fix pending measurement. The 2000 px screen passes 66% of camera photos (any 1 char = pass), so it costs more than it saves on real photos — revisit threshold with the operator (recall rule!). Ideas: persistent tesseract (no per-file spawn), `--psm`, eng-only screen, GPU-free text-detection gate (EAST/DB) as screen |
| Carving | 365 s | yesterday's fix (3a6d1b4: one window, capped fills) — check this run included it; profile |
| Analysis + report | **~690 s** after the last collector, 435,540 facts, 914 MB facts.json | biggest Lab item. Profile per analyzer (footprint now has durations) and facts.json/report writing |
| Browser Data | 141 s (Live: 6 s) | Lab deleted-record recovery |
| Windows Live in Lab | 130 s | contention with Document Text |
| Event Lab / Windows Lab | 67 s / 62 s | EVTX parse, $MFT/$UsnJrnl |

### 5.3 macOS and Linux — not started
Apply the same method: real-host sweep, per-module/per-tier footprint timings (the tier runner now
logs them on all three OSes), tier-1 research, fix, re-measure. Note the macOS/Linux artifact parents
still run tiers serially (`RunAsync`); the lanes idea applies only where tiers do not share a
non-thread-safe reader.

## 6. Access recipes

- **Windows laptop:** `ssh -F <scratch>/ssh_config win`
  ```
  Host win
    HostName 172.20.10.2
    User "manisha malik"
    BatchMode yes
    LogLevel ERROR
    ConnectTimeout 5
  ```
  T7 = `E:`. Cases under `E:\ForenSight\cases\`. Dev CLI at `E:\ForenSight\dev-x64\`, dev GUI at
  `E:\ForenSight\dev-gui\`. The operator's own `E:\ForenSight\license.forensight` is production-signed —
  never overwrite it.
- **Build for the host:** Release publish is refused by the anchor guard (FSG8001). Use
  `dotnet publish src/ForenSight.Cli -c Debug -p:Optimize=true -r win-x64 --self-contained -p:PublishSingleFile=true -o <scratch>/win-x64`
  and copy the WHOLE folder (e_sqlite3.dll is beside the exe).
- **Dev licence for the T7** (expires 2026-10-15): run `forensight.exe license request --out req.json` FROM the
  T7, then `license issue --request req.json --provisioning tests/ForenSight.Tests/Resources/dev-provisioning.json --licensee dev-operator --tier LAB --days 14 --ledger <scratch>/dev-ledger.csv --out dev-t7.forensight --yes`.
- **Timing summary of a run:** per module start/finish and per tier lines are in `footprint.json`
  (`Collector 'X' started/finished`, `... tier — N fact(s) in X s`, `Analyzer 'X' finished in X s`).
  Compare fact counts per (ModuleId, SubArtifact) across runs — facts.json is JSON Lines.
- **Show the GUI on the laptop:** `schtasks /create /tn X /tr <exe> /sc once /st 23:59 /it /rl highest`
  + `/run` — exited immediately this session (see §4); ask the operator to launch it instead.

## 7. Paste-ready briefs for the next session

**Brief A — verify this session on the real host (do first, operator on AC power).**
> Read docs/HANDOFF-SESSION-2026-10-02.md. On the Windows laptop, publish the current main as a Debug
> -p:Optimize=true win-x64 CLI and GUI to E:\ForenSight\dev-x64 and dev-gui. Run a Live scan with
> --capture-ram, then without; report per-module/per-tier/per-analyzer timings and the RAM write vs hash
> split, and confirm fact counts per sub-artifact match perf-base-01 apart from live churn. Ask the
> operator to open the GUI and confirm the §4 checklist. Do not change code until the numbers are in.

**Brief B — Lab mode speed (Windows first).**
> Read docs/HANDOFF-SESSION-2026-10-02.md §5.2. Run a full Lab scan on the Windows laptop (on AC), then
> attack the costs in order: analysis+report (~690 s over 435k facts), Document Text OCR (measure the
> OMP_THREAD_LIMIT fix first, then research how Magnet AXIOM/Griffeye/Autopsy gate OCR on photos —
> the recall rule in OcrSidecarRunner's doc comment is the operator's, ask before loosening it),
> Carving, Browser Lab recovery, Event Lab, Windows Lab. Research tier-1 tools for each, fix root causes,
> re-measure, prove facts unchanged.

**Brief C — macOS and Linux.**
> Read docs/HANDOFF-SESSION-2026-10-02.md. Repeat the Windows Live method on the operator's Mac and the
> Linux VM (ssh priyanshu@172.16.247.129): per-tier timings from footprint.json, tier-1 research, root-cause
> fixes, re-measure, fact parity. Then Lab on both.
