# PLAN — Parallel collector scheduling

> Status: **APPROVED 2026-09-27 (Option A, cap 4 + HDD auto-detect, liveioc in the parallel wave); steps 1-4 built on `wip/parallel-scan`.** Scheduling change to
> existing, gateway-approved modules — no new artifact family, no Gateway Review needed. It touches
> forensic-soundness posture (RAM timing, footprint ordering), so the operator decisions in §10 come first.
> Written by the Plan agent from the measured v0.9.4 timings in `docs/HANDOFF-SESSION-2026-09-27.md` §2.

## 0. TL;DR

- **Today:** `ScanRunner` runs collectors in one sequential `foreach` (`src/ForenSight.Core/ScanRunner.cs:347-478`) — collection time is the **sum** of all modules.
- **Proposal (Option A):** a small scheduler in `ScanRunner` that runs up to **4 modules at once** (`--parallel-modules 1` = exact legacy behaviour), never overlaps two **VolumeScan** (whole-volume, memory-heavy) modules or two **BulkOutput** (multi-GB writers to `--output`) modules, and runs a **physical RAM capture first and alone** (order of volatility).
- Every collector gets its own `CollectionContext` copy (own publish set, own progress child); `ModuleSkipControl` becomes id-keyed; the GUI shows N running rows with per-row Skip; facts and `ModulesRun` are re-sorted into registry order before anything is written, so output is independent of completion order.

| Host | Today (sum) | Option A | Critical path after A |
|---|---|---|---|
| macOS NVMe | ~63 s | **~20-24 s** (~15-18 s with the vmmap fix, §8) | ramacquisition, then liveioc |
| Windows 11 ARM VM | ~170 s | **~120 s** | the one full `$MFT` parse (~93 s) + deletedfiles walk (29 s) |
| Ubuntu ARM VM | ~62 s | **~50 s** (~40 s under Option C) | AVML 38 s, then deletedfiles 12 s |

Analyzers (~90 s on macOS before the sidecar-hash fix) are out of scope — optional follow-up in §9.

## 1. Current behaviour (as the code stands)

| # | Fact | Where |
|---|---|---|
| 1 | Collectors run strictly one at a time, in registry order; phase text set once per module. | `ScanRunner.cs:347-376`, `:364` |
| 2 | **One** `CollectionContext` for the whole run, shared by every module. | `ScanRunner.cs:269-313` |
| 3 | `publishedThisModule` and its lock `publishGate` are **scan-wide**, cleared in `finally` after each module. Concurrently, module A's `Clear()` wipes B's dedupe state and B's returned list is stored twice. **Must change.** | `ScanRunner.cs:266-267, 272-282, 380-388, 474-476` |
| 4 | Each module's fact list is nulled after storing so a ~760 MB `$MFT` timeline isn't kept alive. | `ScanRunner.cs:389-394` |
| 5 | `ModuleSkipControl` holds **one** `_current` CTS; `RequestSkip()` cancels "whatever is running". | `ModuleSkipControl.cs:15, 18-50` |
| 6 | `ProgressBroadcaster` holds one `_phase`/`_activity` (last writer wins); counters are `Interlocked`. | `ProgressBroadcaster.cs:23-26, 38-71` |
| 7 | The GUI checklist derives Running/Complete by **parsing the phase text** and assumes one running module. | `LiveScanViewModel.cs:141, 542-568` |
| 8 | One global "Skip module" button, enabled only when `_runningModuleId` is set. | `LiveScanViewModel.cs:883-900`, `LiveScanView.axaml:32` |
| 9 | `ModuleChecklist` has per-row `IsRunning` but **no XAML binds it**. | `LiveScanViewModel.cs:35-54` |
| 10 | `EphemeralFactStore` is thread-safe (one gate, 2,000-row chunks); `All()` returns insertion order — concurrency would **interleave** modules. | `EphemeralFactStore.cs:34, 98-122, 163-192` |
| 11 | `FootprintLog` is a `ConcurrentQueue` (chronological). `FootprintBudget` groups by (module, kind, template), not position; the report filters by `Kind`. No contiguity assumption. | `FootprintLog.cs:39-46`, `ReportBudget.cs:~378-384`, `report-template/src/main.js:303` |
| 12 | `ScanMemo` is `ConcurrentDictionary<string, Lazy<object>>`; the `$MFT` index `Lazy` (ExecutionAndPublication) makes concurrent first callers block on one build. | `CollectionContext.cs:277`, `WindowsRawVolumeReader.cs:1706-1719` |
| 13 | Each module opens its own `WindowsRawVolumeReader`/`FileStream`; only finished index dictionaries are shared. | `WindowsRawVolumeReader.cs:136-211` |
| 14 | `BuildIndexes` takes no cancellation token — skipping the module that triggered it doesn't abort the build (already true today). | `WindowsRawVolumeReader.cs:1738` |
| 15 | Some collectors are synchronous inside `CollectAsync` (DeletedFileRecovery runs tiers inline) — a scheduler must `Task.Run` them. | `DeletedFileRecoveryModule.cs:36-40, 94-98` |
| 16 | Collectors cannot see each other's facts; the only links are `ScanMemo` and `ModuleIdsInRun` (set membership). | `CollectionContext.cs:44`; `LinuxLiveIocCollector.cs:380`, `LinuxPodmanCollector.cs:56`, `WindowsLiveIocCollector.cs:332` |
| 17 | "Superseded" is decided before the loop, order-independent. | `ScanRunner.cs:335-345`; `WindowsEventLogsModule.cs:38` |
| 18 | Mutable statics are benign: `JournaldCollector._accounts`/`LinuxAuditCollector._accounts` (`??=`), `VirtualMachineCollector._registriesSeen` (`[ThreadStatic]`), `FileCategoryEngine.PatternCache` (concurrent), `SystemPathExclusions.OutputDirCache` (locked). | `JournaldCollector.cs:456`, `LinuxAuditCollector.cs:880`, `VirtualMachineCollector.cs:29-30`, `FileCategoryEngine.cs:482`, `SystemPathExclusions.cs:124-150` |
| 19 | `ProcessRunner` is stateless; every spawn is footprint-logged with its PID. | `ProcessRunner.cs:30-66` |
| 20 | Scratch dirs are GUID-unique. | `ArtifactTierRunner.cs:57-60`, `MacDeletedCollector.cs:1005` |
| 21 | `--output` writes use distinct names (RAM image, `carved/`, page/hiber export, minidumps, screenshot, snapshot mount) but **two free-space checks** on the same destination would race: `MemoryAcquirerRunner.cs:114`, `PageHibernationExportCollector.cs:188`. | as listed |
| 22 | **Hazard concurrency newly exposes:** this run's output folder is only recognised as "ours" by `facts.json`+`report.html` written at the END (`SystemPathExclusions.cs:120, 146`); macOS/Linux File Category does not exclude `context.OutputDirectory` (`FileCategoryEngine.cs:225-240`). In parallel a walker could hash a growing RAM image or recurse into a FileVault snapshot mount under `--output`. Today registry order hides it. ContentExtraction already excludes it (`ContentExtractionModule.cs:161`). | as listed |
| 23 | Licence re-verified per module at dispatch, on the loop thread. | `ScanRunner.cs:356-362` |
| 24 | `ModulesRun` is appended as modules finish; a test pins **registry order**. | `ScanRunner.cs:418, 441, 465`; `KeywordHashPipelineTests.cs:123-126` |
| 25 | No RAM gateway doc requires RAM first; the registry puts it **6th** — five modules' tool activity is already in today's image. | `ModuleRegistration.cs:22-27`; `docs/gateways/ram-acquisition*.md` |
| 26 | Analyzers run sequentially over one snapshot and never read each other's findings. The `MachinePostureAnalyzer` registration comment ("must see a fully populated store") is stale. | `ScanRunner.cs:496-505`, `MachinePostureAnalyzer.cs:45`, `ModuleRegistration.cs:49-51` |

## 2. Options

**A — Scheduler with resource classes + volatile-first wave (RECOMMENDED).** Cap `maxParallelModules` (default 4, `--parallel-modules N`); each module declares which shared resources it holds this run; holders of the same resource never overlap; physical RAM runs alone first. Hides light modules behind the slowest; one heavy at a time; serialized bulk writes to the (often USB) output; better order of volatility than today (§1 #25); `--parallel-modules 1` is an exact escape hatch. Cost: ~150 lines of Core, small per-module declarations, a GUI change; RAM-first costs ~10 s on Ubuntu vs C.

**B — Flat `Parallel.ForEachAsync`, cap N, no classes.** Smallest diff. Rejected: whole-volume walks can overlap (multi-GB peaks this codebase already fought, `ScanRunner.cs:533-539`), RAM overlaps disk-heavy work and every spawner, the two capacity checks race.

**C — A without the volatile-first wave (RAM overlaps as ordinary BulkOutput).** Fastest with `--capture-ram` (Ubuntu ~40 s vs ~50 s), but the memory image then contains sibling heaps, page cache and child processes live during capture — disclosed, but a worse evidentiary posture.

## 3. Design (Option A)

### 3.1 Resource declaration — `ICollectorModule.cs` (default interface member, like `LabOnly`/`SupersededBy` at `:31, :48`)

```csharp
[Flags] public enum ModuleLoad { None = 0, VolumeScan = 1, BulkOutput = 2, VolatileFirst = 4 }
ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.None; // per run: depends on opt-ins
```

| Module | `LoadFor` | Why |
|---|---|---|
| `crossplatform.ramacquisition` | `CaptureRamOptIn && HostOs != MacOS` → `VolatileFirst \| BulkOutput`, else `None` | physical image writes GBs; macOS path is logical only (`RamAcquisitionModule.cs:100-114`) |
| `crossplatform.deletedfiles` | `VolumeScan` | full `$MFT` / ext4 journal walk |
| `crossplatform.carving` | `VolumeScan \| BulkOutput` | raw surface + `carved/` |
| `crossplatform.contentextraction` | `VolumeScan` | whole-target walk + OCR |
| `windows.artifacts.lab` | `VolumeScan` (+ `BulkOutput` with `RecoverMemorySwapFilesOptIn`) | `$MFT` timeline ~760 MB; pagefile/hiberfil export |
| `macos.artifacts.lab`, `linux.artifacts.lab` | `VolumeScan` | conservative; loosen per module from measurement |

Everything else stays `None` (osmetrics and windows.artifacts read targeted files; a needed full index is shared via the `ScanMemo` `Lazy`).

### 3.2 Scheduler — `ScanRunner.cs`, replaces `:347-478`

1. **`CollectOneAsync(...)`** = today's loop body moved (try, four catch arms, finally, silent-zero disclosure, credit), returning `ModuleRun?`, with: a **per-module** `published` set + lock (locals — fixes §1 #3); a per-module context `baseContext with { PublishFacts = …, Progress = progress.ForModule(id, name) }` — requires `CollectionContext` `sealed class` → `sealed record` (`CollectionContext.cs:8`; `ScanMemo`/`DisclosedSidecarBinaries` stay shared by reference); footprint lines "Collector 'X' started at T (running concurrently with: A, B)" / "finished at T".
2. **`RunCollectorsAsync`** dispatcher on the runner's thread: wave 0 runs `VolatileFirst` modules one at a time alone; wave 1 greedily starts pending modules in registry order while `running.Count < cap` and the candidate's load doesn't overlap the running union on `VolumeScan|BulkOutput`; licence re-verify stays at dispatch, single-threaded; `Task.Run(() => CollectOneAsync(...))` (sync-bodied collectors must not block the loop); phase = "Collecting: A · B · C"; `await Task.WhenAny`, store result by registry index.
   - **Cancel:** if a completed task throws (only a scan-wide cancel escapes), `await Task.WhenAll(running)` ignoring results, then rethrow — the termination disclosure (`ScanRunner.cs:685`) lands only after every collector stopped touching the target.
   - **Determinism:** `ModuleRun?[] slots` by registry position → `modulesRun` in order (keeps `KeywordHashPipelineTests.cs:123`).
   - **Default cap 4.** *Superseded by operator decision 2026-09-27:* when `--parallel-modules` is not passed, a read-only media probe (`StorageMediaProbe`, injected as `RotationalMediaProbe`) gives a rotational target disk cap 1; SSD or undetectable → 4. The cap used and why goes in a footprint line and `ScanSettings.Describe`.
   - New `RunAsync` parameter on both overloads (`ScanRunner.cs:44-96, 98-154`): `int maxParallelModules = 4`; CLI flag in `Program.cs`; GUI uses the default.

### 3.3 Fact order
`OrderByModule(facts, registryIndex)` — stable sort on registry index (analyzers after collectors, unknown ids last, relative order kept) at both `factStore.All()` sites (`ScanRunner.cs:499` analyzer snapshot, `:568` output). `facts.json` keeps a sequential-looking module grouping; CarvedName correlation and `DropSystemNoise`'s rescue (`:950-1006`) see the same order regardless of completion. **The footprint log is NOT reordered** — interleaving is the chronological truth.

### 3.4 Progress — `ProgressBroadcaster.cs` (no change to `ScanProgress` shape; CLI printer `Program.cs:679-685` untouched)
`ForModule(id, displayName)` returns a child: `ReportItems/Hits` forward to the parent's `Interlocked` counters; `SetActivity(a)` sets `_running[id] = a` and parent `_activity = "{name}: {a}"`; `SetPhase` from a collector is treated as `SetActivity`; `EndModule(id)` in `CollectOneAsync`'s `finally`; `RunningModules` snapshot is **pulled** by the GUI each tick (keeps `LiveScanViewModel.cs:795-806`).

### 3.5 Skip — `ModuleSkipControl.cs`
`_current` → `Dictionary<string, CancellationTokenSource>` under `_gate`; `Begin(moduleId, token)`, `End(moduleId, cts)`; `RequestSkip(moduleId)` cancels only that module, false if not running. The zero-arg `RequestSkip()` is **removed** (ambiguous with N running); update its callers (`LiveScanViewModel.cs:894`, `ScanRunnerModuleSkipTests.cs:79, 111`). Skip disclosure text unchanged.

### 3.6 Hardening that makes order irrelevant
Exclude `context.OutputDirectory` in `FileCategoryEngine`'s walk (`~:240`) and `HighValueHashTargets` (`:72`, next to `IsOwnReportOutput`) — closes §1 #22 even at `--parallel-modules 1`. Nothing else needs changing for thread safety (§1 #18 is benign — say so in the PR).

## 4. GUI (UI.md-compliant) — `LiveScanViewModel.cs`, `LiveScanView.axaml`
- Checklist state from `progress.RunningModules` each `PumpUi` tick (`:644-674`): in set → `Running` + per-row `Activity`; left set → `Complete`; Skipped still decided at the end (`ReconcileModuleChecklist`, `:516-521`). Delete the phase-text parsing (`:542-568`), `_runningModuleId`, `CollectingPhasePrefix`.
- **"Running now" strip** under the headline: rows for `IsRunning` items — module name, its activity line, its live count (`:790-791`), a ghost **Skip** (`CommandParameter="{Binding Id}"`), replaced by "Skipping — waiting for it to stop" while skipping. Live surface → **solid fill, no blur** (UI.md:163, :223). **No per-row spinners or progress bars**, no "3 of 8", no percentages — the one global indeterminate spinner stays.
- `SkipModuleCommand(string id)`, `CanSkip(id)`; per-row `IsSkipping`. Remove the global "Skip module" header button (`LiveScanView.axaml:32`); Cancel stays. Cancelling reads "Cancelling — waiting for N running module(s) to stop".

## 5. Memory and I/O
- At most one `VolumeScan` at a time → one whole-volume fact list + its index; lists become `CollectOneAsync` locals released on return.
- NVMe: overlapping one whole-volume reader with targeted readers is the win. USB-HDD targets may regress on seeks → `--parallel-modules 1`/`2`; the cap is disclosed.
- `BulkOutput` never overlaps → RAM image, `carved/`, pagefile export never compete for the output stick; the two capacity checks cannot race.
- Known contention, not addressed: `EphemeralFactStore.Bind` serializes JSON inside the store lock (`EphemeralFactStore.cs:106-117, 152-154`) — `ponytail:` note, move out of the lock only if profiled on the critical path.

## 6. Forensic soundness
1. What is collected doesn't change (no collector reads another's output; supersede/delegation depend on selection, not order). Verified by §7's real-host comparison vs `--parallel-modules 1`.
2. Live-state artifacts may see sibling activity: liveioc's process/socket/open-file tables can list ForenSight children spawned concurrently (`vmmap`, `system_profiler`, `diskutil`, `lsof`). Truthful, already PID-logged; **disclosed** with one footprint line per run when cap > 1. Optional follow-up: liveioc stamps rows whose parent PID is ForenSight's with `forensight_child=true` (a fact, not a score).
3. Physical RAM: Option A captures it **first and alone** — less tool activity in the image than today (§1 #25). Option C captures while siblings allocate heap (a Windows `$MFT` index is hundreds of MB), churn page cache and spawn processes — displaces residual evidence pages. Disclosed either way; A is the defensible default.
4. Overlapping collection moments are recorded by the per-module start/end footprint lines.
5. Footprint interleaving is a presentation change, not a loss.

## 7. Tests — new `tests/ForenSight.Tests/Functional/ScanRunnerConcurrencyTests.cs` (TCS barriers, every wait time-bounded)

| # | Test | Proves |
|---|---|---|
| 1 | two `None` fakes meet at a barrier | real concurrency |
| 2 | module 1 blocks until module 2 finishes | `ModulesRun` and `facts.json` still registry-ordered |
| 3 | three `VolumeScan` fakes, peak via `Interlocked` | peak 1; same for `BulkOutput`; VolumeScan+BulkOutput *do* overlap |
| 4 | `VolatileFirst` fake | every other start ≥ its end |
| 5 | six fakes, cap 4, then cap 1 | peak ≤ 4; cap 1 = legacy order exactly |
| 6 | racy publish: two fakes publish 10k each from `Parallel.For` and return the same instances | exactly 20k stored (fails on today's shared set) |
| 7 | skip one of N | A credited with skip, published facts kept; B clean; late `RequestSkip("A")` false |
| 8 | cancel all | every fake's `finally` ran before `RunAsync` throws; termination disclosure last (extend `CancelledScanFootprintTests.cs`) |
| 9 | one fake throws mid-publish of another | other's facts complete; thrower credited per existing rules |
| 10 | progress child | totals add up; `RunningModules` shows ids/activity; ids leave on end |
| 11 | `ScanMemo` race | factory runs once |
| 12 | update `ScanRunnerModuleSkipTests.cs` | id-keyed API |
| 13 | integrity: `MultiCollectorCliIntegrityTests` at default and `--parallel-modules 1` | same (module, sub-artifact, fields) multiset for non-volatile modules; no writes outside `--output`; start/end lines; no socket |
| 14 | output exclusion | File Category never emits a growing file inside `--output` |
| 15 | GUI VM (`PumpForTest`) | two running rows; `SkipModuleCommand("A")` flips only A; leaving the set → Complete |

**Real-Host Verification Gate:** all three hosts, Live Triage template twice (`--parallel-modules 1` vs default): per-sub-artifact counts must match except inherently volatile ones (process/socket tables, memory stats); paste wall times; Windows Lab sweep peak private bytes must not exceed sequential by more than one light module's share.

## 8. Step 4 — macOS `vmmap` and `getattrlistbulk`
- **vmmap:** at most 5 targets (`MaxVmmapTargets`, `MacOsVolatileStateCollector.cs:34`), strictly serial (`:198-234`), 3-5 s each. Change to `await Task.WhenAll(pids.Select((pid, i) => MapOneAsync(pid, i)))` (already bounded at 5), results into a `Fact?[]` by index to keep RSS-descending order. Expect Process Memory Map ~15-25 s → ~5 s, RAM module → ~8 s (liveioc 14 s becomes the macOS critical path). Real-Host Gate: confirm 5 concurrent `vmmap`s neither slow down nor fail.
- **`getattrlistbulk`: DECLINED.** The walk measured ~3 s and hides behind the 14-19 s critical path under A; P/Invoke under NativeAOT, a second enumeration path to keep correct against hostile names and the firmlink split, and a new verification burden for zero wall-clock gain. Revisit only if a walk becomes the critical path, measured first.

## 9. Out of scope / follow-ups
- Analyzer overlap (`Task.WhenAll`, findings appended in registry order) — safe (§1 #26); do it after the sidecar double-hash fix (done 2026-09-27, `SidecarDigests`) re-profiles; fix the stale `ModuleRegistration.cs:49-51` comment then.
- Windows `$MFT` read speed: after A the Windows floor is one full-index build (66.5 s read + 26.4 s parse) + deletedfiles' walk. The `$I30` single-path walk (branch `wip/ntfs-dir-walk`) removes it from osmetrics, but deletedfiles still needs the full table — larger sequential reads are a separate plan.
- Rotational-media auto-detection; liveioc `forensight_child` field.

## 10. Operator decisions needed before implementation
1. **Option A (RAM first and alone) or Option C (RAM overlaps)?** Recommended: A.
2. **Default cap 4 with `--parallel-modules 1` as the escape hatch**, or keep Live Triage sequential by default until the Real-Host Gate passes?
3. **Accept that liveioc tables may list ForenSight child processes from sibling modules** (disclosed per run), or put liveioc in the first wave (strict order of volatility, ~+14 s macOS, ~+3 s Windows)?

## 11. Implementation order (each step builds and passes the suite)
1. §3.6 output-folder exclusion + test 14.
2. `CollectionContext` → `record`; per-module publish state + per-module context inside the still-sequential loop, extracted as `CollectOneAsync`; test 6 passes at cap 1.
3. `ProgressBroadcaster.ForModule`/`RunningModules`; id-keyed `ModuleSkipControl`; tests 7, 10, 12.
4. `ModuleLoad` + `LoadFor`, the scheduler, order restoration, `--parallel-modules`; tests 1-5, 8, 9, 11, 13.
5. GUI strip + per-row skip; test 15.
6. vmmap in parallel (§8).
7. Real-Host Verification Gate on macOS, Windows and Ubuntu; record numbers in `docs/*-VM-PROGRESS.md`.

## 12. Risks
| Risk | Mitigation |
|---|---|
| Hidden shared state in a collector | tests 6 and 13, real-host count comparison vs `--parallel-modules 1`, the escape hatch |
| Skipping the module that triggered the `$MFT` build still waits (up to ~90 s) | unchanged from today (§1 #14), disclosed; a cancellable build is separate |
| A "light" module turns out heavy | declarations measured per module; peak private bytes is a gate item |
| USB-HDD target slower in parallel | `--parallel-modules 1`; cap disclosed |
| Store lock contention | §5 `ponytail:` note; measure first |
| GUI thread load with N activity lines | pulled at ~2.5 Hz from a snapshot, never pushed per event |

**Critical files:** `ScanRunner.cs`, `CollectionContext.cs`, `ProgressBroadcaster.cs`, `ModuleSkipControl.cs`, `LiveScanViewModel.cs`. **Also:** `ICollectorModule.cs`, `LiveScanView.axaml`, `MacOsVolatileStateCollector.cs`, `FileCategoryEngine.cs`, `HighValueHashTargets.cs`, the `LoadFor` declarations in RamAcquisition/DeletedFileRecovery/Carving/ContentExtraction/`*ArtifactsLab`, `Program.cs`, `ScanRunnerModuleSkipTests.cs`.
