# Handoff: correlation engine + activity heatmap (updated 2026-10-17, end of session 2)

**Read this first in a new chat.** Then read the approved gateway in full: `docs/gateways/correlation-engine.md`.
Then CLAUDE.md.

## Where things stand

- **Gateway approved (2026-10-17).** It covers the research, design, 31 named playbooks plus 4 generic layers, the activity heatmap, the build phases, verification, and a plain-English summary (§7).
- **P1 is IN PROGRESS on branch `feature/correlation-engine-p1`.** It is not merged to main. Nothing on it has been through test-engineer, code-reviewer or security-auditor yet.
- **The demo visuals** live on branch `demo/correlation-findings` (`demos/correlation-dashboard/v3-findings`). Read them with `git show`. Never merge that branch. The real page gets built in `src/report-template` in P4.

### P1 progress: done

| Piece | State | Files |
|---|---|---|
| Keep-cited Core predicates (core-backend) | **Done, tested.** `ReportBudget.FindingRefsField = "finding_refs"` (public const); `IsFloor` ends `\|\| IsCited(fact)`; `internal static IsCited`; `DropSystemNoise` keeps a cited noise row whatever its stamp, counted and disclosed in the footprint. 3 new tests; the 65 tests in the related classes pass | `Core/ReportBudget.cs:66-67, :363-367`; `Core/ScanRunner.cs:1597-1607, :1649-1656`; `NoiseDropScoredFloorTests.cs`; `NoiseAndBudgetTests.cs` |
| Global standards, docs half | **Done.** CLAUDE.md "Correlation projection" row; per-module back-fill table (19 modules, all ☐) | `CLAUDE.md`; `docs/MODULE-INTELLIGENCE-PASS.md` ("Back-fill — Correlation projection") |
| Sub-artifact briefs | **Edited, unreviewed.** +61 lines: the 4 missing (Account Changes, Log Tampering, RDP Sessions, Task Events) + 3 new (Correlated Finding, Activity Day, Correlation Coverage). `template.html` rebuilt and copied | `sub-artifact-briefs.json`; `Core/Resources/template.html` |

### P1 progress: partial (analyzer-dev was stopped mid-task by Priyanshu)

The engine was written in one go and **builds clean**, with 5 smoke tests passing (`CorrelationEngineSmokeTests`). It has **not** been run against a real capture, and the full §6 suite does not exist yet.

| File | Lines | What is in it |
|---|---|---|
| `common/JoinKeys.cs` | 118 | `PathKey`, `VolSerial`, `Sid` |
| `analyzers/CorrelationTable.cs` | 448 | Projections, `Playbook` record (P2 adds rows at `:144`), Account abuse playbook, `NotAnAct` (`:363`), `Deferred` = "deferred to W2 (P5)" (`:391`), `Coverage` enum, cap 50 per rule |
| `analyzers/CorrelationEngine.cs` | 1166 | `Observe`/`Finish`, `RunPlaybook` (L1), `BuildChains` (L2 union-find), `BuildSignalGroups` (L3), `QuietHours` + `FindBursts` (L4), `UnlinkedFact` (L5), `CoverageFact`, `ActivityFacts` (96 quarter-hours per account × UTC day), `StepsJson`, `finding_refs` stamping via `Apply` |
| `analyzers/AnalysisPostPass.cs` | modified | Correlation runs LAST, after FrequencyStacker |
| `analyzers/OsArtifactRiskAnalyzer.cs` | modified | Quiet-hour constants `private` → `internal`, so correlation reuses them (decision 2) |
| `common/FileCategoryCatalog.cs` | modified | `internal static BuiltIn()` for catalogue program names |
| `tests/.../Functional/CorrelationEngineSmokeTests.cs` | new | 5 smoke tests |

**When stopped**, analyzer-dev was profiling real field names per Windows sub-artifact from the biggest sweep under `vm-results/windows/*` plus event-log lab output. So the projection table's field names are **not yet checked against real data**. That is the first thing to finish.

**Left to do in P1:**
1. Check every Windows projection's field names against `vm-results/windows/*/facts.json`.
2. Run the engine over those captures with a throwaway scratchpad harness. Report finding counts, coverage statuses, Activity Day totals vs projected rows, and `Finish()` time. A clean VM must give **zero High findings**.
3. Banned-words pass over every emitted string (DESIGN-BRIEF list; find it on `demo/correlation-findings`).
4. Fill in the back-fill table statuses in `MODULE-INTELLIGENCE-PASS.md` from the projection tally.
5. Then the gates: test-engineer → code-reviewer → security-auditor. Fixes go back to analyzer-dev (core-backend for Core). Then merge to main.

## Decisions made (do not re-ask)

1. **Severity** is rule-based, with no numeric score.
   - Medium by default.
   - High only when a step is already High, or when every link is a SHA-1 or SID identity.
   - Correlation never emits Critical.
2. **Unusual hour** reuses the App Usage quiet-hour rule (`OsArtifactRiskAnalyzer.cs:240-244`).
3. **Correlation is built first.** The speed work (parallel analyzers, the 88 s read-back, the analysis tail) is P6.
   - **Amended by Priyanshu, 2026-10-17:** the analyzer speed work (gateway §5, steps **6a profile** and **6b parallel analyzers**) may run **in parallel** with P1/P2, on its own branch. It touches different code (the analyzer loop at `ScanRunner.cs:484`, `EphemeralFactStore.cs:168`, `MachinePostureAnalyzer.cs`). Correlation runs in `AnalysisPostPass`, not in that loop, so the two do not collide. **6c, the analysis tail, waits** until the correlation engine is merged, because it moves `Observe` behind the collectors.
4. **The first wave is Windows**: the 5 demo findings plus 12 more playbooks plus every generic layer. macOS and Linux follow in W2.
5. **Correlate anything suspicious**, not just the 5 demo findings: the full 31-playbook catalogue, and generic layers for patterns no playbook names.

## Agents, and paste-ready briefs

Agents die with the chat, so relaunch them from these briefs. Order:
- **Track A (correlation):** analyzer-dev resumes P1 → test-engineer → code-reviewer → security-auditor.
- **Track B (speed, in parallel):** perf-engineer 6a → core-backend 6b → test-engineer → code-reviewer → security-auditor.

Every brief carries the standing rules: ONE-LINE code comments; no commits (the main session commits); no Claude co-author line; collectors untouched; no network; no files written outside the scratchpad.

### A1. analyzer-dev: finish P1

> You are in `/Users/priyanshu/Desktop/Forensic Tool/ForenSight` on branch `feature/correlation-engine-p1`. Do not commit or switch branches. ONE-LINE code comments only.
> Read `docs/gateways/correlation-engine.md` (approved) in full, `docs/HANDOFF-CORRELATION-ENGINE.md` ("P1 progress"), and CLAUDE.md §1b, §2a, §2c, §4. A previous analyzer-dev already wrote `common/JoinKeys.cs`, `analyzers/CorrelationTable.cs`, `analyzers/CorrelationEngine.cs` and the AnalysisPostPass wiring. It builds, and 5 smoke tests pass. Read all of it before changing anything. Don't rewrite it.
> Finish P1:
> (1) Verify every Windows projection's field names against the real captures `vm-results/windows/*/facts.json`, using jq over the largest sweep plus the event-log lab output. Fix any mismatch. Remember the §1b traps: never key on event-log `user_sid`; the actor is `data_SubjectUserSid`.
> (2) Write a throwaway harness in the session scratchpad that feeds those captures through `AnalysisPostPass`. Report finding counts per layer, coverage statuses, Activity Day totals vs projected-row counts (they must be equal), and `Finish()` time and allocations. A clean VM gives zero High findings.
> (3) Run the DESIGN-BRIEF banned-words list (on branch `demo/correlation-findings`) over every string the engine emits.
> (4) Give the projection tally (projected / not-an-act / deferred) per module, so the main session can fill in the back-fill table.
> (5) Confirm every gateway §3.8 item: fields, `steps` JSON, `finding_refs` via `ReportBudget.FindingRefsField`, deterministic ids and sort, cap 50 disclosed, Coverage fact, and a footprint line for unknown sub-artifacts.
> Build `dotnet build ForenSight.sln -c Release`. Run the full `dotnet test tests/ForenSight.Tests -c Release` and report any regression. Report back with numbers, and list any gateway point you could not honour.

### A2. test-engineer: the §6 suite

> Branch `feature/correlation-engine-p1`. Don't commit. Read `docs/gateways/correlation-engine.md` §6 and the engine files. Use SYNTHETIC facts only.
> Write xUnit tests for:
> - **Account abuse:** the positive case, plus negatives for OOBE creation (subject not human, or equal to the target), a noise-marked anchor, out-of-order steps, and steps with different join values (the Hayabusa traps).
> - **Account-only links:** an account-only link between common kinds must not form.
> - **Determinism:** shuffle the input, expect byte-identical output.
> - **Keep-cited:** a cited fact survives `DropSystemNoise` and `ReportBudget`, end to end.
> - **Tripwire:** every `sub-artifact-briefs.json` key is projected, not-an-act or deferred. The test fails on any unknown key, and counts the deferred ones.
> - **Banned words** over every emitted string.
> - **Quiet hours:** a fixture shared with the future JS version (put it under `tests/fixtures/`), with the thresholds read from `OsArtifactRiskAnalyzer`.
> - **Quarter-hour bucketing** in +05:30 and +05:45.
> - **Playbooks-off completeness:** with every playbook disabled, every planted chain still surfaces in L2 or L3.
> - **L2 guards:** a hub such as explorer.exe never merges two chains, and an account never bridges them.
> - **L5:** every Medium+ input signal ends up in a finding or in Unlinked.
> - **Replay** over `vm-results/windows/*/facts.json`, skipped when absent: zero High findings on a clean VM.
> - **Integrity:** the forensic-integrity suite still passes, so correlation must not write files or open sockets.
> Run them and report the output.

### A3. code-reviewer / A4. security-auditor

> Review (or audit) the diff of `feature/correlation-engine-p1` against `main`, measured against `docs/gateways/correlation-engine.md`.
> - **Reviewer:** correctness of joins and ordering, determinism, severity (never Critical; High only by decision 1), the declined-#23 boundary (time never creates a link), and over-engineering inside the 1,166-line engine.
> - **Auditor:** zero footprint, no network, no writes, untrusted field values (paths, command lines, SIDs) safely handled in titles and the `steps` JSON, the footprint-disclosure completeness, and the keep-cited predicate not becoming a way to smuggle noise into the report.
> Report findings ranked by severity. Don't edit code.

### B1. perf-engineer: 6a, profile (parallel track)

> You are in `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`. Create and work on branch `feature/parallel-analyzers` from `main`. Do not commit.
> Read `docs/gateways/correlation-engine.md` §5 in full, and `docs/HANDOFF-SCAN-PIPELINE-PERF.md`. Baseline: `reports/lab-timing-2` (macOS Lab, 826,156 facts). Profile and explain, with measurements:
> (a) why the fact snapshot read-back takes 87.7 s although deserialisation is already parallel (`EphemeralFactStore.cs:168`, `ScanRunner.cs:484` area);
> (b) why Machine Posture takes 8.7 s to find nothing.
> Propose fixes with expected gains. Don't change behaviour. `facts.json` SHA-256 must stay identical on the same input. Report peak memory too, against the ~4 GB ceiling (`ScanRunner.cs:651`).

### B2. core-backend: 6b, parallel analyzers (after B1 reports)

> Branch `feature/parallel-analyzers`. Don't commit.
> Per gateway §5 step 6b: `ScanRunner.cs:484` runs analyzers one at a time. Start them all at once over the same immutable snapshot, keeping per-analyzer containment and timing. Collect each analyzer's findings into its own slot, then append them to the store **in registry order**, as collectors do (`:447`). `ScanMemo` is already a `ConcurrentDictionary<Lazy>`.
> Apply B1's accepted fixes.
> Prove that `facts.json` SHA-256 is identical before and after on the same input. Measure peak memory. Write a new `reports/lab-timing*` baseline.
> Update CLAUDE.md's "Parallel scan" row to cover analyzers. Don't touch `AnalysisPostPass` or any correlation file.

## After both tracks

- Merge track A to main when green. Merge track B after it, and re-check the `facts.json` byte-identity on the merged result.
- Then **P2**, the rest of W1 (§3.4b): the other 4 demo findings, 12 more Windows playbooks, and VM seeding in `tools/vm-seed/seed-windows.ps1`.
- **P2 ends with ONE elevated Windows VM sweep** that verifies every seeded scenario (gateway §6, "Real-Host Verification Gate"). Log the results in `docs/WINDOWS-VM-PROGRESS.md`.
