# Handoff: correlation engine + speed work (updated 2026-10-17, end of session 3)

**Read this first in a new chat.** Then read the approved gateway in full, `docs/gateways/correlation-engine.md`, and then CLAUDE.md.
- Readable web version of the gateway (private to Priyanshu): https://claude.ai/artifact/7A1K1iqv4Ljo4tyqska6tF
- The markdown file is the source of truth.

**Every agent was stopped on purpose at the end of session 3.** Nothing is running and nothing from this session is committed. All work is on disk in two places:

| Track | Where | Branch |
|---|---|---|
| A, correlation | main checkout `/Users/priyanshu/Desktop/Forensic Tool/ForenSight` | `feature/correlation-engine-p1` (last commit `90f3134 wip`) |
| B, speed | worktree `/Users/priyanshu/Desktop/Forensic Tool/ForenSight/.claude/worktrees/agent-aa2a4dad0111ff3f9` | `feature/parallel-analyzers`, cut from `main` |

## Start-of-session checklist

1. Run `git status` in both places and confirm the files listed below are present.
2. Start the watchdog (next section) **before** launching any agent.
3. Relaunch the agents from the briefs at the end of this file. Run Track A and Track B in parallel; they touch different code.

## Watchdog: required while agents run

Priyanshu's rule: *"keep checking if anything is stuck… don't waste my time."*
- In session 3, one agent sat idle for **53 minutes** on a hung `dotnet test`, and the main session only relayed "still waiting" notices. Don't repeat that.
- `tools/agent-watchdog.sh` exits, which wakes the main session, when any `dotnet test` / `dotnet build` / `vstest` / `testhost` process runs longer than N minutes (default 20). It prints the PID, elapsed time and working directory.

**How to use it:**
- Start it with the Bash tool and `run_in_background: true`: `bash tools/agent-watchdog.sh 20`.
- When it fires:
  1. Check the process. Which worktree is it in, and is it actually stuck rather than slow?
  2. Kill **only those PIDs**. Use `kill`, then `kill -9` if the process is in state `U`.
  3. Send the owning agent the correct command (below) with SendMessage.
  4. Restart the watchdog.
- **Also check agents that stop "waiting on background work".** That message means the agent is idle. Look at `ps` immediately; don't wait.
- Stop the watchdog (TaskStop) when no agents are running.

**Why test runs hang:**
- The test suite blocks on inherited stdin.
- Without a filter it also runs the long `Category=Benchmark` tests.

Every brief therefore carries this run command:

```bash
dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null
```

**Standing agent rules, also in every brief:**
- Wait on long runs in the foreground with a timeout. Never start a run in the background and then idle.
- **Never use a broad `pkill` / `killall`.** Kill only your own PIDs. In session 3, analyzer-dev killed another agent's test run this way.
- These tests are known to be flaky under parallel load and pass when run alone: `LinuxUsbHistoryTests.Gzip_bomb_*`, `LiveScanStatusHeadlineTests.While_running_*`. Rerun any failure on its own before calling it a regression.

## Decisions (do not re-ask)

1. **Severity is rule-based, with no numeric score.**
   - Medium by default.
   - High only when a step is already High, or when every link is a SHA-1 or SID identity.
   - Correlation never emits Critical.
2. **Unusual hour reuses the App Usage quiet-hour rule** (`OsArtifactRiskAnalyzer.cs:240-244`).
3. **Correlation is built first.** The speed work runs in parallel on its own branch.
   - **6c (the analysis tail) waits** until correlation is merged.
   - **6b (parallel analyzers) was DROPPED by Priyanshu on 2026-10-17.** It is worth only about 4 s, because Keyword Hits (49.7 s) dominates. Revisit it only if a later profile shows that 4 s matters.
4. **The first wave is Windows**: the 5 demo findings plus 12 more playbooks plus every generic layer. macOS and Linux follow in W2.
5. **Correlate anything suspicious**: the full 31-playbook catalogue, plus generic layers for patterns no playbook names.

## Track A: correlation (`feature/correlation-engine-p1`, main checkout)

### Done

**P1 core (committed in `90f3134`):**
- `JoinKeys.cs`, `CorrelationTable.cs` and `CorrelationEngine.cs`.
- `AnalysisPostPass` wiring.
- The keep-cited Core predicates (`ReportBudget.FindingRefsField`, `IsCited`, `DropSystemNoise`).
- The CLAUDE.md "Correlation projection" row.
- +7 sub-artifact briefs, with `template.html` rebuilt.

**A1 (analyzer-dev) finished P1 in session 3. Uncommitted:**
- `CorrelationEngine.cs` / `CorrelationTable.cs` fixes:
  1. **Determinism.** The SID-to-name map no longer depends on arrival order. It strips the domain prefix, skips built-in SIDs and keeps the ordinal-smallest name. Shuffled input now gives byte-identical output on all captures.
  2. The USB `connect_times` " (latest N of M)" suffix is stripped, so the newest connect time is no longer dropped.
  3. The Log Tampering item reads `data_Channel` first, which is the log that was cleared.
  4. The 3 engine sub-artifacts (Correlated Finding, Activity Day, Correlation Coverage) were added to `NotAnAct`.
  5. Coverage when the cap is hit now reads "evaluated, 60 found (first 50 kept)".
  6. `Apply` returns early on zero input facts. This fixed the `RamAcquisitionCliIntegrityTests` regression.
- `docs/MODULE-INTELLIGENCE-PASS.md`: back-fill notes filled from the projection tally. Every row stays ☐ until the tripwire test passes.

**A1's measurements:**

| Check | Result |
|---|---|
| Build | 0 errors |
| Full suite (Benchmark excluded) | 4,748 of 4,751 passed, 1 skipped, 2 flaky failures (both pass alone) |
| Field names | Checked against `vm-results/windows/*` (the 6 Sep baselines plus the lab captures): **no mismatch** |
| Replay, 7 captures plus 1 combined | Activity Day totals equal an independent recount on every run. **0 High** on the unseeded captures. The seeded baselines give 2 High (`svchost-helper.exe` / `svchost-update.exe`), raised by an already-High Persistence Path Evasion step, which is correct under decision 1 |
| Timing, 29k-fact capture | `AnalysisPostPass` 485 ms / 53 MB. Correlation `Observe` 124–167 ms / 26 MB; `Finish` 16–24 ms / 2 MB |
| Banned words | 0 hits |
| Registry keys | 175 total: 76 projected, 70 not-an-act, 29 deferred (all macOS/Linux), 0 unknown |

### Open points from A1 (pass these to the reviewer)

- **Verified from collector code only, not from real data:** USB Device History, Recycle Bin, Browser Downloads, Log Tampering, Task Events, and RDP `user_account` / `data_Address`. The captures predate those fields. The P2 VM sweep must prove them.
- ~~Finding ids are ordinal~~ Fixed in A5: ids are a hash of (rule, first act, anchor).
- **The Unlinked finding fact lacks** `first_act_utc`, `accounts`, `sources` and `evidence`. The gateway doesn't require them there.
- **Hot spot:** Process Execution costs about 38 µs and 15 KB per fact (4104 script blocks through the command-pattern scan). The 1M-fact target (under 5 s, under 200 MB) is unmeasured; P3 settles it.
- **`crossplatform.carving` has no table row.** Its `Carved File` is a stale name with no emitter.
- **`linux.containers.lab :: File Hash` needs its own row.** It is projected only under `crossplatform.filecategory`. Fix in W2.
- **Banned words in data:** titles embed record values, so a file literally named "support.exe" can contain a banned word. That is data, not engine wording.

### A2 (test-engineer): STOPPED part-way. Resume it

The §6 suite is not finished. On disk, untracked:
- `tests/ForenSight.Tests/Functional/CorrelationKit.cs` (165 lines, a shared synthetic-fact builder)
- `tests/ForenSight.Tests/Functional/CorrelationAccountAbuseTests.cs` (13 tests)

Neither has been confirmed to compile or pass. The relaunched A2 must read them first and build on them.

### A5 fixes done (analyzer-dev, 2026-10-17, after the A3 review and the A4 audit)

Operator decisions applied:
- **RID 500 is a human creator.** `JoinKeys.IsHumanSid` accepts RID 500 and RID 1000 or more; the gateway §3 guard line is amended; the old negative test is now a positive one.
- **Finding ids come from (rule, first act, anchor).** `COR-X#<8 hex>` is a SHA-256 prefix of that tuple; a true collision gets `.2`, `.3`. Findings are deduplicated per (rule, anchor, first act) first (C7). An earlier finding no longer renumbers a later one; shuffled input is still byte-identical.

Review and audit items fixed (B1, B2, C1, C2, C5, C6, C7, M1, M2, L1 to L6, the ponytail cleanups and the test fixes): the per-finding status is in the A5 report. Notable behaviour changes:
- Link strength is derived from the join slot (`CorrelationTable.LinkOf`); `Step.Link` is gone. An account-only (no slot) step may join only the rare kinds (`AccountLinkAllowed`); no shipped playbook has one yet.
- `BehaviourRules` uses `RegexOptions.NonBacktracking`, except the utility-shadowing rule, whose automaton exceeds the engine's 1000-node limit and keeps the timeout-bounded backtracking engine.
- `LogonFailed` no longer feeds the heatmap or the quiet-hour baseline, and its name never folds into a SID-resolved account (`claimed:` key).
- An item that carries a signal is never a hub; the number of such items is in the footprint.
- **Scope extension, reversible:** Layer 3 now also groups account-created, account-changed and group-changed signals on the account's own SID (two different signals on one SID make a "Several signals" finding). Without it Account abuse could not surface with the playbooks off, which the gateway §6 completeness test requires.
- `CorrelationEngine` has an internal `playbooksOff` constructor parameter (and `Apply(..., playbooksOff)`); the §6 completeness test uses it.
- `AnalysisPostPass.Correlate` wraps the engine: a failure leaves a footprint line and every fact, never a lost scan. Incoming `finding_refs` is stripped from every input fact.

Open after A5:
- A regex timeout cannot be provoked on the NonBacktracking rules, so the "timeout counts as a hit" path and its count have no test; the shadowing rule can still time out in theory.
- `StepsJson`, `UnlinkedFact` and `CoverageFact` keep their `Utf8JsonWriter` loops: the project serializes through the source-generated `ForenSightJsonContext` (NativeAOT), so reflection `JsonSerializer` over dictionaries would add context types for no net saving.
- The A1 open points that need a real VM sweep (USB, Recycle Bin, Downloads, Log Tampering, Task Events, RDP fields) and the 1M-fact benchmark (P3) are unchanged.

### Left in Track A, in order

1. ~~A2, A3, A4, A5~~ done (A2 suite finished, review and audit fixes applied, see above).
2. The main session commits and merges to main.

## Track B: speed (`feature/parallel-analyzers`, worktree)

### B1 (perf-engineer) profile, 6a: done

- **Read-back.** The 87.7 s baseline predates Server GC (`fae18ad`, landed one minute after the baseline run). It was GC pauses, 62–89% of the time, not parsing. Under Server GC, `All()` takes about 8–13 s on 826k facts.
- **Machine Posture.** It makes 15 full passes (`Where().ToList()` per indicator) plus a watchlist pass that allocates per fact. The fix is one fused pass, about 1–1.5 s.
- **Memory.**
  - The store plus the snapshot already reach about 4.0–4.1 GB peak footprint at 826k facts, against the ~4 GB ceiling.
  - Interning field keys cut the full-scale peak from 4.01 to 3.31 GB.
  - A 4 GB Windows machine is at risk without this fix.
- **GUI risk.** The GUI's Server GC with DATAS (`GarbageCollectionAdaptationMode=1`) had one unconfirmed 51 s `All()` on a starved host. It needs a re-time on a quiet machine.
- The benchmark `tests/ForenSight.Tests/Functional/SnapshotAndPostureBenchmarkTests.cs` is `Category=Benchmark`:
  ```bash
  FORENSIGHT_BENCH_FACTS=830000 DOTNET_gcServer=1 dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~SnapshotAndPostureBenchmarkTests" < /dev/null
  ```

### B2 (core-backend): STOPPED before reporting. Code written, unverified

Uncommitted in the worktree:

| File | Change |
|---|---|
| `src/ForenSight.Core/EphemeralFactStore.cs` | `All()` reads `fields_json` as UTF-8 bytes into `Utf8JsonReader`. It also interns module / sub-artifact / field keys, presizes each dictionary from the last row shape per sub-artifact, and caches the enum lookups. `ToFact` is now `internal` |
| `src/ForenSight.Modules/analyzers/MachinePostureAnalyzer.cs` | Single-pass rewrite |
| `tests/.../EphemeralFactStoreReadBackTests.cs` (3 tests) | Pins the new read-back behaviour |
| `tests/.../MachinePostureSinglePassTests.cs` (3 tests) | Pins the Posture rewrite |

`native/winram/build.cmd` shows as modified, but it is **line endings only** and not ours. Never commit it. Restore it with `git checkout -- native/winram/build.cmd` in the worktree.

**Not done:**
- The full suite run.
- Before/after benchmark numbers.
- **The `facts.json` SHA-256 byte-identity proof.**
- The GUI DATAS re-time.
- A new `reports/lab-timing-3` baseline.

### Left in Track B, in order

1. **B2 resumed**: verify and finish (brief below).
2. test-engineer.
3. code-reviewer.
4. security-auditor.
5. Merge to main **after** Track A. Re-check `facts.json` byte-identity on the merged result.

## After both tracks

- **P2**, the rest of W1 (§3.4b):
  - the other 4 demo findings;
  - 12 more Windows playbooks;
  - VM seeding in `tools/vm-seed/seed-windows.ps1`.
- **P2 ends with ONE elevated Windows VM sweep** that verifies every seeded scenario plus the code-only field names above. Log it in `docs/WINDOWS-VM-PROGRESS.md`. This needs Priyanshu to switch on the Windows VM.
- Then 6c (the analysis tail), P3 (the 1M-fact benchmark) and P4 (the report page).

---

## Paste-ready agent briefs

Every brief carries the standing rules: ONE-LINE code comments; no commits (the main session commits); no Claude co-author line; collectors untouched; no network; no files written outside the repo and the session scratchpad. **Start the watchdog first.**

### A2. test-engineer: finish the §6 suite (resume)

> You are in `/Users/priyanshu/Desktop/Forensic Tool/ForenSight` on branch `feature/correlation-engine-p1`. Do not commit or switch branches. ONE-LINE code comments only. No Claude co-author lines. Collectors untouched. No network. Write files only in the repo test tree and the session scratchpad. Never touch `.claude/worktrees/`. NEVER use a broad `pkill`/`killall`; kill only PIDs you started. Run the full suite as `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`, in the foreground with a timeout. Known flaky under load (they pass alone): `LinuxUsbHistoryTests.Gzip_bomb_*`, `LiveScanStatusHeadlineTests.While_running_*`.
>
> Read `docs/gateways/correlation-engine.md` §3 and §6, `docs/HANDOFF-CORRELATION-ENGINE.md` (Track A), the engine (`common/JoinKeys.cs`, `analyzers/CorrelationTable.cs`, `analyzers/CorrelationEngine.cs`, `analyzers/AnalysisPostPass.cs`), plus `Core/ReportBudget.cs` (`FindingRefsField`, `IsFloor`, `IsCited`) and `ScanRunner.DropSystemNoise`. A previous test-engineer was stopped part-way. It left `tests/ForenSight.Tests/Functional/CorrelationKit.cs` and `CorrelationAccountAbuseTests.cs`, neither confirmed to compile. Read them first and build on them; don't duplicate `CorrelationEngineSmokeTests`, `NoiseDropScoredFloorTests` or `NoiseAndBudgetTests`. Use SYNTHETIC facts only, except the replay test.
>
> Write and run xUnit tests for:
> - **Account abuse:** the positive case, plus negatives for OOBE creation (subject not a human S-1-5-21 RID≥1000 account, or equal to the target), a noise-marked anchor, out-of-order steps, and different join values (the Hayabusa traps). It is High only via all-SID links and never Critical.
> - **Account-only links:** an account-only link between common kinds never forms.
> - **Determinism:** shuffle the input with several seeds and expect byte-identical serialised output.
> - **Keep-cited, end to end:** a cited fact survives `DropSystemNoise` and `ReportBudget`, and an uncited noise row is still dropped.
> - **Tripwire:** every `src/report-template/src/modules/sub-artifact-briefs.json` key is projected, not-an-act or deferred. It fails on an unknown key and reports the deferred count (expect 29).
> - **Banned words:** use the list at `git show demo/correlation-findings:demos/correlation-dashboard/DESIGN-BRIEF.md` (~line 144; never check that branch out). Check it over every engine-authored string, using neutral planted values.
> - **Quiet hours:** a fixture shared with the future JS version under `tests/fixtures/quiet-hours/`, with the thresholds read from the `internal` `OsArtifactRiskAnalyzer` constants.
> - **Quarter-hour bucketing** in +05:30 and +05:45. Activity Day totals must equal the projected dated-act count.
> - **Cap:** 60 chains → 50 kept, with coverage and the footprint disclosing 60.
> - **Unknown sub-artifact:** produces the footprint line and a Coverage entry.
> - **Playbooks off:** every planted chain still surfaces via L2 or L3. If there is no switch, report the gap; add an `internal` test hook only if it is trivially safe.
> - **L2 guards:** a hub (explorer.exe) never merges two chains, and an account never bridges them.
> - **L5:** every Medium+ input signal lands in a finding or in Unlinked.
> - **Replay** over `vm-results/windows/*/facts.json`, skipped when absent. Expect no Critical, and zero High on the unseeded captures (`windows.eventlogs.lab-*`, `windows.artifacts.lab-*`, `verify/final`). On the seeded baselines, High is allowed only from an already-High step.
> - **Integrity:** correlation writes no files and opens no sockets. Add an assertion if the forensic-integrity suite doesn't already cover `AnalysisPostPass`.
>
> Don't fix production code. Describe any engine bug with a failing test and the exact scenario. Report the tests per file, the pass/fail output, and any gaps.

### A3 / A4. code-reviewer, then security-auditor

> Review (or audit) the diff of `feature/correlation-engine-p1` against `main`, in `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`, measured against `docs/gateways/correlation-engine.md`. Read the "Open points from A1" in `docs/HANDOFF-CORRELATION-ENGINE.md` first. Don't edit code. Never use a broad `pkill`. Test runs use `--filter "Category!=Benchmark" < /dev/null`.
> - **Reviewer:** check the correctness of joins and ordering, determinism, and severity (never Critical; High only by decision 1). Check the declined-#23 boundary: time never creates a link. Decide whether ordinal finding ids are acceptable against gateway §3.8. Look for over-engineering inside the ~1,170-line engine.
> - **Auditor:** check zero footprint, no network and no writes. Check that untrusted field values (paths, command lines, SIDs) are handled safely in titles and in the `steps` JSON. Check that footprint disclosure is complete, and that the keep-cited predicate cannot become a way to smuggle noise into the report.
>
> Report findings ranked by severity.

### B2. core-backend: verify and finish the speed fixes (resume)

> Work ONLY in the git worktree `/Users/priyanshu/Desktop/Forensic Tool/ForenSight/.claude/worktrees/agent-aa2a4dad0111ff3f9`, on branch `feature/parallel-analyzers` (already checked out). Never touch the main checkout. Do not commit or switch branches. ONE-LINE code comments only. No Claude co-author lines. Collectors untouched. No network. Don't touch `AnalysisPostPass` or any correlation file. `native/winram/build.cmd` is a line-ending-only change that isn't ours: run `git checkout -- native/winram/build.cmd` and never commit it. NEVER use a broad `pkill`; kill only PIDs you started. Wait on long runs in the foreground with a timeout. Never start a run in the background and then idle. Full suite: `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`. Known flaky under load (they pass alone): `LinuxUsbHistoryTests.Gzip_bomb_*`, `LiveScanStatusHeadlineTests.While_running_*`.
>
> **Context.** Read `docs/HANDOFF-CORRELATION-ENGINE.md` (Track B), gateway §5, and `docs/HANDOFF-SCAN-PIPELINE-PERF.md`. A previous core-backend was stopped before reporting. It already wrote:
> - the `EphemeralFactStore.All()`/`ToFact` rewrite (UTF-8 bytes into `Utf8JsonReader`, interned keys and names, presized dictionaries, cached enum lookups);
> - a single-pass `MachinePostureAnalyzer`;
> - `EphemeralFactStoreReadBackTests.cs` and `MachinePostureSinglePassTests.cs`.
>
> Read the diff (`git diff`) and build on it; don't rewrite it. Operator-approved scope: the Posture single pass, the cheaper `All()`, and a GUI GC re-time. **6b (parallel analyzers) is dropped; don't implement it.**
>
> **Finish and prove:**
> 1. Build `dotnet build ForenSight.sln -c Release`. Make the new tests pass. Make sure they pin:
>    - Posture verdict, evidence text and order identical to the old multi-pass, using the old logic as an in-test oracle and a fixture with hits in every indicator;
>    - `All()` facts identical to the old STJ deserialiser (keys, key order, values, enums), including nested, escaped and unicode values, JSON `null` and an empty object.
> 2. Run the full suite as above.
> 3. Benchmark before (`main`) and after, at 826k facts:
>    `FORENSIGHT_BENCH_FACTS=830000 DOTNET_gcServer=1 dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~SnapshotAndPostureBenchmarkTests" < /dev/null`.
>    Report `All()` time, GC pause, live bytes per fact and peak footprint, and Posture time, as ranges over several runs (the host is a loaded 8 GB Mac).
> 4. **Prove `facts.json` SHA-256 is identical before and after on the same input.** Use the real CLI if feasible (see how `reports/lab-timing*` were produced in `docs/HANDOFF-SCAN-PIPELINE-PERF.md`). Otherwise serialise the `All()` output through the real report writer on the 826k fixture before and after, and hash it. Say plainly which one you did.
> 5. **GUI GC:** measure `All()` under the GUI's config (Server GC + DATAS, `DOTNET_GCDynamicAdaptationMode=1`) against the CLI's. Recommend whether the GUI should drop DATAS, but don't change the GUI config.
> 6. Write `reports/lab-timing-3` only if you produce a real end-to-end timing. Don't claim analyzers are parallel anywhere.
>
> Report: a per-file diff summary, before/after numbers with ranges, the SHA-256 comparison (or exactly what substituted for it), the GUI result plus your recommendation, test results, and anything left unverified.

### Operator decision for P2 (2026-10-17): file-system sources join correlation

`$MFT (Deleted)`, `$UsnJrnl`, `File Activity Timeline` and `macOS FSEvents` move out of `CorrelationTable.NotAnAct` and become **corroborating-only** projections (gateway §3.1a). They may fill a step or join a chain on the path key or the MFT reference; they never anchor, never signal, and never count toward Activity Day. Build it in P2 alongside g2, and extend the tripwire and determinism tests to cover them.

## Status at end of session 4 (2026-10-17)

Both tracks are merged to `main` and pushed: Track A as `2f3fc75`, Track B as `109b335`. The full suite on merged `main` passes 4,846, with 0 failures and 1 skipped (Spotlight real-host probe). The `facts.json` byte-identity proof is CI-enforced in `EphemeralFactStoreReadBackTests`. B5 also matched hashes against `main` on the real capture `baseline-20260905T215708Z`, at x1 and x8. 6c (the analysis tail) is now unblocked.

**Next:** P2 (the rest of W1, the file-system corroborating sources from §3.1a, VM seeding), then ONE elevated Windows VM sweep. Still unverified: a real CLI end-to-end timing (`reports/lab-timing-3`), a full-size real capture, and Windows and Linux runs of the speed work.

## Session 5 opener: the real Windows laptop (not the VM)

The operator is switching on the **real Windows laptop**. Reach it over SSH using the recipe in `docs/HANDOFF-SESSION-2026-10-01f.md` "Hosts" (host 172.20.10.2 on the phone hotspot; ask for `ipconfig` if the IP has changed). This is main-session work, not delegated. **Never run `seed-windows.ps1` or any seed script on the laptop.** It is a real machine; seeding stays on the VM.

On the laptop, against merged `main`:
1. **Cross-OS suite.** Run CI's filter (`RequiresBoundMedia!=true&RequiresRealHost!=true`) with a portable SDK under `D:\fs-ci`, from `git archive` source. Recipe: memory `pre-tag-cross-os-suite`. Report any Windows-only failures.
2. **Elevated real-host CLI scan** with a Release `win-x64` publish, output on D:. Then:
   - **Correlation on real data:** expect 0 Critical, and any High explained by decision 1. Check the code-only field names on real rows: USB Device History, Recycle Bin, Browser Downloads, Log Tampering (`data_Channel`), Task Events, and RDP `user_account` / `data_Address`. Check that the correlation footprint lines (caps, hub rule, sidecar disclosure, truncation and timeouts) are present.
   - **Speed work on real data:** a real end-to-end timing. Write `reports/lab-timing-3` and compare it with the last `reports/lab-timing*` baseline.
3. **Clean up `D:\fs-ci`** and every scratch file on the laptop. Log the results in `docs/WINDOWS-VM-PROGRESS.md`, in a laptop section.

Then continue P2 on the Mac. The ONE elevated VM sweep for the seeded scenarios still happens at the end of P2.

## Status at end of session 5 (2026-10-18)

Laptop work done; see the 2026-10-18 section of `docs/WINDOWS-VM-PROGRESS.md` and `reports/lab-timing-3/TIMING.md`. No Windows-only test failures. Correlation on real data gave 0 Critical and 0 High, but both linked chains were false positives from a PII bug (Amcache `file_version` read as an IPv4). That bug and the `record_number_range` phone hits are P2 batch 0. USB `volume_serial` is empty on real Windows 11, so the removable-media playbooks need a fallback join. Correlation measured at ~14 µs/fact. The P2 plan is `docs/PLAN-CORRELATION-P2.md`.

## Session 6 opener (read this first)

**State:** `main` is clean and pushed. Nothing is running. The laptop is cleaned up (`D:\fs-ci` deleted, test temp dirs removed). P2 has **not** started, and `docs/PLAN-CORRELATION-P2.md` does **not** exist yet. The planner was stopped while still reading code. Fable is out of credits, so the planner runs on `model: opus` (memory `delegation-workflow`).

**What session 5 established (details in `docs/WINDOWS-VM-PROGRESS.md` 2026-10-18, timing in `reports/lab-timing-3/TIMING.md`, gitignored, Mac only):**
- No Windows-only test failures (4,746 / 3 load-flaky / 2 expected skips).
- Real laptop scan: 300.6 s wall, read-back 1.9 s (speed work holds), Keyword Hits 57.8 s is the tail (PII pass ~27 s, YARA ~27 s of which ~16 s is fixed compile overhead), correlation ~1.7 s per 119k facts (~14 µs/fact → ~14 s per 1M, over target).
- Correlation: 0 Critical / 0 High. Both linked chains are false positives caused by a **PII bug**: Amcache `file_version` quads (`155.0.1.231`) pass `PiiPatterns`' "octet ≥ 100 = address" test. Also `record_number_range` produces `pii:Phone` hits. These are **P2 batch 0** (keyword analyzer, `analyzer-dev`).
- USB Device History `volume_serial` is empty on real Windows 11 (12/12), so the removable-media playbooks need a fallback join (LNK `volume_serial_number`, USB `volume_guid` / `volume_name`).
- There is no correlation sidecar disclosure line when `sidecar/encryption/` is absent. Add a "built-in names only" line.
- Release publish is refused by the Gateway #8 guard (by design). For timing builds use `-c Debug -p:Optimize=true`.

**Seeing correlation visually before P4:** the real page is P4, and only the demo exists (`demo/correlation-findings`, `demos/correlation-dashboard/v3-findings`). `tools/correlation-demo-from-facts.py` rewrites a scratch copy of the demo to show a real scan's chains and Activity Day rows:
```bash
D=<scratch>/demo-real/demos/correlation-dashboard/v3-findings; mkdir -p $D; ln -sfn "$PWD/src" <scratch>/demo-real/src
for f in index.html app.js views.js summary.js; do git show demo/correlation-findings:demos/correlation-dashboard/v3-findings/$f > $D/$f; done
python3 -I tools/correlation-demo-from-facts.py reports/lab-timing-3/LAPTOP-T3/facts.json $D && open $D/index.html
```
The summary tables (What changed / Programs / Endpoints) are blanked because they are fictional (P4b). Undated steps are drawn at the acquisition time.

**Laptop access, if needed again:** `172.20.10.3` (the Mac took `.2` this time; check `arp -a`). Run from D: with a licence minted from `license request` on D:. `-ExecutionPolicy Bypass` is refused by the auto-mode classifier; install the SDK from `https://aka.ms/dotnet/8.0/dotnet-sdk-win-x64.zip` + `Expand-Archive` instead. The T7 already holds a matching sidecar at `E:\ForenSight\sidecar`; `robocopy` it to D:, because the hotspot ran at ~130 KB/s.

### Paste-ready brief: P2 planner (`Plan`, `model: opus`, background)

> You are the PLANNER for phase P2 of ForenSight's correlation engine. Planning only: no implementation code, no source edits. Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch main.
>
> Read in full first: CLAUDE.md (Global standards, Forensic Relevance Standard, Real-Host Verification Gate); docs/gateways/correlation-engine.md §3.1a, §3.2–3.8, §3.4, §3.4b, §4, §6; docs/HANDOFF-CORRELATION-ENGINE.md (Decisions, Open points from A1, Operator decision for P2, Status at end of sessions 4 and 5, Session 6 opener); the 2026-10-18 section of docs/WINDOWS-VM-PROGRESS.md; src/ForenSight.Modules/analyzers/CorrelationTable.cs, CorrelationEngine.cs, common/JoinKeys.cs, analyzers/PiiPatterns.cs; the correlation tests; tools/vm-seed/seed-windows.ps1 and verify-windows-module.sh. Real laptop output for field checks: reports/lab-timing-3/LAPTOP-T3/facts.json and footprint.json (JSON Lines; key `SubArtifact`, fields under `Fields`).
>
> Fixed scope (do not re-litigate):
> - (0) Batch 0, the real-data fixes: a `*version*` field never yields IpAddress; `record_number_range` joins the software-provenance skip list; a "no encryptor-process dictionary in sidecar; built-in names only" correlation disclosure line. Recommend whether a PII hit on program-binary metadata should ever be a correlation signal.
> - (1) The other 16 W1 playbooks in §3.4b (4 remaining demo findings + 12 bold W1 rows), Windows only.
> - (2) §3.1a: $MFT (Deleted), $UsnJrnl, File Activity Timeline and FSEvents become corroborating-only projections (fill a step or join L2 on the path key or MFT ref; never anchor, never signal, never count toward Activity Day or quiet hours). Extend the tripwire and determinism tests.
> - (3) VM seeding in seed-windows.ps1 for every W1 scenario, proved by ONE elevated VM sweep that also proves Log Tampering `data_Channel`, Task Events and RDP Sessions (0 rows on the real laptop). Create everything before deleting anything.
>
> Per playbook: steps (sub-artifact names from sub-artifact-briefs.json; exact field names verified in the emitting collector and, where present, in the laptop facts.json); join slot and LinkType per link; required vs optional; false-positive guard; "Other explanations" line; severity under decision 1; engine changes needed. Flag every gap with its smallest fix. USB `volume_serial` is empty on real Windows 11, so design the removable-media joins around LNK `volume_serial_number` / USB `volume_guid`. Verify interval containment (Remote session) and bursts (Password guessing) exist in the engine before assuming them.
>
> Also: agent batching and order (batch 0 first, then FS sources and missing keys); tests per batch (positives + §6 negatives; determinism and playbooks-off stay green); a seed-script plan with jq checks per lead; risks; and a cost estimate against the measured ~14 µs/fact (the laptop alone had 78k $MFT + 27k $UsnJrnl facts, so the corroborating projections must not inflate per-fact cost).
>
> Write docs/PLAN-CORRELATION-P2.md only. Plain English, short sentences, tables for per-playbook specs. Return a short summary, the gaps, and only the questions that are genuinely the operator's to decide.

**After the plan:** relay it to Priyanshu for approval, then run batch 0 → batches with `analyzer-dev` → `test-engineer` → `code-reviewer` → `security-auditor` (start `tools/agent-watchdog.sh 20` first). Finish with ONE elevated Windows VM sweep (Priyanshu switches the VM on).

## Status at end of session 6 (2026-10-18)

- **Plan:** `docs/PLAN-CORRELATION-P2.md` is complete.
  - Part 1 (A–E: batch 0, file-system corroboration, engine gaps, cost, batching): approved.
  - Part 2 (F–I: the 16 W1 playbooks, engine changes N1–N9, batches B3–B5): approved.
  - Part 3 (J–L: evidence targets per playbook, jq checks, sweep logistics): drafted.
- **Safety-classifier note:** the Plan agent was stopped twice, and the main session once, by a safety classifier. That happened on the playbook material and on the VM seeding steps. Don't ask an agent, or yourself, to write seed or reproduction steps. **The seed steps are the operator's.** Part 3 gives only the evidence targets.
- **Batch 0 is done:** `9edd0e4` on `feature/correlation-p2`, pushed, not merged.
  - Full suite: 4,885 passed, 0 failed, 1 skipped.
  - It went through test-engineer, code-reviewer and security-auditor; all fixes are applied.
  - Operator decisions taken (in the plan):
    - PII on program metadata is list-only, except the object/command fields `path`, `executable`, `raw_entry` and `uninstall_string`.
    - Exempt fields are `pf_file` and `record_number_range` only (`non_system_files_sample` is scanned again).
    - B2c (Prefetch path and volume serial) is approved.
    - FSEvents gets its real-host proof in P5.
    - The test C2 address in the VM sidecar is approved.
- **Owed:** B5 adds the "list-only PII is never a playbook candidate" test (see plan §H).
- **Flaky test seen once under load:** `LinuxUsbHistoryTests.Gzip_bomb_without_newlines_is_bounded_by_the_decompressed_budget_and_line_cap`. It passed alone.
- **B1 was started and stopped by the operator** before it changed anything. The tree is clean.
- **Sweep plan (operator decision):**
  - The **real laptop** is never seeded. It is used for the clean-machine baseline, the real field proofs and the timing.
  - The **VM** is used only for the seeded scenarios. It has no snapshot yet; take one immediately before seeding.
  - Laptop-to-VM reachability for G.8/G.9 gets checked when both hosts are on.

## Session 7 opener (read this first)

**State:** branch `feature/correlation-p2` at `9edd0e4` (B0), clean and pushed. Nothing is running. Next is **B1**, then B2 (+B2c), B3, B4 and B5, then the two-host sweep (plan §L).

**Per batch:** start `tools/agent-watchdog.sh 20` (background), then analyzer-dev → test-engineer → code-reviewer → security-auditor. Fixes go back to the same dev agent. Commit and push on the feature branch when the batch is green. Reviewer and auditor items that change detection scope go to Priyanshu before they are applied.

### Paste-ready brief: B1 (`analyzer-dev`, background)

> Implement P2 batch 1 (B1) of ForenSight's correlation engine. Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `feature/correlation-p2` (B0 committed as 9edd0e4; stay on this branch).
>
> Spec: docs/PLAN-CORRELATION-P2.md section B in full (B.1–B.6), section D.2 (lazy design and the allocation guard), and from section C the row "Bound / Undated records filling a non-anchor step". Section E's B1 row lists the files. Read CLAUDE.md and docs/gateways/correlation-engine.md §3.1a first.
>
> In short:
> - `Projection.Corroborating`, enforced once per rule (B.1): never an anchor, never a signal, no Count/heatmap/quiet-hour/burst, no `_minTicks`/`_maxTicks`, no L2 edges or stage/module thresholds; attached only as a listed step to a chain that already surfaces.
> - `Norm.VolPath` (B.2), used only on the FS projections.
> - Projections for NTFS $UsnJrnl, File Activity Timeline, NTFS $MFT (Deleted) and macOS FSEvents, with the B.3 table's fields. Verify every field name against the emitting collector and report any mismatch. Skip the summary/bulk rows.
> - Lazy path (D.2): Observe stores only fact indices; Finish builds the wanted-leaf-name hash set from non-FS events with paths, scans the deferred list once, and projects only the matches. Then MFT-reference path resolution for null-path journal rows, with the file-name guard (B.4).
> - Remove the four from NotAnAct; add the footprint line (B.5).
> - Bound/Undated admission (C): admit Bound/Undated candidates through Record or Identity links only, skip their order check, and keep the order reference at the last orderable chosen step (split `prev` into join source and order reference). The existing Hayabusa order tests must stay green.
> - Tests (B.6) plus the D allocation guard.
>
> Rules: one-line code comments only. No commits. Before any test run, check nothing else runs dotnet test. Run `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null` in the foreground with a timeout. No broad pkill. Synthetic test data only.
>
> Report: a per-file diff summary, field-name mismatches found, test counts with the exact command, deviations from the plan, and anything left unverified (FSEvents real-host proof is deferred to P5 by operator decision 4).

Briefs for B2 and later: write them from plan §E (B2, B2c) and §H (B3–B5) in the same shape.

## Status at end of session 7 (2026-10-18)

- **B1 is built but uncommitted** on `feature/correlation-p2`. The changes are in `common/JoinKeys.cs`, `analyzers/CorrelationTable.cs`, `analyzers/CorrelationEngine.cs` and the new `tests/.../Functional/CorrelationP2B1Tests.cs`.
- **Done in session 7:**
  - analyzer-dev built B1.
  - test-engineer added 13 tests and found the B.4 bug: the conflict map was built only from prefiltered rows. That bug is fixed.
  - code-reviewer found no blockers.
  - The last verified full suite was 4,925 passed, with 2 `ThumbnailStageTests` failures that pass alone.
  - The main session fixed two test paths where `\r` had become a real newline (`@"Users\raj\Documents\..."`, around lines 415 and 424 of the B1 tests).
- **Operator decisions taken in session 7** (in addition to the plan):
  1. `Step.AllowUndated` defaults to false and is opt-in per step. No shipped step sets it. A sign-in row dated before the account was created must not complete Account abuse.
  2. At most 6 FS steps are listed per chain, but every matching FS row is cited (`Finding.ExtraCited`), so none is dropped by DropSystemNoise.
  3. Same-name, different-path MFT claimants of one record are a **conflict**: neither resolves, and the conflict is counted in the footprint.
  4. Playbook `Burst()` never counts corroborating rows.
  5. Account joins take the key from the last **non-corroborating** chosen step. `$MFT (Deleted)` `user_account` is display-only.
  6. `e.Parent` leaves that are paths join the wanted-name set, so FS rows naming a chain's parent image attach.
  - Accepted deviations:
    - FSEvents uses `VolPath`, and its Deleted check matches the whole `Removed` token.
    - The orphan placeholder `Path unknown (` counts as no path.
    - `$MFT (Deleted)` stays Undated.
    - The prefilter also checks the `original_path`/`path` leaves.
    - FS rows are excluded from chain accounts, time span and title.
- **INTERRUPTED:** the operator stopped the session while analyzer-dev was applying decisions 3–6 and the review fixes in the brief below. **The tree may be half-applied.** Read `git diff` first and finish whatever is missing. Don't assume any of it is done.
- **Open:** `ThumbnailStageTests` failed in two full runs in a row (missing `ThumbnailBase64`) and passed alone. Recheck on the final full run.

## Session 8 opener (read this first)

1. Start `tools/agent-watchdog.sh 20` in the background.
2. Relaunch analyzer-dev with the B1 finish brief below.
3. Then security-auditor (brief below).
4. Then a final full suite. If ThumbnailStageTests fail again, rerun that class alone.
5. Commit and push B1 on `feature/correlation-p2`.
6. Then B2 and B2c, from plan §E.

Auditor or reviewer items that change detection scope go to Priyanshu before they are applied.

### Paste-ready brief: B1 finish (`analyzer-dev`, background)

> Finish P2 batch 1 (B1) of ForenSight's correlation engine. Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `feature/correlation-p2`. B1 is uncommitted in the working tree, and a previous agent was stopped part-way through this exact list, so read `git diff` first and complete only what is missing. Spec: docs/PLAN-CORRELATION-P2.md §B, §C (Bound/Undated row), §D.2, plus "Status at end of session 7" in docs/HANDOFF-CORRELATION-ENGINE.md (operator decisions 1–6 are spec).
>
> 1. Prefilter hash: `string.GetHashCode(span, OrdinalIgnoreCase)` is seeded per process. Keep a `HashSet<string>(OrdinalIgnoreCase)` of leaves beside the int set and confirm hits with `leaves.Contains(leaf.ToString())`, which allocates only on hits.
> 2. Same-name, different-path claimants of one MFT record count as a conflict (`bad.Add`) in the same footprint clause. Same name and same path still resolves. Change `Two_claimants_with_the_same_name_pick_the_smallest_path_regardless_of_input_order` to assert that neither resolves.
> 3. `Burst()` excludes corroborating rows. Test: a test-playbook burst step on Deleted with a Path/Record `On` is not satisfied by journal deletes alone.
> 4. An account join (`On == null`) takes its key from the last non-corroborating chosen step. Test.
> 5. Add `e.Parent` leaves to `wanted` only when the value contains a path separator. Test: an FS row naming a chain's parent image attaches.
> 6. Delete `_corrCut` and compute the not-listed count after Dedup and the cap, as `chains.Sum(c => c.ExtraCited.Count)`. `_corrProjected` counts picked rows, or reword the line.
> 7. Hygiene:
>    - Remove the stale "PRODUCTION BUG CANDIDATE" test comment.
>    - Make the `IsFsSummary` array `static readonly`.
>    - Use one local `var counts = !noisy && !corr;`.
>    - Fold `bool playbooksOff` into the `Playbook[]? playbooks` ctor param (`Apply` passes `playbooksOff ? [] : null`).
> - Don't revert the two `@"Users\raj\Documents\..."` test-path fixes.
>
> Rules:
> - One-line code comments only. No commits.
> - Check that nothing else is running dotnet test, then run `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null` in the foreground with a timeout.
> - No broad pkill. Synthetic data only.
> - Known to be flaky under load: `LinuxUsbHistoryTests.Gzip_bomb_*`, `LiveScanStatusHeadlineTests.While_running_*`, `ThumbnailStageTests.*`. Rerun a failure alone and report both results.
> - Anything that changes detection scope beyond this list: stop and report it.
>
> Report: what was already applied and what you added, the diff summary, and the test counts with the exact command.

### Paste-ready brief: B1 audit (`security-auditor`, background)

> Security and forensic-footprint audit of P2 batch 1 (B1) of ForenSight's correlation engine. Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `feature/correlation-p2`, uncommitted tree (`git diff` plus tests/ForenSight.Tests/Functional/CorrelationP2B1Tests.cs). Spec: docs/PLAN-CORRELATION-P2.md §B/§D.2/§E (B1 auditor focus) and the session 7 status in docs/HANDOFF-CORRELATION-ENGINE.md.
>
> Focus:
> - Hostile file names and paths from target FS rows (control chars, very long, traversal-looking) cannot forge or split evidence/footprint lines (`Esc`).
> - The deferred list and the prefilter stay memory-bounded on a 1M-row collection.
> - B.4 cannot lend a path across a reused MFT entry.
> - No I/O, network, logging or process spawn was added.
> - The footprint line discloses every count honestly.
>
> Read-only: no edits, no commits. Rank findings by severity with file:line, and mark separately any fix that would change detection scope (the operator decides those). If you run tests: check that nothing else runs dotnet test, then `dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Correlation" < /dev/null` in the foreground with a timeout. No broad pkill.

## Status in session 8 (2026-10-18)

- **B1 is committed** on `feature/correlation-p2`. Last full suite: 4,931 passed, 1 skipped. The 1 failure was `Gzip_bomb_*` (known flaky), which passed alone.
- **The B1 audit's no-scope fixes are applied:**
  - `VolPath` folds relative paths only, so a user-created root folder `Device\HarddiskVolumeN\` or `Volume{..}\` can no longer forge a path key.
  - The B.4 evidence line and footprint line now say the path is the current path of the MFT record, matched by file name only.
  - `Esc` also escapes the Unicode categories Cf, Zl and Zp.
  - `_corrProjected` now counts only rows that actually produced an event.
- **Operator decisions taken in session 8:**
  - **Item 4, option B:** `Admissible` runs `AccountLinkAllowed` against `acctSrc`, the last non-file-system step.
    - With today's projections there is no reachable positive case: no rare-kind projection has a Path key.
    - The test is therefore a guard only.
    - Re-check it in B2, when `AccountLinkAllowed` becomes event-based.
  - **Audit Vuln 1a (DEFERRED, do it with B2c):** B.4 can lend a path across a reused MFT entry (same name, slot reused).
    - The fix: carry the 16-bit MFT sequence in `UsnJrnlCollector` (reference `>> 48`; it is masked at about line 1142) and in `MftTimelineCollector` (record sequence; about line 334), and require an exact match in B.4.
    - This is a collector change, so it needs proof in the P2 elevated VM sweep.

## Status at end of session 8 (2026-10-18): B2 and B2c committed

- **B2 (the rest of plan §C) and B2c (collector fields) are committed** on `feature/correlation-p2`. Each went through test-engineer, code-reviewer and security-auditor, and the fixes from all three are applied.
- **Final full suite:** 4,993 passed and 1 skipped. The 2 failures were `Gzip_bomb_*` and `While_running_*`, both known flaky, and both passed when rerun alone.
- **Operator decisions (session 8):**
  - L2 chains keep one item per serial.
  - A session's `End` is used for containment only. It is clamped to the scan's maximum act time, and the clamp is disclosed in the evidence line.
  - Canonical accounts are one-to-one only. The SAM-backed User Accounts source outranks LogonUI.
  - `NotTrusted` covers only Unsigned and Untrusted.
  - ccleaner stays in the AntiForensic family.
  - The Prefetch name check accepts a unique prefix match when the name is 29 characters or longer.
- **Audit Vuln 1a is closed in code.** B.4 requires a matching MFT sequence number:
  - an exact match for File Activity Timeline claimants;
  - the same number or one lower for `$MFT (Deleted)` claimants;
  - fail closed when the sequence is missing.
- **Real-Host Verification Gate is OPEN for B2c.** Run this on the P2 elevated Windows VM sweep:
  1. **Prefetch:** count the rows where `executable_path` and `volume_serial` are not null. Check that `volume_serial` matches `vol C:` and the LNK `volume_serial_number`. Run an executable from a USB stick and check its serial matches the stick's. Check that the serial comes from the serial half of `\VOLUME{time-serial}`. Find an executable name of 29 characters or more and check that the unique-prefix fallback fires.
  2. **`mft_sequence_number`:** check it is populated and non-zero on `$UsnJrnl`, File Activity Timeline and `$MFT (Deleted)`. Cross-check it with `fsutil file queryfileid`.
  3. **Unchanged counts:** the `deleted_utc` join count, and the fact count per sub-artifact, must match the last baseline. The change only adds columns.
  4. **Correlation footprint:** B.4 resolved, unresolved and missing-sequence counts are plausible on real data.
- **Next:** Part 2, the 16 W1 playbooks (plan §G and §H).

## Status at end of session 9 (2026-10-20): B3 and B4 committed, B5 committed by the operator but not yet reviewed

- **B3** `2a6dbd3` (pushed): the Dropper, Remote-control, Script download, Service-from-user-folder and Task-from-user-folder playbooks. It also adds `JoinKind.Target`, `Step.FromTarget`, `Step.Distinct`, `Step.Unordered`, `JoinKeys.CommandTarget` (quoted inner commands, per-segment tool check, colon syntax) and the remote-access family with its sidecar. Test-engineer, code-reviewer and security-auditor have run, and their fixes are applied.
- **B4** `4d33618` (pushed): the Covering tracks, Hidden encrypted data, Downloaded then deleted, Failed sign-ins then success and Remote session playbooks. It also adds `Norm.ToolName` (strips x64/32 suffixes), the `record_type` split, `RequireSignal`, episodic dedup (60 s merge; PWGUESS merges overlapping bursts), the rule that optional steps never move the order reference, the cross-account refusal on Value links, stacked-4624 occurrence times, hand-parsed endpoints (no System.Net), and KeepCap (High findings kept first). All three reviewers have run, and the fixes are applied.
- **B5** `01214e8` ("feat: corelation table B5", **committed by the operator, NOT pushed, NOT through the pipeline**): Anonymous browsing, Flagged file opened, Flagged file arrived, C2 origin, Same file on removable media and in a user folder (USBOUT), and Program run from a removable volume (USBRUN). It also adds N7 NameSize, N9 `Step.From`, `MinSteps`, `OtherVolume` and `AnchorBy`. The build agent's full suite was 5,362 passed and 0 failed.
  - The commit includes test-engineer's **partial** `CorrelationP2B5Tests.cs` (777 lines). Test-engineer and code-reviewer both stopped on the session rate limit, so **nobody knows whether that file compiles or passes. Run the suite first.**
- **B5 security audit is DONE.** Apply these fixes (operator-approved recommendations):
  1. **F1 (must fix):** a removable LNK joined by Path without its drive letter falsely ties `E:\Users\raj\x.docx` to a flagged `C:\Users\raj\x.docx` (FLAGOPEN, FLAGIN, C2ORIGIN). Carry the raw drive letter on `ActEvent`. In `Admissible`, refuse a Path step when either side is `Traits.Removable` and both sides have letters that differ.
  2. **F2:** the USBOUT `AnchorBy` key becomes NameSize + Vol + Account, so a decoy stick can't hide the real one. ANON gets Name + Account; USBRUN gets path + Vol.
  3. **F3:** `IsAnonymityInstaller` also requires an installer or archive extension (`.exe .msi .dmg .apk .zip .tar.xz .iso .img .ova`).
  4. **F4:** `LiveIocAnalyzer.BuildC2Finding` copies `owner_command`, and C2ORIGIN step 1 requires `ToolName(owner_command) == ToolName(image)`, which guards against pid reuse.
  5. The USBOUT note names every excluded extension (`.tmp .ini .cat .inf …`).
  6. USBRUN step 0 guard: `!IsSystemTree(path)`, against a stick formatted with C:'s serial.
- **Data limit, disclose only (operator to confirm):** the real Samsung T7 USB SSD is LNK `drive_type` "Fixed", and Windows 11 USB rows carry no serial. So USBOUT, USBRUN and the removable step of FLAG* cannot see external SSDs. Code-reviewer was asked whether any non-letter, non-label signal could identify one; that question is unanswered (the reviewer died).
- **Added to the B2c Real-Host checklist:** Prefetch `ExecutableLocation` takes the first referenced file with the exe's name, so it could pick up a USB serial from a same-named file on the stick. Check this in the sweep.
- **Next:** finish B5 (below), push, then the one final sweep (plan §J–§L, and the B2c checklist in the session-8 status).

### Paste-ready resume steps (session 10)

1. `git log --oneline -3` should show `01214e8` on top, ahead of origin by 1. Start `tools/agent-watchdog.sh 20` in the background.
2. Run `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null` once, in the foreground. If `CorrelationP2B5Tests` fails to compile or fails tests, hand it to test-engineer below.
3. Launch these three in parallel: **test-engineer** (finish the B5 suite), **code-reviewer** (B5 review), and **analyzer-dev** (apply audit F1–F4 and items 5 and 6 above). Run analyzer-dev after test-engineer if you want its fixes pinned by tests first. The B5 diff to review is `git show 01214e8`.
4. Then a fix round with the reviewer's and test-engineer's bugs, the full suite, an amend or follow-up commit, and a push.

### Paste-ready brief: B5 tests (`test-engineer`, background)

> Finish the full test suite for P2 batch 5 (B5) of ForenSight's correlation engine. Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `feature/correlation-p2`. B5 is commit 01214e8 (`git show 01214e8`), and it includes a PARTIAL tests/ForenSight.Tests/Functional/CorrelationP2B5Tests.cs from a previous test-engineer that hit a rate limit. Make it compile and pass first, then complete it. Don't change production code. Pin each bug with a failing test and report it.
>
> Spec: docs/PLAN-CORRELATION-P2.md §G.2 COR-ANON-01, §G.5 COR-FLAGOPEN-01, §G.6 COR-FLAGIN-01, §G.12 COR-C2ORIGIN-01, §G.13 COR-USBOUT-01, §G.14 COR-USBRUN-01, §F.1 N7/N9, §H.
>
> As built:
> - `JoinKeys.NameSize` returns null for directories, files under 1 KB, and program or system extensions.
> - New: `Step.From`, `Step.OtherVolume`, `Playbook.MinSteps`, `Playbook.AnchorBy`.
> - Renamed: USBOUT is "Same file on removable media and in a user folder", USBRUN is "Program run from a removable volume".
> - FLAGOPEN accepts ShellBags on an exact path only.
> - C2ORIGIN requires ESTABLISHED, and an image outside Windows and Program Files.
> - Anonymity runs and installer downloads count as rare.
> - Downloads and File Activity Timeline carry a profile account.
> - Corroborating FS rows may fill a NameSize Value step only.
> - Non-episodic dedup keeps the highest severity, then the most steps, then the earliest.
> - BuildChains no longer makes a volume item from an Executed row.
>
> **Per playbook:**
> - A positive: severity (FLAG* High when the flag is High, C2ORIGIN High, else Medium, never Critical), completeness, and each link type.
> - Negatives: out of order; Hayabusa traps; noise-marked anchor; account-only link between common kinds.
> - Guards:
>   - ANON: a lone catalogue hit gives no finding; an installer older than 7 days, or from another account, gives no link.
>   - FLAG*: a PII, Low or list-only hit never anchors. FLAGOPEN and FLAGIN on one anchor give two findings that share `finding_refs`.
>   - C2ORIGIN: a pid seen in only one of the two sources gives no link; a non-established connection gives no finding.
>   - USBOUT: a 0-byte file, a file under 1 KB, an `.exe`, the same volume, or a path outside `/users/` gives no finding. The wording never claims direction. It says "device not identified" when there's no serial, and says "removable" only with `Traits.Removable`.
>   - USBRUN: with no B2c serial the rule status is "not evaluable"; a Fixed drive gives no finding; a drive letter never joins; several programs on one stick give separate findings.
> - One act, one finding.
>
> **Also:**
> - The owed B0 test: a list-only PII hit is never a playbook candidate.
> - Regression checks on the dedup change and the BuildChains change against P1/B3/B4.
> - Standing: coverage rows, banned words, keep-cited through DropSystemNoise and ReportBudget, shuffle determinism, playbooks-off.
> - Add tests that pin audit F1–F4: E: vs C: same relative path; decoy stick; `tails-of-the-city.pdf`; pid reuse with a different owner. Expect these to fail until analyzer-dev's fixes land.
>
> Rules: ONE-LINE comments, no commits, no network. Check that no other dotnet test is running first. Run `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null` in the foreground with a timeout. Never use broad pkill. Known flaky (rerun alone): `Gzip_bomb_*`, `While_running_*`, `MultiFrameGif_OnlyDecodes*`. Report tests by playbook, each failing bug test with its cause, and the full-suite counts with the exact command.

### Paste-ready brief: B5 review (`code-reviewer`, background)

> Review P2 batch 5 (B5) of ForenSight's correlation engine. It is commit 01214e8 on `feature/correlation-p2` (`git show 01214e8`), on top of B4 4d33618. Read-only.
>
> Spec: docs/PLAN-CORRELATION-P2.md §G.2/G.5/G.6/G.12/G.13/G.14 and §F.1 N7/N9 plus MinSteps; docs/gateways/correlation-engine.md §3.4 and §3.1a; CLAUDE.md §2c.
>
> Judge each dev deviation and recommend keep or change:
> - the renamed USBOUT and USBRUN titles;
> - FLAGOPEN ShellBags on an exact path only;
> - C2ORIGIN requiring ESTABLISHED;
> - Anonymity counted as rare (a B2 test was flipped);
> - a third undated Value step (USBOUT NameSize);
> - the Downloads profile account: does it break "user account never bridges", or B3/B4 joins?
> - the flag-file Path read as a plain path;
> - USBRUN keyed per program;
> - whether `Playbook.AnchorBy` is needed, given B4's "the slot step 1 joins on" rule;
> - the non-episodic dedup keeping the highest severity (ids, determinism, B3/B4 results);
> - BuildChains no longer making a volume item from an Executed row (generic-chain regressions);
> - the SkipNote `{vol}` source;
> - corroborating FS rows filling a NameSize Value step: if USBOUT step 1 is required, does that breach B1's never-required rule (gateway §3.1a)?
>
> Already found by the security audit, so don't re-report them, but say if you see a better fix: F1 (removable path matched without its drive letter), F2 (AnchorBy keys), F3 (installer extension), F4 (pid reuse).
>
> Data limit: real external USB SSDs report LNK `drive_type` "Fixed", and Windows 11 USB rows have no serial. Suggest any non-letter, non-label signal that could identify an external volume, or confirm that this is disclose-only.
>
> Check: correctness (`From` and the order reference, MinSteps, OtherVolume, NameSize collisions), determinism, regressions, hot-path cost, over-engineering. Run `dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Correlation" < /dev/null` in the foreground with a timeout if useful, after checking that no other dotnet test is running. Never use broad pkill. Report findings ranked, each with file:line, the failure scenario and the smallest fix.

### Paste-ready brief: B5 audit fixes (`analyzer-dev`, background)

> Apply the B5 security-audit fixes to ForenSight's correlation engine. Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `feature/correlation-p2`. B5 is 01214e8. Read docs/HANDOFF-CORRELATION-ENGINE.md "Status at end of session 9" for F1–F4 and items 5 and 6, then apply all of them as written there:
> - F1: refuse a drive-letter mismatch when either side is removable.
> - F2: AnchorBy keys: USBOUT NameSize+Vol+Account, ANON Name+Account, USBRUN path+Vol.
> - F3: require an installer or archive extension.
> - F4: carry `owner_command` on C2 Endpoint Match and match its ToolName to the snapshot image.
> - Item 5: name every excluded extension in the USBOUT note.
> - Item 6: the USBRUN `!IsSystemTree` guard.
>
> Add a test per fix in tests/ForenSight.Tests/Functional/CorrelationP2B5FixTests.cs, and keep everything else green. A test-engineer may be concurrently editing CorrelationP2B5Tests.cs; don't touch that file.
>
> Rules: ONE-LINE comments, no commits, no network (CorrelationIntegrityTests bans System.Net in the engine), collectors untouched. Check that no other dotnet test is running. Run `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null` in the foreground with a timeout. Never use broad pkill. Report what changed for each fix, test counts with the exact command, and any deviations.

## Status at end of session 10 (2026-10-20): B5 reviewed, audited, fixed, pushed

- **B5 is complete.** test-engineer finished `CorrelationP2B5Tests.cs` (118 tests). code-reviewer reviewed `01214e8`. analyzer-dev applied audit F1–F4 and items 5 and 6, plus the review fixes, with tests in `CorrelationP2B5FixTests.cs`. Full suite: 5,482 passed, 0 failed.
- **Audit fixes:**
  - F1: drive-letter veto on Path steps only, when either side is removable. It never applies to the NameSize join.
  - F2: composite AnchorBy keys. An account-less or unresolved-SID anchor folds into the single named account that has the same item.
  - F3: installer or archive extension required, including `.jar` for I2P.
  - F4: `owner_command` on C2 Endpoint Match, checked by full path, falling back to ToolName. A missing owner never links.
  - Item 5: the USBOUT note lists every excluded extension.
  - Item 6: USBRUN has the `!IsSystemTree` guard.
- **Review fixes:**
  - Tor-folder runs count as anonymity runs (rare kind, ANON anchor).
  - NameSize keys on the low 32 bits of the size, because the LNK header size is uint32.
  - C2ORIGIN no longer requires ESTABLISHED: any live owner pid other than 0.
  - USBOUT note: when `--target` is the removable volume, the "copy" may be one file.
  - Dedup regression test.
  - `Step.From < s` is asserted.
  - Gateway §3.1a, §3.4 and §3.4b, and plan B.1, G.13, G.14 and §J, are updated.
- **One existing test changed on purpose:** `CorrelationP2B4Tests` ENCHIDE. A removable `E:` shortcut no longer links to a `D:` vault (F1). Its LNK is now `Fixed`.
- **External USB SSDs: disclose only for P2.** The reviewer's only workable signal is Partition/Diagnostic 1006 (BusType = 7, plus the VBR volume serial). During the sweep, check whether Device Events parses `Vbr0` on the laptop. Follow-up after P2.
- **Advisory, still open:** File Activity Timeline rows carry no `Vol`. The proper fix for the USBOUT self-match is to give them the target volume's serial.
- **Next:** the one final two-host sweep (plan §L, §J, §K, and the B2c Real-Host checklist from session 8), then merge to main.

## Status at end of session 10b (2026-10-20, 03:30 IST): P2 sweep HALF DONE, operator powered the hosts off

**Laptop baseline (unseeded, `manisha malik@172.20.10.3`, binary on D:\fs-p2): DONE, clean.**
- 25,786 facts. 0 Medium/High correlated findings; 1 Low Unlinked (295 signals). All 17 playbooks are "evaluated" or "source present, 0 rows".
- B2c: Prefetch `executable_path` and `volume_serial` are filled on 489/489 rows. Every serial matches the volume the program actually ran from (C: EC9C7599, D: 9E571559, 6A7DF28B for a third volume), and no same-named-file mix-up was seen.
- USB `volume_serial` is empty on 12/12 rows. Device Events: 0 rows, so the 1006 VBR question is still open.
- Output is in `reports/p2-sweep/LAPTOP/` (gitignored).
- **Still on the laptop:** `D:\fs-p2` (binary, sidecar without known-good, licence). Delete it at the end.
- The licence was signed on the Mac via `license request` → `license issue`. dev-provisioning.json never left the Mac; the guard blocks copying it to a host.

**VM (`priyanshu@172.16.247.130`, DHCP moved it from .128). Snapshot taken by the operator before seeding (unnamed). ROLL IT BACK at the end.**
- Seeded with the new `tools/vm-seed/seed-windows-p2.ps1` and `P2-SEED-README.md` (uncommitted; commit them). The VM licence was reissued for its new disk fingerprint.
- PWGUESS was seeded from the Mac with `mount_smbfs` (smbutil never reaches NTLM). Windows 11 locks the account after 10 bad passwords, so unlock it with ADSI before the success.
- The sweep needs `--no-carve`, because carving refuses output on the evidence disk. Result: `vm-results/windows/verify/full-forensic-sweep-20261019T213144Z`.
- **Fired:** ACCTABUSE (High), C2ORIGIN (High, SYN_SENT), COVER x2, DLRUN, ENCHIDE, FLAGIN (High), FLAGOPEN x2, SVCUSER (SeedOutsideSvc), TASKUSER, ANON, plus 3 chains and 2 signal groups.
- **Product bugs found** (analyzer-dev was mid-fix when stopped; check `git diff` and the new `CorrelationP2SweepFixTests.cs`, if present, before trusting anything):
  1. PWGUESS: an admin's successful network logon appears only as a merged Logon Events row headed by **4672**, not 4624, so the success step never fires. This affects every admin account.
  2. ANON: one tor.exe act gives **3 findings** (BAM with account Priyanshu, Prefetch with no account, Process Snapshot shown as "NETWORK S…"). The BAM title shows a raw `\Device\HarddiskVolume3` path.
  3. SVCUSER missed SeedUserSvc (`C:\Users\Public\SeedSvc\updsvc.exe`); it only produced "Several signals". Cause unknown.
- **Seed gaps, not product bugs:**
  - DROPPER and RAT: Defender quarantined `winupdate.exe` and `AnyDesk.exe` and removed the SeedWinUpdate Run key. The guard blocks adding Defender exclusions. Operator choice is pending: (1) operator adds the exclusions by hand, or (2) log them as "seed blocked by Defender". Recommendation: 2. Follow-up idea: use Defender detection events (1116/1117) as a correlation signal.
  - DLDEL: the SSH-session SendToRecycleBin left no record. It was re-done in the console session through an /IT scheduled task, and 1 `$I` item now exists, so the next sweep should fire it.
- **REMOTERUN:** the RDP listener needed a reboot (done 03:21). p2-admin signed in over RDP at 03:25 (FreeRDP from `brew install freerdp`), then the link dropped at 03:27. The helper exe was NOT run in the session, and the session is "Disc", not signed out. Next time: RDP in, run `C:\Users\Public\p2-remote-helper.exe` (or run it in the session with an /IT task as p2-admin), sign out, and scan.
- **USB:** no stick. The operator will plug one into the real laptop after the VM work, for USBOUT/USBRUN.

**Resume order:**
1. Finish or relaunch the analyzer-dev sweep-fix brief (bugs 1–3 above), then run the full suite.
2. Power on both hosts.
3. REMOTERUN (RDP, helper, sign out), then rerun the VM sweep with `--no-carve` and the fixed binary.
4. Laptop USB scenario and a short scan.
5. Roll back the VM, delete `D:\fs-p2`, write the WINDOWS-VM-PROGRESS P2 log, commit, push, merge.

## Status at end of session 11 (2026-10-21): P2 sweep DONE, merged to main

All five resume steps above are done. The full log is in `docs/WINDOWS-VM-PROGRESS.md` ("Correlation P2 two-host sweep").
- Sweep fixes: PWGUESS merged-4672 rows, ANON folding plus the device-path strip. 8 tests in `CorrelationP2SweepFixTests`. SVCUSER was a seed ordering bug, fixed in `seed-windows-p2.ps1`.
- VM run 2: 15/17 playbooks fire. RAT is logged as "seed blocked by Defender". USBOUT/USBRUN are "not tested, no flash stick"; the negative check on a Fixed USB SSD passed and its join keys line up.
- VM snapshot restored; laptop cleaned.
- **Open:**
  - A positive USBOUT/USBRUN run, which needs a real removable stick.
  - The seed-session chain title picks `SQLITE3.EXE` (cosmetic).
  - Defender 1116/1117 as a correlation signal (idea).

---

## Status at end of session 12 (2026-10-22): 6c + P3 built, fix rounds in flight

Branch `feature/correlation-p3-analysis-tail` (pushed, not merged). Every agent and the watchdog were stopped on purpose.

| Commit | What |
|---|---|
| `4f5f95f` | 6c: YARA prep at scan start (`IAnalyzerModule.Prepare`), one `yr --scan-list` batch, PII ISO-timestamp fast path, longest-first (fact,field) scheduling, MinDigitRun gates. Findings fingerprint identical to main on laptop + 3 VM captures + synthetic 118,672. Mac CPU: YARA left after collection 59.4 → 1.1 s; PII stage 14.5–16.5 → 11.3–12.0 s. |
| `aad3d03` | 6c gap tests (`AnalysisTailGapTests`, 26). Full suite 5,533 passed / 0 failed. |
| `ab245d1` | P3: `CorrelationBenchmarkTests` (1M facts, 36 planted chains, Category=Benchmark) + engine rewrite: 902 → 146 MB allocated. Correctness test passes. **Time test fails: 5.06 s wall, 5.62 s CPU on a quiet box (target < 5 s).** |
| `75793a7` | VM sweep scripts write to `/Volumes/exFAT/ForenSight-runs/` (RAM captures filled the Mac). |

**Uncommitted on disk (partial, unverified — the two fix rounds were stopped mid-way):**
- 6c fix round: `ScanRunner.cs`, `KeywordHashAnalyzerModule.cs`, `YaraRunner.cs`, `KeywordHashYaraPrepTests.cs`, new `YaraReviewFixesTests.cs`.
- Correlation speed round: `BehaviourRules.cs`.
- Review with `git diff` first; finish them (briefs below), don't discard blindly.

**Rules for this work (operator, session 12):**
- Commit + push each verified PART as it lands (stage only that part's files, build the commit in a scratch worktree first).
- Big outputs (RAM captures, sweep results) go to `/Volumes/exFAT`, never the Mac disk.
- Hashsets are NOT preloaded during collection (operator declined).
- Run code-review and security-audit in parallel on a finished diff.
- Fable has no credits: the planner runs on `model: opus`.

### Session 13 steps, in order

1. Start the watchdog (`bash tools/agent-watchdog.sh 20`, background).
2. Launch the two fix agents below in parallel (they touch different files).
3. When each reports: commit + push that part.
4. Correlation: code-reviewer + security-auditor in parallel on `git diff aad3d03 <new HEAD> -- src/ForenSight.Modules/analyzers/CorrelationEngine.cs src/ForenSight.Modules/analyzers/CorrelationTable.cs src/ForenSight.Modules/analyzers/BehaviourRules.cs src/ForenSight.Modules/common/JoinKeys.cs tests/ForenSight.Tests/Functional/CorrelationBenchmarkTests.cs`. Fixes back to analyzer-dev.
5. Re-check the 6c fixes with a short code-reviewer pass on the fix diff only.
6. Full suite `--filter "Category!=Benchmark"` + both benchmarks on a quiet machine, then merge to main and push.
7. Open after merge: confirm the Windows Defender YARA cost (4.7 / 11.5 / 4.0 s) on the next laptop run via the new timing line; `yr --scan-list` with non-ASCII and `\\?\` paths on Windows; P4 (report Correlation page).

### Paste-ready brief: 6c fix round (`perf-engineer`, background)

> Finish the 6c review/audit fix round on branch `feature/correlation-p3-analysis-tail` (repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`). Read CLAUDE.md and the "Status at end of session 12" section of `docs/HANDOFF-CORRELATION-ENGINE.md`. A previous agent started this round and was stopped: its partial edits are uncommitted in `ScanRunner.cs`, `KeywordHashAnalyzerModule.cs`, `YaraRunner.cs`, `KeywordHashYaraPrepTests.cs` and new `YaraReviewFixesTests.cs` — read `git diff` first and continue from them. Don't touch CorrelationEngine/CorrelationTable/JoinKeys/BehaviourRules (another agent). Constraints: findings fingerprint identical to main (`af98a05`) on `reports/lab-timing-3/LAPTOP-T3/facts.json`, `vm-results/windows/baseline-*/facts.json` and synthetic `FORENSIGHT_BENCH_FACTS=118672` (main `1825:AD1CD17B…5BB5`) via `FORENSIGHT_BENCH_FACTS_JSON` in `KeywordHashThroughputBenchmarkTests` — except fix 1, an intended change; deterministic; scratch-only writes; no network; big outputs to `/Volumes/exFAT/ForenSight-runs/`.
> BLOCKING: (1) yr exits 0 on can't-open (stderr `error: can't open … os error 2/13`, no NDJSON line); the per-file fallback (`YaraRunner.cs` "any exit code = scanned") then reports "Scanned — no rule matched". A run with no NDJSON line for its target, or stderr starting `error:`, is NOT scanned; prefer parsing batch stderr to mark those directly. Test with chmod 000 and missing files. (2) A FIFO or hung `open()` stalls the batch: `-a` doesn't bound open, and the watchdog `PerFileTimeout*(n/4+2)+1min` is about 21 h at 10k files. Use an inactivity watchdog (kill when no stdout line for ~2×PerFileTimeout, leftovers per-file). mkfifo test, skipped on Windows. (3) Prepare's compile overlaps RAM capture and the live process/socket tables: move Prepare to after the VolatileFirst tier drains, keep the "RAM capture runs first and alone" and "--parallel-modules 1" footprint statements true, and disclose when the compile started.
> MEDIUM: (4) catch IOException/UnauthorizedAccessException around the scan-list write (fall back per-file with one footprint line) and around the list delete / background delete — today it fails the whole analyzer and loses all keyword/PII findings. (5) Read rules before starting the compile (or observe the compile in finally), and add UnauthorizedAccessException to the rules-read catch → "0 rules, null sha". (6) Zero-candidate branch: call DiscloseYaraSidecar whenever the prep task exists; pick the message from Compiled.ExitCode/Failure via DescribeSpawnFailure (a failed or wrong-arch compile disclosed loudly); don't block analysis just to print a line, but keep the disclosure accurate.
> CLEANUP: (7) add `forensight-yara-list-*.txt` to the scratch disclosure in ScanRunner. (8) an unmapped echoed path drops only that line, not the whole batch. (9) delete DeleteCompiledInBackground / YaraCleanupKey / the sync-over-async GetResult (PurgeScratch covers it). (10) delete the uncalled `YaraRunner.CountRules(string)`; move the `ScanAsync` tests to CompileAsync+ScanCompiledAsync and delete ScanAsync. (11) RecordTiming uses `Id`. (12) collapse the six "Keyword/Hash timing" lines into ONE line, keeping the sub-phase numbers.
> Tests for 1–6. Run the 6c classes, then the full suite (`dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`), in the foreground with a timeout. No broad pkill. One-line comments. Don't commit; report the changes, test results and fingerprint parity.

### Paste-ready brief: correlation speed round (`analyzer-dev`, background)

> Get the 1M-fact correlation benchmark under its 5 s target with margin (≤ 4.0 s wall on a quiet box). Branch `feature/correlation-p3-analysis-tail`; read CLAUDE.md and the "Status at end of session 12" section of `docs/HANDOFF-CORRELATION-ENGINE.md`. `ab245d1` already cut allocation 902 → 146 MB (chunked event lists, lazy rank-sorted playbook indexes, span JoinKeys, StableTie without LINQ, hash-chain corroboration). Quiet-box measurement: wall 5.06 s (observe 3.35 + finish 1.72), CPU 5.62 s. A previous round was stopped mid-way with partial uncommitted edits in `BehaviourRules.cs`; read `git diff` first. Observe is now the larger half: profile µs/fact per sub-artifact (earlier: 4688/4104 ~18 µs each, the Prefetch run-time list split, LNK/Shimcache ~3 KB each) and cut the top costs. Check whether the one-time NonBacktracking regex build in BehaviourRules falls inside the measured window. Rules: outputs identical (all Correlation*/JoinKeys* tests unchanged, the benchmark's planted-chain test passes); FS facts addressable by index until Finish; don't edit the benchmark targets; don't touch the keyword/PII/YARA/ScanRunner files (another agent). Earlier note: a masked `Low()` index helper replaced `_byRank[(int)order[i]]` after a reproducible AccessViolationException — keep it. Measure with `dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~CorrelationBenchmarkTests" --logger "console;verbosity=detailed" < /dev/null` (`FORENSIGHT_BENCH_FACTS=<n>` for quick runs). Run the full suite at the end. Foreground with a timeout; no broad pkill. One-line comments. Don't commit; report before/after with CPU time.

## Status at end of session 13 (2026-10-22): 6c done, P3 one fix round from merge

Branch `feature/correlation-p3-analysis-tail` (pushed, not merged). Every agent and the watchdog were stopped on purpose.

| Commit | What |
|---|---|
| `b7f9629` | 6c review/audit fixes 1-12: yr can't-open = NOT scanned (stderr parsed), batch inactivity watchdog, YARA Prepare after the VolatileFirst tier (skipped at --parallel-modules 1), scratch failures fall back, zero-candidate disclosure, cleanups, one timing line |
| `aad192b` | P3: BehaviourRules regexes built in parallel, pre-warmed from the CorrelationEngine constructor. 1M benchmark 5.06 -> 3.15 s wall (loaded box), 147 MB |
| `62a97c0` | 6c re-review fixes: per-file run credits any yr path form, watchdog kill attributed correctly (`ProcessRunner.RunAsync` `cancelReason`, exit-race fix), timing line in `finally`, real-yr test asserts 0 re-runs + skips as root, os error 32/33, one compile-failure wording. Suite 5,546 / 0 failed; synthetic fingerprint = main |

**6c is DONE**: reviewed, audited, re-reviewed, fixed, committed. Nothing left but the final suite.

**Correlation reviews:** security-auditor and code-reviewer both found nothing blocking.

**Uncommitted on disk (correlation fix round, stopped mid-way):** `CorrelationEngine.cs`, `BehaviourRules.cs`, `CorrelationBenchmarkTests.cs`, `CorrelationLayersTests.cs`.
- VERIFIED part (719 Correlation*/JoinKeys*/BehaviourRule* passed, benchmark 2.69 s / 147 MB): warm-up body in try/catch; `maxEdges`/`maxItems` long + checked; `ParseOffsetMinutes` clamped to ±840 min + test `An_absurd_time_zone_offset_is_clamped_to_fourteen_hours`.
- UNVERIFIED part (reviewer items, in progress when stopped):
  1. `edges` in BuildChains grown on demand instead of worst-case k(k-1)/2 sizing.
  2. Duplicate guard `if (k > lo && arr[k] == arr[k - 1]) continue;` in Burst (and Try).
  3. `CorrelationBenchmarkTests` in a non-parallel xUnit collection.
  4. BehaviourRules collapsed to one rule shape; parallel vs sequential build being measured. The last parallel timings were 2.91/3.05/3.25/3.45 s; the sequential run was not measured yet. Rule: drop `Parallel.For` + `RuleRegex` unless parallel is measurably faster (type-initializer deadlock risk), else keep it with a one-line warning.
  5. A `ponytail:` comment on the ProjectCorroborating hash chain (.NET 9 `GetAlternateLookup` replaces it).
- Read `git diff` first. Finish, don't discard.

**Lessons this session:**
- macOS has no `timeout` command; `timeout 900 dotnet test ...` silently runs nothing. Use the Bash tool's timeout.
- Don't put git worktrees on `/Volumes/exFAT`: macOS writes `._*` AppleDouble files there and they break the build. Source worktrees go in the session scratchpad.
- Headless Brave `--print-to-pdf` hangs on this Mac. HTML to PDF works with a Swift WebKit `printOperation` script.

**Deliverable:** `/Users/priyanshu/Desktop/Forensic Tool/ForenSight-Correlation-Engine-Explained.pdf` (29 pp, outside the repo): an end-to-end explainer of the engine for Priyanshu and for other LLMs. Regenerate it if P4/P5 change the engine.

### Session 14 steps, in order

1. Start the watchdog (`bash tools/agent-watchdog.sh 20`, background).
2. Launch analyzer-dev with the brief below. When it reports: commit + push the 4 correlation files.
3. Ask Priyanshu to close the other VS Code window (2.3 GB extension host), then run in the foreground: full suite `--filter "Category!=Benchmark"`, then `CorrelationBenchmarkTests` and `KeywordHashThroughputBenchmarkTests`, each alone.
4. Merge to main (`git merge --no-ff`), push, delete the branch only if Priyanshu says so.
5. Next: P4 (report Correlation page, report-frontend agent). Open after merge: the Windows Defender YARA cost on the next laptop run; `yr --scan-list` with non-ASCII and `\\?\` paths on Windows (the new YARA tests skip on Windows, so the Windows half is not real-host verified).

### Paste-ready brief: correlation final fix round (`analyzer-dev`, background, model opus)

> Finish the correlation code-review fix round on branch `feature/correlation-p3-analysis-tail` (repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`). Read CLAUDE.md and the "Status at end of session 13" section of `docs/HANDOFF-CORRELATION-ENGINE.md`. A previous agent was stopped mid-way: its edits are uncommitted in `CorrelationEngine.cs`, `BehaviourRules.cs`, `CorrelationBenchmarkTests.cs`, `CorrelationLayersTests.cs`. Read `git diff` first and continue; the three audit fixes are verified, keep them. Finish items 1-5 listed there (edges grown on demand; Burst/Try duplicate guard; benchmark class in a non-parallel collection without changing targets; BehaviourRules single rule shape, then measure the parallel vs sequential regex build on the 1M benchmark and drop Parallel.For + RuleRegex unless parallel is measurably faster; ponytail comment on the hash chain). Outputs must stay identical: all Correlation*/JoinKeys*/BehaviourRule*/LiveIoc* tests unchanged, and the planted-chain benchmark test passes. Run those tests, the benchmark alone (best of 2, report wall/CPU/alloc), then the full suite `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`. macOS has no `timeout` command: use the tool timeout, foreground. No broad pkill. One-line comments. Don't touch YaraRunner/KeywordHash/ScanRunner/ProcessRunner. Don't commit; report the files changed, test counts and benchmark numbers.

## Status at end of session 14 (2026-10-22): P3 + 6c merged to main

- `4585ab9` final correlation fix round (on-demand edges, Burst/Try duplicate guard, benchmark in a non-parallel collection, sequential BehaviourRules build, ±14 h tz clamp, hash-chain ponytail note). Parallel regex build measured 2.57 s vs sequential 2.55 s best wall on 1M facts: not faster, so `Parallel.For` + `RuleRegex` were dropped.
- Merged to main as `1d9c6cb` (`--no-ff`), pushed. Branch `feature/correlation-p3-analysis-tail` kept until Priyanshu says delete.
- Pre-merge runs (load ~3.5): full suite 5,546 passed / 0 failed / 1 skipped (5 m 11 s); `CorrelationBenchmarkTests` 2.73 s wall, 3.03 s CPU, 147 MB, 37 findings, 36/36 planted chains; `KeywordHashThroughputBenchmarkTests` 3/3 passed, 3.26 s elapsed.
- Next: P4 (report Correlation page, report-frontend agent). Still open: Windows Defender YARA cost on the next laptop run; `yr --scan-list` with non-ASCII and `\\?\` paths on Windows (not real-host verified).

### Session 15 opener: P4, the report Correlation page

Scope is gateway `docs/gateways/correlation-engine.md` §4 row P4 (+ §3.8-3.10 for what the page shows, §6 "Report (P4)" for verification). P4b (What changed recently) is NOT in scope. The two Windows YARA open items wait until after P4.
1. Branch `feature/correlation-p4-report` from main (`5e0c7e5` or later). The demo branches (`demo/correlation-findings`, `demo/correlation-viz`) are reference only, never merged.
2. Start the watchdog, then launch report-frontend (Opus; Fable has no credits) with the brief below.
3. Per the build→report→review cadence: build the real report and show it to Priyanshu BEFORE test-engineer, code-reviewer, security-auditor. Fixes go back to report-frontend.
4. Commit + push when it passes; merge to main after the full suite.

### Paste-ready brief: P4 report Correlation page (`report-frontend`, background, model opus)

> Build P4, the report's Correlation page, on branch `feature/correlation-p4-report` (repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`). Read CLAUDE.md, UI.md, `docs/report-data-contract.md`, and `docs/gateways/correlation-engine.md` §3.8-3.10 and §4 row P4. Port demo v3 (`demos/correlation-dashboard/v3-findings` on branch `demo/correlation-findings`; read it with `git show`, don't check that branch out or merge it) into `src/report-template/src/modules/correlation*.js`: findings list, Flow, Graph (vendored force-graph 1.51.4, no CDN, nothing external), Storyline, calendar + heatmap from the Activity Day facts (96 quarter-hour counts; zone conversion in the browser via Intl/DisplayTimeZone, never in C#), Programs, Endpoints, and the Correlation Coverage fact. Record drawer opens Filter Search by `finding_refs`; add the module label in `data.js`. Quiet hours: <5% of the busiest hour, only with ≥200 events, mirroring `OsArtifactRiskAnalyzer.cs:240-244`; silent stretch is display-only with the exact wording in §3.9. The demo's summary tables were fictional: compute Programs/Endpoints from real islands as §3.10 says, and show truncation when an island was truncated. Severity colours/tiers per UI.md only; blur only on static chrome; `@media print` fallback; dark and light themes; page-wide date/account filter must apply. Update `docs/report-data-contract.md`. Rebuild: `cd src/report-template && npm run build && cp dist/template.html ../ForenSight.Core/Resources/template.html`. Then generate a real report from an existing facts.json (latest Windows VM sweep under `/Volumes/exFAT`, else a fresh Mac scan with output on `/Volumes/exFAT`, never the Mac disk) and give its path. Run `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null` (macOS has no `timeout`: use the tool timeout, foreground). No broad pkill. One-line comments. Don't touch the C# engine (CorrelationEngine/CorrelationTable). Don't commit; report files changed, bundle size before/after, test counts and the report path.

## Status at end of session 15 (2026-10-23): P4 built, approved by Priyanshu, NOT yet tested/reviewed/audited

- P4 is committed as WIP on `feature/correlation-p4-report` and pushed. It is not merged. Priyanshu approved the look after 7 review rounds, so no further UI change is wanted unless a review finding forces one.
- What shipped in the WIP:
  - **Correlation page:**
    - Findings list: selects in place, and a second click folds the finding.
    - Flow/Graph card at a fixed 660 px with + / − / Reset zoom and pinch-only zoom (ctrl+wheel); a plain wheel never zooms.
    - Expanded view at 95vw × 90vh that fits the normal strips (no snake).
    - Graph labels only for the selected finding.
    - Pinned-node dot fades after 2 s; double-click releases the node; Reset zoom releases all.
    - Evidence button opens a glass overlay flowchart with a fixed header.
    - Record drawer closes on an outside click.
    - Activity heatmap sits above the Storyline.
    - One collapsed "Checks" line replaces the Coverage and Unlinked cards.
    - Scroll chains to the page at the end of every scroller.
  - **New Machine Summary page** (sidebar after Correlation):
    - Programs: every program, most seen first, 25 per page, signing joined by path or hash, `Untrusted` shown as "invalid signature".
    - Network endpoints: a connection map (program → remote, listening sockets collapsed per program) plus a full, sortable table of every connection.
  - **Build:** vendored force-graph 1.51.4. A `vite.config.js` plugin rewrites `innerHTML` → `textContent` in `node_modules` code only, so `Embedded_template_contains_no_innerHTML_style_sinks` passes. Priyanshu accepted this; the security-auditor must check it.
  - **Size:** `template.html` is 900,303 bytes (628,599 before P4).
  - **Tests:** `npm test` 81/81 and the ReportGenerator filter 15/15. The full suite was last run in round 1 (5,546 passed / 0 failed / 1 skipped); rerun it.
- Real report: `/Volumes/exFAT/ForenSight-runs/p4-correlation-report/report.html`. It is a re-render of `vm-results/windows/verify/full-forensic-sweep-20261021T123629Z/facts.json` through `AnalysisPostPass.Apply` → `ReportBudget.Apply` → `ReportGenerator.WriteAsync`. The harness is at `/Volumes/exFAT/ForenSight-runs/p4-correlation-report/harness/` (`regen/` is a .NET console; `*.mjs` are headless-Chromium CDP checks using Playwright's cached Chromium).
- Two pre-review fixes Priyanshu agreed to:
  1. Remove the `__fg` test hook on the graph element in `correlation-graph.js`; no test hooks ship.
  2. Rename the module entry for `analyzers.correlation` facts in `data.js` to "Correlation records", because the sidebar showed "Correlation" twice.
- After P4 merges (approved by Priyanshu 2026-10-23), in order:
  1. **Report-wide column filters (P4c):**
     - A filter icon on column headers in the shared facts table.
     - Timestamps: sort newest/oldest plus a date range. Numbers: sort plus a min/max. Low-cardinality columns: tick boxes. Paths and names: contains/excludes.
     - Its own test pass.
  2. **Signing join on the C# side:**
     - The problem: 220 of 261 programs show "not checked", because `ExecutionSignerRule` drops vendor-signed System32 rows as noise, so their Trusted verdict never reaches the output.
     - The fix: keep a compact signed-path/hash summary that survives the noise drop.
     - Then the two Windows YARA open items. P4b (What changed recently) lands on Machine Summary later.

### Session 16 steps, in order

1. `git checkout feature/correlation-p4-report && git pull`. Start `tools/agent-watchdog.sh 20` in the background.
2. report-frontend (Opus): the two pre-review fixes above, rebuild + copy the template, regenerate the report with the harness. Short.
3. test-engineer → code-reviewer → security-auditor, in that order, using the briefs below. Fixes go back to report-frontend.
4. Full suite, commit + push, `--no-ff` merge to main, push. Keep the branch until Priyanshu says delete.

### Paste-ready brief: P4 tests (`test-engineer`, background)

> On branch `feature/correlation-p4-report` (repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`), write tests for the P4 report Correlation and Machine Summary pages. Read CLAUDE.md, `docs/report-data-contract.md` (Correlation + Machine Summary sections) and `docs/HANDOFF-CORRELATION-ENGINE.md` "Status at end of session 15".
> - **JS (`src/report-template/test/*.test.mjs`, node test runner like the existing ones):** pure-logic tests for `src/report-template/src/modules/correlation*.js`:
>   - finding parsing;
>   - the quiet-hours rule (<5% of the busiest hour, ≥200 events; it shares `tests/fixtures/quiet-hours/cases.json` with C#);
>   - the Programs aggregation and signing join (worst verdict wins; `Untrusted` → invalid; "not checked" only when nothing matches);
>   - the endpoint grouping (listening sockets collapse per program; every connection fact becomes a table row);
>   - the Checks-line bucket counts (each rule in exactly one bucket, summing to the rule count);
>   - pagination;
>   - pinch-vs-wheel classification (ctrl+wheel zooms, plain wheel doesn't).
>
>   Extract a pure helper only where a function is untestable without the DOM, and keep that change minimal.
> - **.NET:** extend `ReportGeneratorTests` so the embedded template contains the Correlation and Machine Summary views, and still has no innerHTML-style sinks and no external URL (`http(s)://` outside data/comments).
> - **Data:** synthetic data only.
> - **Run:** `cd src/report-template && npm test`, then `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`, foreground with the tool timeout (macOS has no `timeout`). No broad pkill.
> - **Comments:** one-line.
> - **Report back:** don't commit; report the tests added and the counts.

### Paste-ready brief: P4 review (`code-reviewer`, background)

> Review the P4 diff on `feature/correlation-p4-report` against main (`git diff main...HEAD -- src/report-template docs/report-data-contract.md`; ignore the built `template.html`). It is the report Correlation page plus the Machine Summary page. Read CLAUDE.md, UI.md and `docs/gateways/correlation-engine.md` §3.8-3.10.
> - **Look for:** correctness bugs (time-zone conversion, filter application, pagination off-by-one, drawer/overlay state, pin/fade timers leaking, event listeners leaking on re-render, resize/fit loops), UI.md violations (invented colours, blur on live surfaces, a fifth severity tier), print rules, and over-engineering or duplication across the `correlation-*.js` files.
> - **Report:** findings ranked, with file:line. Don't edit code.

### Paste-ready brief: P4 audit (`security-auditor`, background)

> Audit P4 on `feature/correlation-p4-report` (report Correlation and Machine Summary pages, `src/report-template`) for the report's offline and forensic rules. Read CLAUDE.md and `docs/report-data-contract.md`.
> - **Focus 1, the build plugin:** the `vite.config.js` plugin that rewrites `innerHTML` → `textContent` in `node_modules` code at build time.
>   - Is it scoped to vendor code only?
>   - Could it break a code path that relied on parsing HTML?
>   - Does any vendor HTML sink survive in another form (`outerHTML`, `insertAdjacentHTML`, `DOMParser`, `createContextualFragment`, `srcdoc`)?
>   - Is force-graph 1.51.4 pinned with a lockfile integrity hash?
> - **Focus 2, injection:** fact strings from the target (paths, process names, command lines, evidence text) reaching the DOM without `textContent`, or reaching SVG attributes or `href`/`style`.
> - **Focus 3, offline:** no network request, no CDN, no `fetch`/`XMLHttpRequest`/`WebSocket`/image beacons, and no test hooks shipped (`__fg` should already be gone).
> - **How to verify:** grep the built `src/ForenSight.Core/Resources/template.html`, and open the real report headless with network logging (harness under `/Volumes/exFAT/ForenSight-runs/p4-correlation-report/harness/`).
> - **Report:** findings ranked; don't edit code.

## Status at end of session 16 (2026-10-23): P4 merged to main

- P4 tested (JS 104/104, ReportGenerator 17/17), reviewed, audited (hostile-fact run: no script ran, no network), fixes applied. Full suite 5,548 passed / 0 failed / 1 skipped.
- Priyanshu's calls: `.cor-stage` blur removed; Evidence overlay backdrop kept at rgba(0,0,0,0.45). Report font is IBM Plex Sans/Mono (UI.md v2.1), verified loading headless; CLAUDE.md font line corrected.
- Skipped, with reason: A4 static graph import (would load force-graph on every report open); the dead Vite preload helper stays, 0 `fetch(` in the bundle.
- Known side effect: under reduced motion the graph redraws only on interaction.
- Harness note: `s13`/`s14.mjs` used `__fg` and no longer work. Delete `._*` files in `harness/regen/` before building.
- **Next:** P4c column filters, then the C# signing join + 2 Windows YARA items, P4b, P5 (W2), P7 (HQ rule pack). P6 is done.

## Status in session 17 (2026-10-23): P5 (W2) built, fix round + gates pending

Branch `feature/correlation-p5-w2` (WIP commit, pushed). P5 plan = gateway §4a (incl. "Calls made at plan time").
- **Built** (analyzer-dev): all 29 deferred subs projected/not-an-act (`Deferred` empty), 14 W2 playbooks + Linux PWGUESS arm, SSH `fingerprint_sha256` (Linux auth + macOS UL), `file_modified_utc` on authorized_keys, VSS-deletion BehaviourRule. Full suite 5,646/0 failed. Coordinator fixes done: SSHKEY 30-day window, ROOTCRON run-as link, P2PSHARE bytes_uploaded>0.
- **Not finished when the session ended:** test-engineer (gap tests) and code-reviewer were running; their results are lost unless they finished. Rerun both (briefs below).
- **Linux VM:** seeded with `tools/vm-seed/seed-linux-p5.sh` (snapshot `pre-p5-seed` taken first; roll back after P5). Ubuntu 26.04 coreutils is multi-call, so a renamed `/bin/sleep` never runs; the seed now copies python. Don't reboot the VM before the final sweep (/tmp holds the root-cron target). `p5tool` must be running (relaunch: `setsid ~/Downloads/p5tool -c "import time; time.sleep(14400)" &`).
- **Sweep recipe** (carving refuses same-device AND FUSE output, so `--no-carve`; output via VMware shared folder `fsout` → `/Volumes/exFAT/ForenSight-runs/p5/vmout`, mounted in the guest with `sudo vmhgfs-fuse .host:/fsout /mnt/fsout -o allow_other`): push with `tools/vm-seed/push-to-linux-vm.sh`, `dotnet build src/ForenSight.Cli -c Release` on the VM, then `sudo dotnet run --project src/ForenSight.Cli -c Release --no-build -- scan --template full-forensic-sweep --lab --no-carve --target / --output /mnt/fsout/<stamp> --case-number <c> --license ~/ForenSight/dev-license/license.forensight --sidecar /home/priyanshu/sidecar`.
- **Early sweep result** (`/Volumes/exFAT/ForenSight-runs/p5/vmout/20261023T121819Z/`, 15,923 facts, 123 s): fired as seeded: SHELLDLRUN, ROOTCRON (both arms), SSHKEY (planted key), HIDDENVM, CLOUDHIT, WALLET; coverage 0 deferred / 0 unknown. **Three defects to fix:**
  1. COR-SSHKEY fired High on the Mac's own long-standing key (`mallikpriyanshu03@gmail.com`), because the seed's edit refreshed authorized_keys mtime. Fix: an entry whose fingerprint already logged in BEFORE the file's modified time is not "planted".
  2. COR-P2PSHARE: 14 findings on any flagged file under a torrent save path. Fix: the flagged file must be the torrent's own content (file/folder name = torrent name under save_path).
  3. COR-PWGUESS (Linux arm) did not fire although the VM has 12 "Failed password for p5guess from 127.0.0.1" then "Accepted password" (17:11 IST). Find why.
- **Mac:** sudo needs Priyanshu's password, so the Mac sweep is his to run. The current Mac shell history has no `xattr … quarantine` line, so COR-GATEKEEPER can only be shown quiet on this Mac.
- **Remaining, in order:** analyzer-dev fixes 1–3 → test-engineer → code-reviewer → security-auditor → final Linux sweep (log in docs/LINUX-VM-PROGRESS.md) → Mac sweep → full suite → commit, push, `--no-ff` merge to main, push. Start `tools/agent-watchdog.sh 20` first.

### Paste-ready brief: P5 fix round (`analyzer-dev`, background)
> Fix three P5 defects on branch feature/correlation-p5-w2 (repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight; read docs/HANDOFF-CORRELATION-ENGINE.md "Status in session 17" and gateway §4a first). Real data: /Volumes/exFAT/ForenSight-runs/p5/vmout/20261023T121819Z/*/facts.json. (1) COR-SSHKEY: no anchor when the same fingerprint logged in before the authorized_keys file_modified_utc. (2) COR-P2PSHARE: flagged file must be the torrent's own content (name match under save_path). (3) COR-PWGUESS Linux arm did not fire on the VM's 12 failed + 1 accepted p5guess logins from 127.0.0.1 — find and fix. Positive + negative test each. Foreground `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`; no broad pkill; one-line comments; do not commit. Return the full-suite line.

### Paste-ready brief: P5 gap tests (`test-engineer`) and review (`code-reviewer`)
> Same as session 17's launch: test-engineer adds §6 negatives per W2 playbook, uid/auid trap tests, hostile normaliser input, forensic-integrity for the new SSH file-time field, determinism/playbooks-off/tripwire/banned words, replay over the Linux captures; code-reviewer reviews `git diff main...` against gateway §4a and the dev's deviation list (in the WIP commit message), read-only, must-fix vs follow-up. Then security-auditor on the same diff (footprint: the new `file_modified_utc` read; hostile shell-history/cron/XBEL input through the normalisers).

## Status in session 18 (2026-10-24): P5 (W2) DONE and merged; follow-ups, P4c, P7 next

P5 W2 is merged to main (`ab4e8e5`). Linux sweep `FINAL-20261023T174324Z` and Mac sweep `FINAL-20261023T174718Z` (both under `/Volumes/exFAT/ForenSight-runs/p5/`) are logged and clean. Full suite 5,729 passed / 0 failed / 1 skipped. Dead `HANDOFF-SESSION-*`, `HANDOFF-NOISE-PROGRAMME` and `HANDOFF-x64-RAM-TESTING` docs were deleted (git history keeps them); a few old docs still cite them by name.

**Order the operator set:** (A) P5 follow-ups, (B) P4c column filters, (C) P7 HQ rule pack. Then the C# signing join + 2 Windows YARA items, and P4b.

**(A) P5 follow-ups**
1. Activity heatmap (`src/report-template/src/modules/correlation-activity.js` ~139-142): drop the long "Silent stretch(es): … No records — the PC was off…" paragraph. The dashed amber ring and the per-day hover (line ~169) already show it; keep those. Also trim the quiet-hours line if it is equally wordy. Rebuild `template.html` (see CLAUDE.md Commands), check on a real Mac report.
2. PathRel steps (`CorrelationEngine.cs` ~1297, ~1317) hash every entry to 0, so each anchor scans every candidate (quadratic on P2PSHARE, CLOUD x2, HIDDENVM, WALLET). Index by folder `PathKey` or cap and disclose.
3. COR-GATEKEEPER app-ran branch is dead for unrecognised bundle ids (`MacExecutionUsageCollector.cs:172` emits `FriendlyName`, null for unknown). Emit the raw bundle id or a stem field; build the gateway's "not on an Apple-signed path" guard.
4. COR-BROWSERWIPE profile key = browser + profile folder name ("Default" collides across users): add the OS account from the path.
5. Loopback guessing: wtmp/btmp, auditd, macOS Unified Logs still use `Norm.Endpoint`; use `Norm.LoginEndpoint` where it is a login.
6. COR-DOCPROG interpreter list: add rundll32, regsvr32, certutil, python, perl.
7. `CronCommand`/`CronUser` repeat the split code (one helper). `Admissible` letting an account-only link reach an undated record (`CorrelationEngine.cs` ~1507): confirm it is needed or restore the strict rule.
8. `JoinKeys.PathKey` folds `/private/{var,tmp,etc}` on every OS; make it macOS-only.
9. SSH Keys/Trust brief in `sub-artifact-briefs.json` still omits the key-file change time; add it.
10. macOS COR-SSHKEY cannot fire until a macOS collector emits authorized_keys: decide whether to build one (needs a gateway check) or leave disclosed.

**Housekeeping:** roll the Linux VM back to snapshot `pre-p5-seed`. Before any release tag, run CI's test filter on the Windows laptop and Linux VM.

### Paste-ready start for the new chat
> Continue ForenSight correlation work. Read docs/HANDOFF-CORRELATION-ENGINE.md "Status in session 18" first. Branch from main. Order: (A) the P5 follow-ups, starting with removing the long silent-stretch paragraph from the activity heatmap, (B) P4c column filters, (C) P7 HQ rule pack (check docs/gateways/correlation-engine.md covers it). Start tools/agent-watchdog.sh 20 first. analyzer-dev builds, then test-engineer, code-reviewer, security-auditor. Big outputs to /Volumes/exFAT. One final sweep at the end, Mac sweep command to me. Take your recommended option as my approval; bring me only scope calls with no clear recommendation.

## Status in session 19 (2026-10-24): the work list

Branch `feature/correlation-p5-followups`, from main. Nothing has been committed yet. The specs for this session are gateway §4b (P7) and §4c (posture fold and Machine Summary conclusions) in `docs/gateways/correlation-engine.md`. Pipeline: analyzer-dev or report-frontend builds, then test-engineer, then code-reviewer, then security-auditor. Run one final sweep at the end, and give Priyanshu the Mac sweep command.

| # | Item | Owner | Status |
|---|---|---|---|
| 1 | A1: heatmap. Silent-stretch paragraph removed, quiet-hours line cut to one sentence | report-frontend | built |
| 2 | A9: SSH Keys/Trust brief gains the key-file change time | report-frontend | built |
| 3 | A2–A8: PathRel folder index (replay must give identical findings), Gatekeeper raw bundle id plus Apple-path guard, BROWSERWIPE OS account, LoginEndpoint, DOCPROG interpreters, Cron helper and the `Admissible` call, PathKey `/private` folding macOS-only | analyzer-dev | built (5,754/0). Replay identical except BROWSERWIPE (home folder) and PWGUESS (auditd loopback). The final Mac sweep must show a non-empty `bundle_id` on App Usage |
| 4 | A10: macOS authorized_keys collector. Not built this round (needs a gateway check); COR-SSHKEY on macOS stays disclosed | — | deferred |
| 5 | P4c: column filters in the shared facts table (time, number, tick-box and text kinds). Tick boxes and text match on the displayed value | report-frontend | built |
| 6 | Dashboard charts match the sidebar. Every chart now reads `viewIndex` per (module, sub), with "Sub (Module)" labels where a name repeats. Level-2 severity charts no longer depend on `fact.ModuleId`. 204 numbers checked on the real Windows report | report-frontend | built |
| 7 | Machine Summary layout. Programs card sized to its rows. Endpoint map uses the full card width (groups in columns), readable text (≥ 11px) instead of being zoomed out, and the table sized to its content. Other cards checked for empty space. Verify on the Mac and Windows reports at 1500px and 390px | report-frontend | built (Programs card 340px on the Mac, was a fixed 560px; map 1:1 with ≥ 11px text; no page scroll at 390px) |
| 7b | Draggable column resize (`makeColumnsResizable`, as in facts-table) on every Correlation and Machine Summary table: endpoints connections, summary, Programs, findings, Checks | report-frontend | built |
| 7c | App Usage `bundle_id` brief; Windows 4624/4625 → `LoginEndpoint`, plus a guard: a loopback logon against a machine or service account never anchors (`CorrelationTable.NotAPerson`). Windows replay: one new Medium PWGUESS on the seeded `p2-admin` (6 × `::1` failures, then a type-3 success), a true positive | report-frontend / analyzer-dev | built, committed |
| 7d | Mac Programs shows only 3 programs, one named "2.1.209" (the Claude version folder, not an app name). Find why Mac execution sources (App Usage, KnowledgeC, …) do not reach Programs, and name each program by its executable or bundle, not its parent folder | report-frontend + analyzer-dev | open (raised by main session) |
| 8 | P7: HQ rule pack from `sidecar/correlation/*.json` (declarative, no code), SHA-256-disclosed, each bad file rejected whole and disclosed, with caps (gateway §4b) | analyzer-dev | next chat (plan below) |
| 9 | Retire Machine Posture. Its machine-wide concealment verdict becomes `COR-POSTURE-01`; off-host evidence becomes unscored `Off-host Evidence` facts. Remove the analyzer, its tests, its registration and its uses (gateway §4c checklist) | analyzer-dev | after item 8 |
| 10 | Machine Summary opens with "What we concluded about this machine": encryption, live threats, correlated findings, concealment posture, evidence not on this disk, not examined. "None found" or "Not assessed", never blank (gateway §4c) | report-frontend | after item 9 |
| 11 | Gates: test-engineer, then code-reviewer, then security-auditor, over all of the above | — | pending |
| 12 | Final sweep. Linux VM, then the Mac command for Priyanshu (must confirm a Gatekeeper bundle-id field appears in a real Mac run). Full suite, then commit, push, `--no-ff` merge to main | main session | pending |

**Still queued after this branch:** the C# signing join, the 2 Windows YARA items, and P4b (What changed recently). Roll the Linux VM back to `pre-p5-seed`. Before any release tag, run the CI test filter on the Windows laptop and the Linux VM.

**Harness:** the regen harness is `/Volumes/exFAT/ForenSight-runs/p4-correlation-report/harness/`. After a regen, check the new template is really embedded with `grep -c <new-marker> out/report.html`. `swap.mjs` is the fallback.

### Session 19 end: committed; P7 plan from analyzer-dev

Committed on `feature/correlation-p5-followups` (pushed):
- `4d6c3e6`: the report side, items 1, 2, 5, 6, 7, 7b and the 7c brief.
- The C# follow-ups commit: items 3 and 7c. Suite 5,760 passed / 0 failed / 1 skipped.

Not merged yet. The gates (item 11) and the sweep (item 12) still run over the whole branch.

**P7 build plan (analyzer-dev; accepted; build to gateway §4b plus this):**
- **Code:** `analyzers/CorrelationPack.cs` reads `sidecar/correlation/*.json` through `SidecarPaths.ListFiles`. `Apply` passes the loaded playbooks into `new CorrelationEngine(..., playbooks)`. `playbooksOff` skips packs too.
- **File shape:** `{"playbooks":[{id, name, group, other_explanations[], note?, shared_key?, episodic?, require_signal?, min_steps?, steps[]}]}`.
  - Steps use the snake_case `Step` flags.
  - Code-only members are left out: `AnchorBy`, `AnchorAccount`, `AnchorFinal`, `Pair`, `SkipNote`.
- **Where:** a list of conditions that are ANDed, each `{field, op, value|values}`.
  - Ops: equals, in, contains, exists, gt, lt, regex.
  - Fields: `tag`, `family`, `signal`, `path`, `name`, `account`, `endpoint`, `sha1`, `vol`, `pid`, `sid`, `group`, `actor`, `parent`, `user`, `target`; `traits` (contains); `ticks` and `path_depth` (gt/lt).
- **Parsing:** `JsonDocument` with a whitelist of property names. Anything unknown rejects the whole file.
- **Regex:** NonBacktracking with CultureInvariant, at most 256 characters, a 1 s timeout (a timeout counts as no match), compiled at load. An unsupported construct is a load-time rejection.
- **Validation:** ids start `HQ-` and are unique. Caps: 64 files, 256 KB per file, 50 playbooks, 8 steps. No severity field.
- **Disclosure:** a footprint line for each rejected file, `DisclosureLoad` for each loaded file, `rule_source = "hq-pack:<file>@<sha8>"`, and pack rules listed in Coverage.
- **Equivalence proof:** pick a built-in that FIRES on a real replay (HIDDENVM, CLOUDHIT or WALLET on the Linux/Mac captures). Re-express it under an `HQ-` id and diff everything except `finding_id` and `rule_id`.
- **Tests:** each rejection path, the caps, a hostile regex, determinism, `playbooksOff`, duplicate ids.
- **Shipped:** `sidecar/correlation/README.md` and no live pack.

**Replay baseline:** the clean `main` clone is at `/Volumes/exFAT/ForenSight-runs/p5-followups/main-base`. Never `git stash` while another agent shares the tree.

### Paste-ready start for the new chat
> Continue ForenSight correlation work on branch feature/correlation-p5-followups (git pull first). Read docs/HANDOFF-CORRELATION-ENGINE.md "Status in session 19" (the work list and "Session 19 end"), and gateway §4b/§4c in docs/gateways/correlation-engine.md. Start tools/agent-watchdog.sh 20 first. Order: item 8 P7 (analyzer-dev, plan in the handoff) → item 9 retire Machine Posture → item 10 "What we concluded" panel (report-frontend, after analyzer-dev sends the COR-POSTURE-01 / Off-host Evidence field names) → item 7d Mac Programs → item 11 test-engineer, code-reviewer, security-auditor → item 12 final sweep (Linux VM, Mac command to me) → merge. Commit and push after every finished feature. Big outputs to /Volumes/exFAT. Take your recommended option as my approval; bring me only scope calls with no clear recommendation.

## Status in session 20 (2026-10-24): items 8, 7d, 10 done; item 9 WIP

Branch `feature/correlation-p5-followups`, pushed.
- `757d244` item 7d. Mac Programs is named by its bundle or executable leaf, and Apple-shipped POSIX paths (`/System/`, `/bin/`, `/sbin/`, `/usr/{bin,sbin,libexec}/`, `/Library/Apple/`) are left out unless a record is Medium or above. The number left out is disclosed. Mac: 3 → 141 programs (958 OS-shipped not listed). Windows: 261 → 262. Report-only change. Optional follow-up: add App Usage and Persistence (On-Disk Catalog) to `FrequencyStacker.ExecutionArtifacts`.
- `4efb86c` item 8, P7 HQ rule pack.
  - `CorrelationPack.cs`; the schema doc is `docs/correlation-hq-pack.md`, because `sidecar/` is gitignored.
  - `Fields.rule_source = hq-pack:<file>@<sha8>` is set on pack findings only. The disclosure line reads "Correlation: loaded HQ rule pack …".
  - Equivalence: HIDDENVM, CLOUDHIT, P2PSHARE and ARCHIVESTAGE re-expressed as a pack give an empty diff on the Linux and Mac captures (`/Volumes/exFAT/ForenSight-runs/p7/`). ARCHIVESTAGE fired nowhere.
  - Suite 5,802 / 0 failed / 2 skipped.
- `da8872c` item 10: the "What we concluded about this machine" panel (`machine-conclusions.js`) and the rule-source line on the finding card. npm 125/125. Screenshots are in `/Volumes/exFAT/ForenSight-runs/p5-followups/item10/`.
- `3ae8f19` **item 9, WIP. Stopped by the session limit just before its full-suite run.**
  - Built: `CorrelationPosture.cs`, `CorrelationPostureTests.cs`, and the analyzer and its tests deleted.
  - Edited: ModuleRegistration, CorrelationTable, TorrentResumeCollector, CryptoWatchlist, the briefs json, and the docs.
  - Off-host fields (report-frontend builds against them): `item_kind` (vm|container|cloud), `item`, `location`, `reason`, `source_module`, `source_sub_artifact`, `source_path`. Posture fields: `posture_score`, `posture_signals`, `not_examined`.
  - **Not done or not verified:**
    1. Full suite.
    2. Rebuild `template.html`, because `sub-artifact-briefs.json` changed and the template was not rebuilt after it.
    3. Replay comparison of old posture vs new on Linux, Mac and Windows, to `/Volumes/exFAT/ForenSight-runs/p5-followups/item9/`.
    4. Confirm every §4c checklist line (grep "Machine Posture" and "analyzers.posture" in src, tests and templates).
    5. Its playbooksOff decision.

**Item 9 verified (session 21).** 3ae8f19 was complete; no code change. Suite 5,799 / 0 failed / 2 skipped. Template rebuild byte-identical. Replay (`/Volumes/exFAT/ForenSight-runs/p5-followups/item9/`): Linux unchanged (Medium 8); Mac High 16→19, 3 Off-host rows (iCloud Drive, two VeraCrypt containers); Windows High 9→12, now High via the High watchlist constituent (§3.6). The watchlist signal now counts `analyzers.keywordhash` hits, because correlation runs after analyzers. Kept. "Virtual disk not examined" is no longer an off-host item, because it is on-host and §4c names only vm|container|cloud. Kept. playbooksOff also turns COR-POSTURE-01 off; Off-host Evidence stays on.

**Remaining order:** finish item 9, then item 11 gates (test-engineer → code-reviewer → security-auditor over `git diff main...`), then item 12, then merge `--no-ff`.

**Item 12 is a targeted Mac sweep only, with no Linux sweep** (Priyanshu, 2026-10-24).
- Why no Linux sweep: nothing on this branch changed a Linux collector. Instead, replay the Linux capture `/Volumes/exFAT/ForenSight-runs/p5/vmout/FINAL-20261023T174324Z/2026-CF-0042/facts.json` through the new analyzers.
- Leave out Document Text (30 of the last sweep's 35 min), plus carving, RAM and Deleted Files.
- Give Priyanshu this command (build first: `dotnet build src/ForenSight.Cli -c Release`):
  `sudo dotnet run --project src/ForenSight.Cli -c Release --no-build -- scan -m macos.artifacts,macos.artifacts.lab,crossplatform.browser,crossplatform.encryption,crossplatform.liveioc,crossplatform.osmetrics,crossplatform.filecategory --lab --target / --output /Volumes/exFAT/ForenSight-runs/p5-followups/mac-<stamp> --case-number 2026-CF-0042 --license dev-license/license.forensight --sidecar sidecar`
  Check that the module list parses; analyzers run automatically.
- Must show:
  - a non-empty `bundle_id` on App Usage;
  - Programs at about 141 with the OS-shipped disclosure;
  - COR-POSTURE-01;
  - Off-host Evidence;
  - the conclusions panel;
  - no Machine Posture module.

**Housekeeping:** roll the Linux VM back to `pre-p5-seed`.

### Paste-ready brief: finish item 9 (`analyzer-dev`, background)
> On branch feature/correlation-p5-followups (repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight), commit 3ae8f19 is a WIP of item 9 (retire Machine Posture, gateway docs/gateways/correlation-engine.md §4c). The previous agent was stopped just before its full-suite run. Read CLAUDE.md, §4c, and docs/HANDOFF-CORRELATION-ENGINE.md "Status in session 20". Review `git show 3ae8f19` against the §4c checklist and finish anything missing (grep "Machine Posture" and "analyzers.posture" across src, tests and templates; docs keep only historical mentions). Keep the Off-host and posture field names exactly as listed. Rebuild the template (`cd src/report-template && npm run build && cp dist/template.html ../ForenSight.Core/Resources/template.html`). Replay old-vs-new posture on the Linux, Mac and Windows captures named in the handoff, writing to /Volumes/exFAT/ForenSight-runs/p5-followups/item9/, and explain the differences. Run the full suite in the foreground: `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`. No broad pkill, one-line comments, do not commit. Report the files changed, the replay comparison, the suite line, and your playbooksOff decision.

### Paste-ready start for the new chat
> Continue ForenSight correlation work on branch feature/correlation-p5-followups (git pull first). Read docs/HANDOFF-CORRELATION-ENGINE.md "Status in session 20". Start tools/agent-watchdog.sh 20 first. Order: finish item 9 (analyzer-dev, brief in the handoff) → commit/push → item 11 test-engineer, code-reviewer, security-auditor over the branch → item 12 targeted Mac sweep (give me the command; no Linux sweep, replay the Linux capture instead) → merge --no-ff to main. Commit and push after every finished feature. Big outputs to /Volumes/exFAT. Take your recommended option as my approval; bring me only scope calls with no clear recommendation.

## Status in session 21 (2026-10-24): items 9, 11, 12 done; merged to main

- Item 9 verified (see the note above "Remaining order" in session 20).
- Item 11 gates:
  - `5ab772b` test-engineer: +50 C# tests and +4 npm tests (pack hardening, posture boundary, conclusions panel). No bugs found.
  - `3bd5675` + `64a0f26` code-reviewer and security-auditor fix round:
    - Mac `OwnerPath` MacAlias fold. The C2-origin rule missed `/private/tmp`.
    - The COR-GATEKEEPER guard now tests the xattr target, not the tool; `/usr/` is narrowed to bin/sbin/libexec.
    - Pack hardening:
      - enum comma lists are rejected;
      - symlinks, FIFOs and non-regular files are rejected through a bounded single read (libc `open` with O_NONBLOCK);
      - free text containing NeedsEsc chars is rejected;
      - the file name is cleaned.
    - Off-host dedupe is ordinal-minimum; the label comes from `VolumeOf` for `/media` and `/run/media`; the provider is matched on the folder name ("megan" is no longer MEGA).
    - The watchlist disclosure is written once.
    - Report: `Map.groupBy` removed (it broke Machine Summary on Chrome <117 and Safari <17.4); filter-scroll close and listener leak fixed; a no-ES2023 tripwire test added.
  - `e59714b` benchmark: COR-POSTURE-01 is exempt from the bridge check, because it is a machine-level rollup.
  - `d15db06` perf. Correlating 1M facts allocated 231 MB on the branch and 207 MB on main; it now allocates 158 MB. The cause was per-event closures in `MarkJustCreated` (already on main) and in the PathRel index (added on this branch). The Linux replay is byte-identical before and after.
- Final suite: 5,870 / 0 failed / 2 skipped; benchmarks 2/2; npm 130/130.
- Item 12, targeted Mac sweep `/Volumes/exFAT/ForenSight-runs/p5-followups/mac-20261023T221243Z/`, 213,876 facts. Headless checks are in `item12/`.
  - App Usage: 3,783 of 3,817 rows carry `bundle_id`.
  - Programs: 141, with "957 OS-shipped programs not listed".
  - COR-POSTURE-01: High, score 19, 7 signals.
  - Off-host Evidence: 3 rows.
  - The conclusions panel renders.
  - No Machine Posture.
  - No console errors and no network requests.
- Linux: no sweep, per Priyanshu. The capture replays through the final analyzers (`item9/zz-after.jsonl`).
- Lesson: the sweep binary must sit on the medium the licence is bound to. A build on exFAT gets SerialMismatch, so build to the Mac disk and write only the output to exFAT.
- Open, not blocking:
  - Safari 15.0–15.3 lacks `Object.hasOwn` and `Array.at`, both used in the report.
  - "Virtual disk not examined" is not an off-host kind.
  - Optional: add App Usage and Persistence (On-Disk Catalog) to `FrequencyStacker.ExecutionArtifacts`.
  - Roll the Linux VM back to `pre-p5-seed`.
