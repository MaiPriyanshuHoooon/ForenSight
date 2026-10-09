# Handoff: session 2026-10-09 C (Kind fix, briefs, Unified Logs round 2 on a branch)

Background agents from the old chat are **gone**. Relaunch them from the briefs in §5; they cannot be resumed.

**Operator rules set this session** (in CLAUDE.md and memory):
- **Global standards** (CLAUDE.md, new section near the top). Parallelism, performance, noise reduction, "About this artifact" briefs and real-host verification apply to EVERY module and every new feature.
  - When a new cross-cutting improvement lands, add a row to that table the same session.
  - Add back-fill items to `docs/MODULE-INTELLIGENCE-PASS.md` for every module it hasn't reached yet.
- **One final sweep.** Do NOT ask the user for the 10-minute elevated sweep after each step.
  - Batch all work.
  - Verify between steps with synthetic tests and unelevated single-module runs that agents do themselves.
  - Ask for ONE final sweep at the end.
- **External IP** (opt-in HTTPS lookup) is the one approved scan-time network call (CLAUDE.md).

## 1. Done and on `main` (all pushed)

| Commit | What |
|---|---|
| `d7547c3` | **Spotlight Kind fix.** `PickKind` takes `en`, then `en_*`, then the first entry. The real-host probe showed the dbStr-5 list opens with the unlocalized `NSStringPboardType` under an empty suffix and under `Base`. Also adds the real-host probe test (`SpotlightRealHostProbe`, skipped unless `FORENSIGHT_REALHOST_PROBE=1`) and the Unified Logs briefs. |
| `0528b94` | Briefs for 8 unbriefed sub-artifacts, plus **`tools/check-briefs.py`** (142 emitted, 0 missing). GUI tests now run `vm.Start()` on the UI thread. Root cause: a test-harness issue with the singleton FDA command, not a product bug. |
| `7b89bfc` | Spotlight `contact_alternate_names` no longer repeats the file's own name. Real host: all 725 file rows were self-names. Contacts keep the field. |
| `d6d012a`, `873d7ea`, `c094535` | CLAUDE.md: Global standards; briefs as a standard; the External IP exception. |
| `e786049` | **Unified Logs audit and plan:** `PLAN-SYSTEM-NOISE-FILTERING.md` §13. |

**Not yet verified on the real host:** the Kind fix and the alternate-names fix. Both wait for the final sweep.

## 2. Built, NOT on `main`: branch `ul-round2` (`77ec0d8`, pushed)

**Unified Logs §13 P1–P8, plus every code-review and security-audit finding.** Worktree at `../ForenSight-ul2`.

What it contains:
- **Concurrent passes.** Per-group `log show` passes, capped at `min(passes, cores/2)`.
- **USB pass.** The kernel USB pass has a 180 s timeout and its own coverage-end disclosure.
- **Merges.**
  - Away Session merges lock + sleep + wake.
  - Bluetooth matches both `Device connected` and `Device ready`, one row per device, with the latest name.
  - Crash loops merge when crashes are ≤5 min apart.
- **Columns.**
  - `record_type` per event family; the front-end splits the tables on it.
  - A `summary` column.
  - Decoded fields.
  - `message` is omitted only when the text is byte-identical on every row.
- **Disclosures.** Sudo ceiling (Live only), unexercised families, orphan risk, low-core ceiling.
- **Tests:** `UnifiedLog|ProcessRunner|OsArtifactsCliIntegrity` 84/84; `check-briefs` 0 missing.

**Before merging to main:**
1. Run a quick code-reviewer pass on the round-2 delta: `git diff e786049..ul-round2`. Round 1 was reviewed and audited; the round-2 fixes have not been re-reviewed.
2. Merge `ul-round2` into `main`, run the full filtered suite, and push.
3. Then: `git worktree remove ../ForenSight-ul2`.

**Real-host status:**
- Round 1 Live ran unelevated: `reports/unified-logs-r2/2026-CF-0911`.
  - 69 facts.
  - 48.6 s tier time, against 52 s.
  - The split passes returned 111 rows, the same as the single predicate.
- The plan projected about 28 s and the tier did not get there. The `loginwindow` pass is the floor. A possible follow-up is to time-slice that pass with `--start`/`--end`.
- Lab was never run on the real host. `2026-CF-0912` was a dud: it was missing the `--lab` flag.

## 3. Next, in order

1. **Cut-short probe.** This is the only sudo step before the final sweep.
   - Run it when nothing else is running. **It loads the whole store into RAM, and the Mac ran out of memory last time** when two copies ran beside a benchmark.
   - The earlier result was `restAllZero=0 notAllZero=184`: the 92 cut-short blocks per store file are NOT padding, so records are probably being lost.
   - The per-block detail lines are still needed:
     ```bash
     cd "/Users/priyanshu/Desktop/Forensic Tool/ForenSight" && sudo env FORENSIGHT_REALHOST_PROBE=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 dotnet test tests/ForenSight.Tests -c Release --no-build --filter "FullyQualifiedName~SpotlightRealHostProbe" --logger "console;verbosity=detailed" | grep -E "^\s*(== |cut-short|\S*store\.db:|CUT-SHORT)"
     ```
     Build as the normal user first.
   - Then brief collector-dev (§5) to fix the block walk in `SpotlightStoreParser`. The cut-short site is the `len == 0 || len > …` check, which has the `CutShortProbe` hook.
2. **Review and merge `ul-round2`** (§2).
3. **Scan-time regression** (7m00s → 10m12s).
   - The perf-engineer was stopped mid-measurement (low RAM).
   - Its unreviewed benchmark file is in `git stash@{0}` ("perf-agent WIP: SpotlightR4CostBenchmarkTests"). Restore it with `git stash pop stash@{0}` if useful.
   - Relaunch with the §5 brief. It measures and proposes; the user picks the option. Classify-before-analyze weakens the scored-hit safety net, so that is the user's call.
4. **Build the chosen speed fix.**
5. **ONE final elevated sweep.** Verify everything, then re-run the survival replay: `python3 tools/spotlight-survival-replay.py`, editing `NEW`/`OLD`.
   ```bash
   cd "/Users/priyanshu/Desktop/Forensic Tool/ForenSight" && dotnet build ForenSight.sln -c Release && time sudo src/ForenSight.Cli/bin/Release/net8.0/forensight scan --module macos.artifacts.lab --lab --target / --output reports/final-r5 --case-number 2026-CF-0913 --license dev-license/license.forensight
   ```
   Things to check:
   - **Kind:** about 6,446 rows should now read "Plain Text Document".
   - **`contact_alternate_names`:** only on contact rows.
   - **S9 count:** about 6.5k projected.
   - **Unified Logs Lab:**
     - about 45–50 facts;
     - Away Sessions;
     - Bluetooth `connect_count` > 0;
     - whether the USB pass hits its 180 s timeout.
   - **Timing** against 10m12s.
   - **Survival gate.**
6. **Small decision for the user:** Spotlight keeps `Library/Logs/DiagnosticReports`, but the FSEvents `crash-diagnostic-report` rule removes it (§12.8a).
7. **Later:** the rest of the macOS pass, Phase 4, then packaging and branding.

**Housekeeping:**
- `reports/unified-logs-r2/2026-CF-0912` is a root-owned dud run. Remove it with `sudo rm -rf`.
- The `CutShortProbe` hook in `SpotlightStoreParser` stays until item 1 is fixed. Remove it afterwards, together with the probe test if it is no longer wanted.

## 4. Waiting on the user

- The cut-short probe output (§3 item 1).
- Later: the speed-fix choice, then the one final sweep.

## 5. Paste-ready agent briefs

**collector-dev (cut-short block walk)**
> On `main` in /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read `docs/HANDOFF-SESSION-2026-10-09-C.md` §3 item 1 and `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §12.
>
> **The problem.** `SpotlightStoreParser`'s per-block record walk stops when it reads a record length that is 0 or exceeds the block. This happens in 92 blocks per store file. The real-host probe shows the rest of the block is NEVER all-zero (`notAllZero=184`), so records after the cut are probably lost.
>
> **The evidence.** The user's probe output (pasted below) gives the offset, the length read and the block length for 5 cases.
>
> **Your job.** Work out the true record framing at those offsets, for example:
> - a different length width or varint;
> - an alignment pad;
> - a record type that doesn't carry a length.
>
> Fix the walk so that it resumes correctly. Add a synthetic test built from the observed shape. Make sure no record is double-counted.
>
> **Rules:**
> - One-line comments.
> - `Severity = null`.
> - No child process.
> - Build as the normal user.
> - Don't commit.
>
> Run the `Spotlight|Noise` filter.

**perf-engineer (scan-time regression)**
> On `main` in /Users/priyanshu/Desktop/Forensic Tool/ForenSight. The elevated `macos.artifacts.lab` scan regressed from 7m00s to 10m12s after Spotlight round 4. Timings are in the `footprint.json` of `reports/spotlight-r4/2026-CF-0910` and `reports/lab-timing-2/2026-CF-0907`:
> - Spotlight tier: 60 → 146 s
> - fact read-back: 87.7 → 121 s
> - Keyword Hits: 49.7 → 211 s
>
> 278,286 Spotlight rows are classified noise and dropped only AFTER the analyzers have run. A previous attempt left an unreviewed benchmark in `git stash@{0}`; you may reuse it.
>
> **The machine is RAM-constrained.** Don't load the 268 MB `facts.json` whole; stream it. Don't run alongside other heavy jobs.
>
> **Measure first:**
> - where the Keyword Hits time goes, by Spotlight field;
> - for the Spotlight tier, decode vs path building vs liveness.
>
> **Then propose 2–3 options with projected savings**, including:
> - skip analyzer scanning of fields with no evidentiary text;
> - hard-exclude the zero-suspect-surface S2/S3/S5/S6/S7 trees at collection (CLAUDE.md §2a trade-off);
> - cheaper liveness.
>
> Mark one as Recommended. Don't build anything, and don't commit.

**code-reviewer (ul-round2 delta)**
> In /Users/priyanshu/Desktop/Forensic Tool/ForenSight, review `git diff e786049..ul-round2`, the Unified Logs round 2. Round 1 was already reviewed. Check that every listed finding was fixed correctly, especially these:
> - the per-pass coverage disclosure;
> - exact-only `message` omission (CLAUDE.md §2c: 100% of raw evidence survives);
> - Bluetooth `connected` + `ready`, and the latest `device_name`;
> - the pid-paired, USB-only kill allowlist in `OsArtifactsCliIntegrityTests`;
> - `record_type` splitting.
>
> Report findings ranked by severity. Don't edit files.

## 6. What to tell the user first

- **Done:** the Kind fix, the briefs, the alternate-names fix and the GUI tests are on `main`.
- **Unified Logs round 2** is built and its tests pass, but it is on branch `ul-round2` until a quick re-review.
- **One sudo step before the final sweep:** the cut-short probe, run with nothing else open.
