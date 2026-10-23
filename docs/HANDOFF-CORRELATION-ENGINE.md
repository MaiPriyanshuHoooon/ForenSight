# Handoff: correlation engine (updated 2026-10-24, end of session 21)

**Read this first in a new chat.** Then read CLAUDE.md and the approved gateway, `docs/gateways/correlation-engine.md`. The gateway is the spec. This file says where things stand and what comes next. The per-session history (sessions 3–21) was removed from this file on 2026-10-24; `git show 478f5e6:docs/HANDOFF-CORRELATION-ENGINE.md` has it.

## Where things stand

Everything is on `main` (merge `1d71462`). Nothing is in flight, and no branch is open.

| Phase (gateway §4) | Status |
|---|---|
| P0 gateway doc | done |
| P1 engine core, generic layers 2–5, Coverage, Activity Day | done |
| P2 Windows W1 playbooks, FS sources as corroborating-only (§3.1a) | done |
| P3 1M-fact benchmark with planted chains | done (158 MB alloc, ~2.8 s) |
| P4 report Correlation page; P4c column filters | done |
| **P4b What changed recently** | **not built — next** |
| P5 macOS + Linux W2 playbooks + follow-ups | done |
| P6 speed work: 6a and 6c done, 6b dropped by Priyanshu | done |
| P7 HQ rule pack (`sidecar/correlation/*.json`, §4b, schema in `docs/correlation-hq-pack.md`) | done |
| §4c Machine Posture folded in as COR-POSTURE-01 + Off-host Evidence; "What we concluded" panel | done |

Last verified state:
- Suite: 5,870 / 0 failed / 2 skipped.
- Benchmarks: 2/2.
- npm: 130/130.
- Mac sweep: `/Volumes/exFAT/ForenSight-runs/p5-followups/mac-20261023T221243Z/`, 213,876 facts. Programs 141; COR-POSTURE-01 High 19; 3 Off-host rows; no console errors.
- Linux capture replay: `/Volumes/exFAT/ForenSight-runs/p5/vmout/FINAL-20261023T174324Z/2026-CF-0042/facts.json`.

## Next work, in order (one branch, one final sweep)

Branch from `main` (suggested name `feature/correlation-tail`). Pipeline per item: the dev agent builds, then test-engineer, code-reviewer and security-auditor run over the branch. code-reviewer and security-auditor can run in parallel as report-only, followed by one fix round. Commit and push after each finished item.

1. **C# signing join** (analyzer-dev; report-frontend for the view).
   - Problem: on the Windows laptop, 220 of 261 programs show "not checked". `ExecutionSignerRule` drops vendor-signed System32 rows as noise, so their Trusted verdict never reaches the output, and the report's Programs card (`correlation-summary.js`) joins signing only from the facts that survived.
   - Fix: keep a compact signed-path/hash summary that survives the noise drop, and have Programs read it. The rule stays the same:
     - the worst verdict wins;
     - `Untrusted` shows as "invalid signature";
     - "not checked" only when nothing matches.
   - Check: re-render the Windows capture `vm-results/windows/verify/full-forensic-sweep-20261021T123629Z/facts.json` and count the "not checked" rows before and after.
2. **Two Windows YARA open items** (analyzer-dev).
   1. Confirm the Windows Defender YARA cost (earlier 4.7 / 11.5 / 4.0 s) from the timing line on the next laptop run.
   2. `yr --scan-list` with non-ASCII and `\\?\` paths on Windows. The YARA tests skip on Windows, so this half was never real-host verified. Needs the Windows laptop. Batch it with the laptop run.
3. **P4b What changed recently** (analyzer-dev builds the C# summary fact; report-frontend builds the view on Machine Summary).
   - Spec: gateway §3.5 "First seen in the last 7/30 days before acquisition" and §3.10. The fact counts, per category, items first seen 7 and 30 days before acquisition: programs, autoruns, accounts, USB devices, endpoints, services.
   - Needs:
     - a brief in `sub-artifact-briefs.json`;
     - a CorrelationTable not-an-act entry (tripwire);
     - a rebuild of `template.html`.
4. **Final sweep.**
   - Mac: give Priyanshu the command below.
   - Windows laptop: for items 1 and 2.
   - Linux: no sweep unless a Linux collector changed. Replay the Linux capture instead.
   - Then run the full suite and `merge --no-ff` to main.

**Deferred, needs Priyanshu's call:** A10, a macOS `authorized_keys` collector. Without it COR-SSHKEY can't fire on a Mac, and the report says so. It needs a gateway check before any code.

**Open, small, not blocking:**
- The report uses `Object.hasOwn` and `Array.at`, which Safari 15.0–15.3 lacks. The build target is `safari15`.
- "Virtual disk present but not examined" is no longer an off-host item, because §4c names vm|container|cloud only. Kept as decided.
- Optional: add App Usage and Persistence (On-Disk Catalog) to `FrequencyStacker.ExecutionArtifacts`.

**Housekeeping:** roll the Linux VM back to snapshot `pre-p5-seed`. Before any release tag, run CI's test filter on the Windows laptop and the Linux VM (memory: pre-tag cross-OS suite).

## Decisions (do not re-ask)

1. **Severity is rule-based, with no numeric score on findings.**
   - Medium by default.
   - High only when a step is already High, or when every link is a SHA-1 or SID identity.
   - COR-POSTURE-01 is High when its score is 9 or more **and** a constituent is already High (§3.6, §4c).
   - Correlation never emits Critical.
2. Unusual hour reuses the App Usage quiet-hour rule (`OsArtifactRiskAnalyzer.cs`).
3. 6b (parallel analyzers) is dropped. Revisit only if a profile shows its ~4 s matters.
4. Correlate anything suspicious: the full playbook catalogue, plus generic layers for patterns no playbook names.
5. File-system sources ($MFT (Deleted), $UsnJrnl, File Activity Timeline, FSEvents) are corroborating-only: they never anchor, never signal, and never count toward Activity.
6. Posture's watchlist signal counts `analyzers.keywordhash` watchlist hits, because correlation runs after the analyzers. Kept (2026-10-24).
7. `playbooksOff` also turns COR-POSTURE-01 off. Off-host Evidence stays on.
8. HQ pack ids must start with `HQ-`. A pack carries no severity and no code. A bad file is rejected whole and disclosed. Symlinks, FIFOs and non-regular files are rejected. Free text containing control or bidi characters is rejected.

## Watchdog and agent rules

- Start `tools/agent-watchdog.sh 20` with the Bash tool, `run_in_background: true`, **before** any agent runs. It exits when a `dotnet test`/`build` process runs longer than 20 min.
- When it fires:
  1. Check the process.
  2. Kill only those PIDs.
  3. Resend the command to the owning agent.
  4. Restart the watchdog.
- An agent that stops "waiting on background work" is idle. Check `ps` at once.
- Every brief carries the run command `dotnet test tests/ForenSight.Tests -c Release --filter "Category!=Benchmark" < /dev/null`. Without `< /dev/null` it hangs on stdin; without the filter it runs the benchmarks.
- The correlation benchmark runs separately: `--filter "FullyQualifiedName~CorrelationBenchmarkTests"`. Targets are under 5 s and under 200 MB. Don't edit them. A rise in allocation is a regression.
- Never run a broad `pkill`/`killall`. macOS has no `timeout` command; use the tool timeout and run in the foreground. Comments are one line each.
- Known flaky under parallel load: `LinuxUsbHistoryTests.Gzip_bomb_*` and `LiveScanStatusHeadlineTests.While_running_*`. Rerun a failure alone before calling it a regression.

## Harness and sweep notes

- **Report re-render:** `/Volumes/exFAT/ForenSight-runs/p4-correlation-report/harness/`.
  - `regen/` is a .NET console that runs facts through `AnalysisPostPass.Apply`, `ReportBudget.Apply` and `ReportGenerator.WriteAsync`.
  - `cdp.mjs <url> <steps.mjs> <outdir>` is a headless-Chromium check using Playwright's cached headless shell. It logs exceptions and any non-file network request.
  - After a regen, check that the new template is really embedded with `grep -c <new-marker> report.html`. `swap.mjs` is the fallback.
- **The sweep binary must run from the medium the dev licence is bound to (the Mac disk).** A build on exFAT gives `LICENCE REFUSED [SerialMismatch]`. Build into the session scratchpad from a clean worktree of the commit, and send only `--output` to exFAT:

  ```bash
  git worktree add <scratch>/wt-sweep <commit> && dotnet build <scratch>/wt-sweep/src/ForenSight.Cli -c Release -o <scratch>/cli-<commit>
  cd "/Users/priyanshu/Desktop/Forensic Tool/ForenSight" && sudo <scratch>/cli-<commit>/forensight scan -m macos.artifacts,macos.artifacts.lab,crossplatform.browser,crossplatform.encryption,crossplatform.liveioc,crossplatform.osmetrics,crossplatform.filecategory --lab --target / --output /Volumes/exFAT/ForenSight-runs/<run>/mac-$(date -u +%Y%m%dT%H%M%SZ) --case-number 2026-CF-0042 --license dev-license/license.forensight --sidecar sidecar
  ```

  - Check that the module list parses with `forensight list-modules`.
  - This leaves out Document Text (30 of 35 min on the earlier full sweep), carving, RAM and Deleted Files.
- Replays read `facts.json` as JSON Lines. The keys are `ModuleId`, `SubArtifact` and `Severity`, with fields under `Fields`.
- Big outputs go to `/Volumes/exFAT/ForenSight-runs/`. Never put a git worktree on exFAT, because AppleDouble `._*` files get compiled.

## Paste-ready start for the new chat

> Continue ForenSight correlation work. Read docs/HANDOFF-CORRELATION-ENGINE.md first, then CLAUDE.md and docs/gateways/correlation-engine.md. Branch from main (feature/correlation-tail). Start tools/agent-watchdog.sh 20 first. Order: (1) C# signing join, (2) the two Windows YARA items, (3) P4b What changed recently, (4) one final sweep: give me the Mac command, plus a Windows laptop run for items 1–2, and replay the Linux capture. Then the full suite and merge --no-ff to main. Pipeline per item: dev agent, test-engineer, code-reviewer and security-auditor. Commit and push after every finished feature. Big outputs to /Volumes/exFAT. Take your recommended option as my approval; bring me only scope calls with no clear recommendation.
