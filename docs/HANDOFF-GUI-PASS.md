# Handoff — desktop GUI pass and loose ends (2026-11-22)

> **START HERE (new chat):** read, in order:
> 1. CLAUDE.md
> 2. `docs/REPORT-REDESIGN-PRINCIPLES.md` (61 rules) and `docs/WRITING-STANDARD.md` (spell **artifact**; otherwise British; §7 now lists every C# line the report reads back: grep the report for a reader before rewording any C# string).
> 3. This file — §0d first. The report redesign round is closed (`docs/HANDOFF-REPORT-REDESIGN.md` is history now).
> Start replies that report a result with "Hey Priyanshu,". Opus orchestrates and checks screenshots; Sonnet agents code.

## 0d. NEXT CHAT — start here (2026-11-23, supersedes 0b/0c order)

**Do first: the docs the Hash Collected Files build left out (no sweeps, no VMs needed).** Launch ONE Sonnet agent with the brief below, check its diff, commit. Sweeps come later, and only targeted ones.

```
DOCS (subagent_type report-frontend or general-purpose, model sonnet): Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md, docs/WRITING-STANDARD.md (spell "artifact", British otherwise, neutral third person, no dev refs like Gateway #/§ in user-facing manual text) and docs/PLAN-NAMED-FILE-HASHING.md (operator amendments at the top win). The opt-in Hash Collected Files pass is built (commits d3557aec..f3582020: common/NamedFileHasher.cs, common/FactFilePaths.cs, Core/HashExport.cs, ScanRunner stage, CLI --hash-collected, Case-screen switch). Document it where the docs are still silent: (1) docs/report-data-contract.md — new fact fields file_md5, file_sha256, file_hashed_path, file_hashed_size_bytes, file_hashed_utc, file_hash_status (every status string, read them from NamedFileHasher.cs), the hashes/<module>.csv "Artifact Store" rows, and the late Hash Match finding fields (named_by_count, found_by); (2) docs/FEATURES-LIVE-TRIAGE.md and docs/FEATURES-LAB-MODE.md — what it reads, algorithm (resolve paths from FactFilePaths, lstat + dev/ino dedupe, one MD5+SHA-256 read, 500 MB cap, cloud-only/symlink/network/own-output skips, stall watchdog, changed-while-read check), per-OS behaviour (Linux O_NOATIME + fallback disclosure; macOS/Windows atime may move, mtime/ctime cannot), disclosed ceilings (a record naming two files hashes only the first; folder-only artifact types and the quarantine/download-source types are NoLiveFile; scan end time includes hashing); (3) docs/manual/ forensic-soundness chapter (find it under docs/manual/) — the read posture and what the footprint discloses; (4) docs/MODULE-INTELLIGENCE-PASS.md — a back-fill item per OS: "every module's sub-artifacts declared in FactFilePaths (resolved or NoLiveFile with reason); verify the NoLiveFile 'path field not yet verified' entries on a real host"; (5) docs/FEATURE-MATRIX.md row if hashing is listed there; (6) Hash All Files: make sure no doc still says the GUI has it (it is CLI-only now, Lab only). Also correct anything stale about Linux reads: ReadOnlyOpen now covers linux/, crossplatform/ and common/ target reads with a per-module fallback scope, and refuses FIFOs/directories. Read the code for every fact you write; do not invent behaviour. Docs only: no code changes. Git: `git add <paths>` only, one commit per doc, no Co-Authored-By/Claude trailer, NEVER pull/stash/rebase, `git push origin main`. Report: files changed and anything the code contradicts in the plan.
```

**Sweeps later — ONLY what is necessary to check, to save time (operator rule, 2026-11-23).** Never a full all-module sweep just to verify a few changes; pick the modules that exercise the change, nothing else. Frozen CLI: `~/ForenSight-cli-312aebf9/forensight` (Debug publish: Release is blocked by the dev-key release guard, by design).
- **Mac (operator runs with sudo)** — checks: login times (osmetrics), email false-positive drop + glue (contentextraction feeds the keyword/PII analyser), Hash Collected Files, Evidence Map period:
  `cd "/Users/priyanshu/Desktop/Forensic Tool/ForenSight" && sudo ~/ForenSight-cli-312aebf9/forensight scan -m crossplatform.osmetrics,crossplatform.browser,crossplatform.contentextraction --lab --content-extraction --hash-collected --target / --output /Volumes/exFAT/ForenSight-runs/check-2026-11-24/mac --case-number 2026-CF-0042 --license dev-license/license.forensight --sidecar sidecar 2>&1 | tee /Volumes/exFAT/ForenSight-runs/check-2026-11-24-mac.log`
  Then check: Recently Logged-On Users has real login_time_utc (no 0001-01-01, no "unrecognised record format"); no `.rb`/`.db`/version-string emails, `.corp`/`.lan` kept; `hashes/*.csv` present and `file_hash_status` counts in footprint; Evidence Map → OS Artifacts with a 2026 period opens rows.
- **Linux VM** — CI-filter test run first (Linux-only ReadOnlyOpen tests: FIFO, directory, per-module fallback scope, non-EPERM fallback), then a targeted scan: `-m linux.artifacts,crossplatform.browser --hash-collected` (no carving; one disk). Check O_NOATIME fallback lines appear only when a fallback happened; lstat offsets give sane sizes in hashes/*.csv.
- **Windows VM** — needs the operator's OK for a temporary Defender exclusion (§2). CI-filter test run, then `-m windows.eventlogs,crossplatform.browser --hash-collected --no-carve`. Check: no `0001-01-01` in time_created_utc; Windows paths hashed (volume-relative MFT paths, reparse/recall skips).
- Open the mac, linux and windows reports after each check (operator rule).

**Other small items:** optional report Content-Security-Policy meta tag (not yet put to the operator); remove the old worktree `worktree-agent-a0f34e64edcb12734` and its branch (`0334fbd` is superseded). Agents: run build/test in the foreground, never `pgrep` wait loops.

## 0c. Update 2026-11-23 night (supersedes 0b's order)

- **Done:** batched review + audit over `cad820ee..main`, all findings fixed (email private endings kept, dotted prefixes are separate mailboxes, email false positives dropped — 28 of 1,353 on the Mac sweep; Linux O_NOATIME coverage widened + per-module fallback scope + FIFO/dir refusal; Reference Data fail-soft/atomic/refusal in library; log path naming; strict row cap; push-script untracked notice; lightbox tokens). **GUI pass signed off by the operator.**
- **New feature: Hash Collected Files** (`docs/PLAN-NAMED-FILE-HASHING.md`, operator amendments at the top): opt-in switch on the Case screen, `--hash-collected`, MD5+SHA-256 in one read, Live + Lab, `hashes/<module>.csv`; Hash All Files removed from the GUI (CLI `--hash-all` unchanged, Lab only). Path table `common/FactFilePaths.cs` + tripwire = new global standard row in CLAUDE.md.
- **Real-host bugs from the Mac sweep, fixed:** macOS `last` day-first dates (all 95 logged-on rows had 0001-01-01) → C locale + both formats, null never MinValue; Evidence Map period filter (card counted undated rows, panel dropped them) → one shared `inPeriod` rule; EVTX out-of-range FILETIME → null.
- **Tests:** Mac CI filter 6,933 / 0 after the scan-settings count fix (`312aebf9`). Report suite 217 / 0.
- **Left:** (1) frozen CLI rebuild from main (`dotnet publish src/ForenSight.Cli -c Release -r osx-arm64 -o ~/ForenSight-cli-<sha>`); (2) new Mac sweep with that binary (+ `--hash-collected`) to see login times and clean emails; (3) Linux + Windows VM: CI-filter test run, then sweeps — unverified there: ReadOnlyOpen O_NONBLOCK/fstat + Linux-only tests, Hash Collected Files lstat offsets and Windows paths, EVTX null time; (4) docs left by the hashing build: report-data-contract.md, FEATURES-*.md, MODULE-INTELLIGENCE-PASS back-fill. Agents: never use `pgrep` wait loops (VS Code dotnet servers keep them alive forever).

## 0b. Next chat — start here (2026-11-23 evening)

Order of work:
1. **Mac full sweep** (operator runs it with sudo; binary frozen at `817475a3` in `~/ForenSight-cli-817475a3`):
   `cd "/Users/priyanshu/Desktop/Forensic Tool/ForenSight" && sudo ~/ForenSight-cli-817475a3/forensight scan -m macos.artifacts,macos.artifacts.lab,crossplatform.osmetrics,crossplatform.browser,crossplatform.filecategory,crossplatform.encryption,crossplatform.liveioc,crossplatform.contentextraction,crossplatform.deletedfiles --lab --content-extraction --target / --output /Volumes/exFAT/ForenSight-runs/sweep-2026-11-23/mac --case-number 2026-CF-0042 --license dev-license/license.forensight --sidecar sidecar 2>&1 | tee /Volumes/exFAT/ForenSight-runs/sweep-2026-11-23-mac.log`
   Then check: Media Gallery emails clean (no "Schedule."/"count"/"Kaksha1" glue, no ".comd"), tiles 3 + "+N more", lightbox arrows, side list; open mac + linux + windows reports (paths in §0a).
2. **Batched code review + security audit** over everything since `cad820ee` (`git diff cad820ee..main`), run while the sweep runs (both are read-only). Briefs below. Fix findings, then one Mac CI-filter test run: `dotnet test tests/ForenSight.Tests -c Release --filter "RequiresBoundMedia!=true&RequiresRealHost!=true&Category!=Benchmark" < /dev/null`.
3. **GUI before/after hand-over** (§1 item 3): show the operator each GUI screen as it was (`/Volumes/exFAT/ForenSight-runs/gui-pass/shots/`) beside how it is now (`gui-pass/after/`), one pair per screen, so the operator can sign off the GUI pass. Re-shoot any `after/` screen that is stale (Modules footer now shows "default"; Settings Reference Data card changed) with the harness backed up at `/Volumes/exFAT/ForenSight-runs/gui-pass/harness/` (copy to a scratch dir, never build on exFAT).

Paste-ready briefs (agents die with the chat):

```
CODE REVIEW (subagent_type code-reviewer, model sonnet): Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md and docs/HANDOFF-GUI-PASS.md §0a. Review `git diff cad820ee..main` for correctness bugs plus reuse/simplification. Focus: PiiEngine email canonicalisation (IsGlued, RealTld + Resources/iana-tlds.txt), gallery.js/gallery.css tile captions, lightbox CSS, ReadOnlyOpen helpers + every Linux/common call-site swap (lazy ReadLines disposal, exception parity with File.*), Settings Reference Data (ReferenceData.cs, SettingsReferenceData.cs, MountBoundary use), ModuleSelectionViewModel scan limits, LiveScanViewModel AppendLog/Named, push-to-vm.sh / push-to-linux-vm.sh. Read-only: do not edit or commit. Report findings ranked by severity with file:line and a concrete failure scenario.
```
```
SECURITY AUDIT (subagent_type security-auditor, model sonnet): Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md (read-only, no timestamp mutation, no shell concatenation, offline). Audit `git diff cad820ee..main`. Highest weight: Reference Data writes (only the sidecar folder, temp-file+move, list-name validation, refusal on a scanned volume via MountBoundary, path traversal via list names or keywords), ReadOnlyOpen O_NOATIME swaps (any target read left on a plain open, fallback disclosure accuracy), the embedded TLD list (no network at runtime), report-template changes (no new external requests, no HTML injection from matched values in tile captions/titles). Read-only: do not edit or commit. Report findings with severity, file:line, exploit/failure scenario.
```

## 0a. Update 2026-11-23 (read first)

- Done: Scan Limits proven end to end by real CLI scans (7 days: Browsing History 5,981 -> 395, oldest kept = 7 days back; cap 50 honoured in report.html); Days starts blank (no age limit), Rows placeholder "default". Log lines through one name formatter. Reference Data card merged (`fac18b1f`), summary line no longer repeats the path. Malware coverage readers extracted + tested.
- Email: digit/letter prefixes never fold (operator); lowercase word glued after a real domain ending is cut via embedded IANA list (`Resources/iana-tlds.txt`). PDF glue ("Schedule.") already fixed 2026-11-18; old reports need a new scan.
- Media Gallery: tiles show 3 strongest values + "+N more", one line per value; lightbox arrows on dark glass; same-value picture list fills the panel.
- Linux: every collector reads target files through ReadOnlyOpen (O_NOATIME), verified on the real VM; tripwire test blocks new plain reads.
- VM push scripts send git-tracked files only (incl. android-collector). Windows VM licence re-minted (old one renamed `license.forensight.stale-20261123`); Windows sweeps need `--no-carve` (one disk).
- Tests: Windows 6,825/0, Linux 6,827/0. Sweeps: Linux `vm-results/linux/verify/full-forensic-sweep-20261122T195048Z`, Windows `vm-results/windows/verify/full-forensic-sweep-20261122T200256Z`. Both VMs off.
- Left: Mac full sweep (operator runs it with sudo; command in chat, rebuild the frozen CLI from main first); §1 item 3 before/after hand-over; batched review + audit when the operator says done.

## 0. State at hand-off

- `main` = `origin/main` at `d24f325f`, clean. Everything below marked done is pushed.
- **Report round: done.** §1 content labels, §2 fixes, score-dial alignment (`c025da77`), phone Priority Findings drawer steps all items (`4fc25df2`), one code review (8 bugs, all fixed) and one security audit (clean), `template.html` in Resources (`1ca33305`), WHATS-LEFT.md updated.
- **Tests:** Mac C# CI filter 6,824 passed / 0 failed; report suite 213 / 0. Linux VM 6,815 passed; its 5 real failures fixed in `9148dc6b` and verified on the VM. **Windows VM: not run** (see §2).
- Both VMs are powered off.

## 1. Desktop GUI pass (approved by the operator) — mostly built

Proposal and before-shots: `/Volumes/exFAT/ForenSight-runs/gui-pass/shots/`. After-shots: `/Volumes/exFAT/ForenSight-runs/gui-pass/after/` (all screens + `footer-*.png`). Screenshot harness (headless Avalonia, real MainWindow): `/private/tmp/claude-501/-Users-priyanshu-Desktop-Forensic-Tool-ForenSight/7308810d-142b-495d-851d-7d010c582372/scratchpad/shot/` — scratchpad, may be gone; if so rebuild it from `Avalonia.Headless` + Skia (the test project already references them). Its `Out` path writes to `gui-pass/shots/`: change it before re-running so the before-shots survive.

**Operator decisions:** module cards one short line each, equal-height rows; licence request guidance cut to 2–3 short checks; Case-screen Licence card kept with the sidebar pill (text shortened); Scan Limits (days, rows) fixed in the footer bottom right.
**My decisions (report Dashboard is the reference):** result card keeps verdict word, score and the five areas in full; "Basis" → Key Findings, all shown; Recommended Actions, repeat sentence, confidence and caveat caption deleted; no coloured borders; "Progress Log" → Scan Activity Log; module display names in tooltips and log lines; stepper Case · Evidence Source · Modules · Scan · Report; Full Disk Access banner on Modules only; Not Run in grey; module option side-effects kept as a short tag + one neutral line.

**Built (10 commits, `e2e56f77` … `d24f325f`):** Modules screen, footer with Scan Limits, Scan screen, borders, Report Ready, finding counts neutral colour, Licence/Updates/Settings text, module option lines, Case and Evidence Source, Modules card sizing.

**Still to do:**
1. **Prove Scan Limits reach the scan.** Trace the two footer values from the view model to the scan options (CLI equivalents) and show that a chosen value reaches ScanRunner and that empty/"all" means no limit. Not confirmed yet. Also show the row cap with digit grouping ("5,000").
2. Module id → display name in every GUI log line through one shared formatter: check it covers the "Scan identity" line and tooltips (the agent changed status lines; confirm the rest).
3. Show the operator before/after for every screen (pairs from `shots/` and `after/`), then focused GUI tests, then the batched test/review/audit when the operator says done.
4. **Settings → Reference Data card (new, operator request), unfinished, on branch `wip/gui-reference-data`** (3 commits on top of `d24f325f`: `84e7b3f0` ReferenceData catalogue + keyword add/remove in the scan's own list format, `ad5d18c2` round-trip + scanned-volume test, `b53577e4` WIP Settings card UI). Wanted: sidecar folder path + Open Folder; every list with kind, item count, loads-or-not (reuse the "which reference data loaded" code, `fce5f74b`); add a keyword to a list (or a new list) and remove one, from inside the tool; writes only to the sidecar folder, refused if that folder is on a volume selected for scanning; empty state "No reference data found." + Create Folder. Unreviewed: review the branch, finish, screenshot empty and populated, then merge. The operator liked an earlier design of this card; it was not found in the repo or the mockup folders, so ask for a screenshot if one exists.

## 2. Windows VM test run — blocked on an operator decision

- VM now at `Priyanshu@172.16.247.132` (DHCP moved from .128), ARM64. dotnet `C:\fs-dotnet-arm`, NuGet `C:\fs-nuget`, CLI home `C:\fs-home`. Source at `C:/Users/Priyanshu/ForenSight`; push with `VM_HOST=Priyanshu@172.16.247.132 tools/vm-seed/push-to-vm.sh` (now carries `assets/`, `839a553a`).
- Run the filter from a `.cmd` file on the VM (the `&` in the filter breaks an inline `cmd /c`): the last one is `C:\Users\Priyanshu\run-ci.cmd`, log to `C:\Users\Priyanshu\ci-test.log`.
- **Blocker:** Windows Defender quarantines `ForenSight.Tests.dll` right after the build (malware-like fixtures), so xUnit reports "could not find dependent assembly" and 0 tests run. Needs the operator's OK to add a Defender exclusion for `C:\Users\Priyanshu\ForenSight` (admin shell: `Add-MpPreference -ExclusionPath C:\Users\Priyanshu\ForenSight`), then re-run, then remove it. The operator chose to power off and test later.

## 3. New-scan sweeps — not started (operator asked; parked for later)

Some changes only show after a new scan: Chromium extension names (leftover → id; unpacked/command-line → own name, "Loaded from a folder outside the profile"), short extension state lines and settings note, reworded C# text and correlation titles, and the fixed report readers ("Included in …", Search Coverage limits, phone indicator counts). Run `tools/vm-seed/verify-windows-module.sh full-forensic-sweep --lab` (with `WIN_VM_HOST=Priyanshu@172.16.247.132`) and `tools/vm-seed/verify-linux-module.sh full-forensic-sweep --lab --no-carve` (Linux VM has one disk, carving output is refused). Outputs go to `/Volumes/exFAT/ForenSight-runs/vm-results/`. Run sweeps after the test runs, never at the same time (CPU load can push the Windows licence WMI read past its 30 s timeout). Then rebuild those reports and open them for the operator.

## 4. Open items carried forward

In `docs/WHATS-LEFT.md` under "Latest: report wording and redesign round". Also new from this session:
- Email collapse: a real `abc1jane@x.com` next to `jane@x.com` still folds (digit prefix counts as glue). Operator decision pending.
- Malware Detection coverage readers are inline in `mount()`: extract pure helpers so `test/wording-compat.test.mjs` covers them.
- Optional: Content-Security-Policy meta tag in the report (audit hardening suggestion; operator not asked yet).
- Old worktree `worktree-agent-a0f34e64edcb12734` holds an unapplied test commit `0334fbd`; its tests were redone on main, so the worktree and branch can be removed.

## 5. Working rules that cost time this session

- Agents share ONE tree: never `git pull`/`stash`/`rebase`; `git add <paths>`; one commit per change; no Co-Authored-By trailer. A stopped agent may leave local unpushed commits on `main`: check `git log origin/main..main` before resetting anything.
- `git cherry-pick --abort` resets HEAD; use `--quit` to clear leftover state.
- Screenshot driver needs ABSOLUTE report paths (`r3/driver/shot.mjs`), or Chrome shows ERR_INVALID_URL.
- Never `rm -rf $VAR/...`; use literal paths or `"${VAR:?}"`.

## 6. Paste-ready agent brief header (GUI work)

```
You are working in the ForenSight repo at /Users/priyanshu/Desktop/Forensic Tool/ForenSight, Avalonia GUI under src/ForenSight.Gui. Read CLAUDE.md, UI.md, docs/REPORT-REDESIGN-PRINCIPLES.md (61 rules), docs/WRITING-STANDARD.md (spell "artifact", otherwise British, §7 frozen lines) and docs/HANDOFF-GUI-PASS.md. Compile-check with `dotnet build ForenSight.sln -c Release`; focused tests only (`dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Gui|FullyQualifiedName~Wizard|FullyQualifiedName~ReferenceData" < /dev/null`), never the full suite until the operator says done. UI.md tokens only; no coloured borders; equal-height row-filling cards; no hints, caveats or descriptions; module display names, never ids. Never write to a scanned volume. Git: `git add <your paths>` (never -a), one commit per change, `git push origin main` (or the named branch), no Co-Authored-By/Claude trailer, NEVER pull/stash/rebase. One-line code comments. Screenshots with the headless harness into /Volumes/exFAT/ForenSight-runs/gui-pass/after/ (never overwrite gui-pass/shots/). Report: commits, element → change table, screenshot paths, anything not done.
```
