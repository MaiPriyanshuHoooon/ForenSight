# Handoff — 2026-09-27 session → next chat

Read `CLAUDE.md` first, then this file top to bottom. Earlier context: `docs/HANDOFF-SESSION-2026-09-26.md` §8–10.

**Background agents do NOT survive a new chat.** Every agent this session launched is gone. §4 holds the
full brief for each one that must be re-launched — paste it into the Agent tool as-is.

---

## 1. Where things stand (verified at hand-off)

| | State |
|---|---|
| Latest release | **v0.9.4** (tag pushed, CI green on all 6 RIDs). The operator's SSD `/Volumes/exFAT/ForenSight/` is on 0.9.4. |
| `main` | Everything below is committed and pushed. **Not released** — it becomes 0.9.5. Suite: 3546 pass (one timing test, `FactStoreBatchInsertTests.A_live_poll_is_served_while_AddRange_is_still_writing`, is flaky under full-suite load and passes alone). |
| Branch `wip/ntfs-dir-walk` | Step 2 (Windows `$I30` single-path lookup). Pushed, **UNVERIFIED on a real Windows host — do not merge until §3 step 2 passes.** |

### Done on `main` since v0.9.4 (all real-host verified unless marked)
- Licence tiers are **LIVE / LAB** (LAB = LIVE + every Lab module; **RAM capture is in LIVE**). `FULL`/`STANDARD` kept as sealed aliases so issued licences work. Only LIVE/LAB can be issued. **LE-verified removed everywhere.** Dev + production `entitlements.bin` re-sealed, pins updated in `Directory.Build.targets`. Production proof: the operator's FULL licence reads Valid with every module under the new production table.
- Licensing tab: tier in words ("LIVE (Live Triage mode)" / "LAB (Live Triage and Lab modes both available)"), **DAYS REMAINING**, no LE row. `license status` prints the same.
- `ClockBeforeIssue` (clock > 48 h before issue date → refused), `Unreadable` (denied read ≠ Malformed). Verified CLI on Windows + Linux VMs, GUI on Windows.
- One **Import licence…** button (Browse removed); picker opens on the operator's real Desktop (the elevated app's own Desktop is root's). Local installs keep the licence in `~/ForenSight`.
- Per-module **"Search in"** folder dropdowns on the **Modules** screen (Malware detection card, Document Text, Deleted Files), shown only when the module is ticked; Document Text/Deleted list each user's Desktop/Documents/Downloads/Pictures first. CLI: `--hash-scope`, `--content-scope`, `--deleted-scope`. `--content-scope` verified by real CLI scan; `--deleted-scope` verified on the Windows VM (579→571; 115 filtered, 5,619 unknown-location kept — honest default). **GUI dropdowns never seen on screen** — check them.
- Linux GUI uses Avalonia's managed file dialog (GTK-as-root drew missing icons and could write recently-used.xbel into the target's home). **Not yet seen on screen** — check on the Linux VM.
- **Step 1 (perf):** sidecar hash sets SHA-256'd **once per scan, in the background from scan start** (`src/ForenSight.Core/SidecarDigests.cs`). Was: the 2.33 GB NSRL index hashed twice per scan = 77 s of a 155 s Mac Live Triage. **Cold-cache speed-up not yet measured** (a warm re-run hides it — needs `sudo purge` or a full elevated scan).
- `issue-license.command` (repo root): double-click → native pickers → the real `license issue` (LIVE/LAB). Dialogs are activated so fields show a caret.
- Mac: stale TCC grant reset; old `artifacts/macos/ForenSight.app` deleted; dev builds now go to `artifacts/macos.noindex/`. DMG background is a 3072×1920 canvas (never viewed in Finder — test image was built with dmgbuild 1.6.7).
- Docs: `docs/CROSS-OS-PARITY-CHECKLIST.md` holds every Windows/Linux real-host result + timings.

---

## 2. Measured scan times (Live Triage, v0.9.4) — the reason for the perf work

| | Total | Where it goes |
|---|---|---|
| macOS (operator, NVMe 230 GB) | 155 s | collection ~63 s; **analyzers ~90 s** (NSRL hashed twice — fixed by step 1); RAM 19 s (serial `vmmap` per pid) |
| Windows 11 ARM VM (118 GB) | 183 s | **osmetrics ~90 s = full $MFT index (66.5 s read at ~5 MB/s + 26.4 s parse) to open 3–4 locked hives**; windows.artifacts 45 s; deletedfiles 29 s. A one-file Document Text run = 66 s, 61 s of it the same index (home discovery reads NTUSER hives). |
| Ubuntu ARM VM (86 GB) | 65 s incl. 3.7 GB RAM image | RAM 38 s (bounded by output-drive write speed), deletedfiles 12 s, artifacts 6 s |

Root causes: (1) duplicate work (fixed, step 1); (2) **collectors run strictly sequentially** — `ScanRunner.cs` `foreach (var module in modules) … await module.CollectAsync` ≈ line 346; (3) Windows builds the whole-volume index for single-file reads (step 2), and reads the $MFT slowly where the whole table is genuinely needed.

---

## 3. What to do next — IN THIS ORDER (operator-approved 2026-09-27)

**Step 2 — verify `wip/ntfs-dir-walk` on the Windows VM, then merge.**
1. `git switch wip/ntfs-dir-walk`, build, publish a Debug self-contained CLI: `dotnet publish src/ForenSight.Cli -c Debug -r win-arm64 --self-contained -p:PublishSingleFile=true -o /Volumes/exFAT/win-dev` (Release refuses the dev anchors — FSG8001, by design).
2. Push `forensight.exe` + `e_sqlite3.dll` + `tests/ForenSight.Tests/Resources/dev-provisioning.json` to `C:\fsdev`, `license issue-dev --provisioning dev-provisioning.json --output dev.lic --days 1` on the VM.
3. Time `scan --module crossplatform.osmetrics --target C:` and a one-file Document Text run with `tools/vm-seed/gui-probe/prof.ps1`; pull `footprint.json` and run `gaps.py` on it. **Pass = no ~60–90 s gap after "opened RAW volume handle", and the footprint shows the new "resolving single paths … by walking the NTFS directory index" line.** Baseline: osmetrics 97 s, one-file Document Text 66 s.
4. Run the real-host equivalence test ON the VM (needs the .NET 8 SDK there, or port its check into a CLI debug run): `RealHost_DirectoryWalk_ResolvesTheSameMftEntryAsTheFullIndex` — walk and full index must name the same MFT entry for SOFTWARE, SYSTEM, explorer.exe, NTUSER.DAT.
5. Get the change reviewed (code-reviewer agent, brief §4.2), fix findings, merge to main, push. Then check the next CI Windows job time (was ~18 min; the slow tests were paying this exact index cost). Only if CI is still slow: the test-only fix (share one index across RealWindowsVolume tests).
6. Then the second half of step 2: where the WHOLE table is genuinely needed (deleted-file recovery), read the $MFT in large sequential chunks and parse in parallel — it read at ~5 MB/s (WizTree/Everything read it in seconds).

**Step 3 — parallel collectors.** The design is DONE and saved: **`docs/PLAN-PARALLEL-SCAN.md`** (not yet shown to the operator in detail). Show its TL;DR table and ask the three §10 questions (RAM-first Option A vs overlapping Option C; default cap 4 vs sequential until the gate passes; accept liveioc listing ForenSight child processes vs liveioc in the first wave). Implement only after the answers, in the §11 order, with core-backend (steps 1–4), desktop-gui (step 5), collector-dev (step 6), then test-engineer → code-reviewer → security-auditor, then the Real-Host Gate on all three hosts (`--parallel-modules 1` vs default, counts must match).

**Step 4** — parallel `vmmap` spawns in the macOS RAM module (plan §8: `Task.WhenAll`, already bounded at 5). `getattrlistbulk` was DECLINED by the design (folder walk ~3 s, hidden behind the critical path) — tell the operator why.

**Then:** tag **v0.9.5** (bump `Directory.Build.props`, `release.yml` fallback version, `docs/dist/README*.txt` headers — see commit `23eb31f` for the pattern), wait for CI, update the SSD exactly as in §5.

### Open items waiting on the operator
- Whether to add a "hide deleted files whose original location is unknown" switch (off by default).
- Whether to put a `ForenSight-logo.png` beside the Linux binary (Linux ELF files cannot carry an icon; the running window and `install-icons.sh` show it).
- Spotlight/Launchpad not listing the /Applications install: unresolved — this shell's `mdfind` sees nothing in /Applications, so only the operator can verify after installing 0.9.5 from the DMG.
- Windows/Linux CLI double-click launchers were added (`assets/brand/cli/`) but the operator said they are low priority — leave them.

---

## 4. Agent briefs — paste into the Agent tool to re-launch

### 4.1 Parallel-collector design — ALREADY DONE (`docs/PLAN-PARALLEL-SCAN.md`). Brief kept only in case it must be redone (Fable 5 was out of credits on 2026-09-27; the default model wrote it)
> Repo: /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md first — forensic-integrity rules are hard constraints. PLANNING ONLY, write no code. `src/ForenSight.Core/ScanRunner.cs` runs collectors strictly sequentially (~line 346), so scan time is the SUM of modules. Design running independent collectors concurrently (bounded) so a Live Triage takes about as long as its slowest module. Use the measured timings in docs/HANDOFF-SESSION-2026-09-27.md §2. Investigate and address: (1) shared state — CollectionContext (ScanMemo, Footprint, Progress, PublishFacts, OutputDirectory), ScanRunner's publishGate/publishedThisModule, fact-store thread safety, WindowsRawVolumeReader + the ScanMemo index Lazy, static caches, child processes, scratch dirs; (2) ordering deps — superseded-module logic, anything reading another module's output, whether RAM acquisition must run FIRST (check docs/gateways RAM docs); (3) GUI live scan (LiveScanViewModel, ProgressBroadcaster, ModuleSkipControl assumes ONE current module) — design the N-module UI per UI.md (progress stays genuinely indeterminate) and per-module Skip; (4) footprint interleaving; (5) memory — a "heavy" class that never overlaps another heavy one ($MFT timelines ~760 MB); (6) I/O cap — NVMe vs USB HDD vs RAM image writes to --output; (7) forensic soundness trade-offs (RAM captured while other collectors spawn processes); (8) report determinism — restore module order before writing?; (9) cancellation/failure isolation; (10) tests. Also briefly: bounded parallel `vmmap` in the macOS RAM module, and whether `getattrlistbulk` is worth it. Return the full markdown of docs/PLAN-PARALLEL-SCAN.md: recommended option + alternatives, files/classes to change with file:line citations, policy, UI, risks, test plan, estimated per-OS scan time.

### 4.2 Review of `wip/ntfs-dir-walk` (code-reviewer agent)
> Review branch wip/ntfs-dir-walk vs main in /Users/priyanshu/Desktop/Forensic Tool/ForenSight — `WindowsRawVolumeReader.cs` (+528/−39) and `WindowsRawVolumeReaderDirectoryWalkTests.cs`. It resolves single paths by walking NTFS $I30 (INDEX_ROOT + INDEX_ALLOCATION INDX blocks, hand-parsed, own update-sequence fixup) from MFT record 5 instead of building the whole-volume index, with a clean-miss → null and any structural doubt → fallback to the full index. Check correctness against the NTFS on-disk format (entry layout, file-reference 48/16 split, sequence/in-use checks, fixup per sector size, INDX block size from INDEX_ROOT, LAST_ENTRY/SUBNODE handling, names in all namespaces, case-insensitive match), that a clean miss can never hide a file the full index would find (hard links, DOS names, reparse points, directories with ATTRIBUTE_LIST), thread safety vs the old path, disclosure dedup, and that no production path uses the Debug* test hooks. Report findings ranked by severity; do not commit.

### 4.3 Other agents available in this repo (see CLAUDE.md / the delegation memory)
`collector-dev` (collector code), `core-backend` (ScanRunner/registry/CLI), `desktop-gui` (Avalonia), `report-frontend`, `test-engineer`, `code-reviewer`, `security-auditor`, `perf-engineer` (use it to benchmark step 3), `gateway-researcher` (new artifact families only), `git-ops`. Default workflow: plan (Fable when credits allow) → a dev agent builds → test-engineer → code-reviewer → security-auditor → main session verifies on the real host → commit + push.

---

## 5. How to verify on the real hosts

- **Windows VM**: `ssh Priyanshu@172.16.247.128` (PowerShell is the remote shell). VMX `/Volumes/APFS/Windows 11 64-bit Arm.vmwarevm` is **encrypted — the operator must start it.** GUI checks: `tools/vm-seed/gui-probe/` — `schtasks /create /it /rl highest` runs the GUI elevated in the console session (no UAC prompt blocking screenshots); `shot.ps1` screenshots; `ui.ps1` maximises; `click.ps1 -Name <text-prefix>` clicks by UI Automation name via real mouse events. PowerShell over stdin (`-Command -`) **cannot** run multi-line blocks or here-strings — scp a `.ps1` and run `-File`.
- **Linux VM**: `ssh priyanshu@172.16.247.129`, `sudo -n` works. GNOME on Wayland. `gui.sh` launches the GUI as root the way pkexec does (`xhost +SI:localuser:root`, HOME/SUDO_USER, `FORENSIGHT_ELEVATION_ATTEMPTED=1`); `shot.py` captures the ForenSight X window (the root window is black under rootless XWayland); `click.py x y` clicks via XTest — **GNOME shows a "remote access" prompt the operator must accept once**. Always `xhost -SI:localuser:root` and `pkill -x ForenSight` after (never `pkill -f` — it matches your own ssh command line).
- **VM test licences** are real production licences (7-day) recorded in `production-anchors/issuance-ledger.csv`. A 0.9.4 binary does not know LIVE/LAB — to test 0.9.4 issue `FULL` with the **0.9.4 CLI from the SSD** into a scratch ledger, then copy the row into the real ledger without its `le_verified` column (done twice on 2026-09-27).
- **SSD update** (as done for 0.9.4): download `ForenSight-<v>.zip` + `SHA256SUMS.txt` to `/Volumes/exFAT` (boot disk has ~2 GB free), `grep "ForenSight-<v>.zip$" SHA256SUMS.txt | shasum -a 256 -c -`, unzip, replace the six OS folders + three READMEs only, hash `license.forensight`, `.forensight-hwm`, `sidecar/`, `cases/` before and after (must match), run the new stick CLI `license status`.

## 6. Traps this session hit
- zsh: `$VM:fs/` is a `:s` substitution modifier → write `${VM}:path`. There is no `timeout` command on this Mac.
- `git stash` on a clean tree saves nothing, and the following `git stash pop` applied an **old, unrelated stash** (stash@{0}, 11 Sep). Never stash casually here; two old stashes are deliberately parked.
- A warm page cache makes an old build look as fast as a new one — compare cold or not at all.
- Noise classification drops no-signal documents and `/private/tmp` staging from `facts.json` — test targets must carry a real hit (e.g. the 4111 test card) and live outside temp.
- The production signing seed is plaintext at `production-anchors/production-provisioning.json` (gitignored) — operator's call, still open.
