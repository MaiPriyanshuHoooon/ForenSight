# Handoff — session of 2026-09-21

Supersedes `docs/HANDOFF-SESSION-2026-09-17.md`. Read that one only for VM connection details.

## Read first, in this order

1. **This file.**
2. `docs/NOISE-PROGRAMME-PHASES.md` — the live task list. Every finding below is written up there in
   full, with the measurements. Keep it ticked off.
3. `CLAUDE.md` §1a, §1b, §2a, §2b, §2c, §4 — the Forensic Relevance Standard.
4. `docs/ANALYSIS-WINDOWS-NOISE-R2.md` — the "Orchestrator verification and decisions" table at the
   top overrides the body.

## Where the programme stands

| OS | Phase | State |
|---|---|---|
| **Linux** | complete | confirmation sweep done, rescue measured at ZERO there |
| **Windows** | W11 done, W12 in flight | survival gate PASSED; one open measurement, below |
| **macOS** | M0 done | M1 (NSRL) not started |

## Connecting to the machines

- **Windows laptop** `172.20.10.2`, user `manisha malik` (the space is real, quote it).
  Identify it by MAC `3c:21:9c:17:70:96` — the iPhone hotspot reassigns addresses between sessions.
  **Use `powershell -NoProfile -Command`, never `cmd` with `&` or `2>nul`** — chaining in cmd over
  ssh silently swallows output and once led to a false report that `C:\ForenSight` had been deleted.
  Display/sleep timeouts are now set to 0 (2026-09-21) so the box no longer sleeps mid-sweep;
  `hiberfil.sys` (3.34 GB) was deliberately left intact — never run `powercfg /h off`, it destroys a
  forensic artifact this tool parses.
- **Deploying a code change to it — do NOT ship a new exe.** `C:\ForenSight\bin\` is a FOLDER
  deployment (253 files), so a rebuild only needs its two managed DLLs replaced:
  ```
  dotnet build ForenSight.sln -c Release
  scp src/ForenSight.Modules/bin/Release/net8.0/ForenSight.Modules.dll \
      src/ForenSight.Core/bin/Release/net8.0/ForenSight.Core.dll "manisha malik@172.20.10.2:"
  ssh -l "manisha malik" 172.20.10.2 'powershell -NoProfile -Command "Copy-Item $HOME\ForenSight.Modules.dll,$HOME\ForenSight.Core.dll -Destination C:\ForenSight\bin\ -Force"'
  ```
  Seconds, not minutes. Verify by comparing `Length` against the local DLL.
- **Two traps that cost this session an hour**, if you ever do publish a whole binary:
  - `scp -l` is a BANDWIDTH LIMIT, not a login name, and `-o "User=manisha malik"` fails on the
    space. What works is `scp file "manisha malik@172.20.10.2:name.exe"` into the home directory
    (48 s for 112 MB). Piping through PowerShell stdin ran at ~170 KB/min — never use it.
  - **A single-file `-c Debug` publish CANNOT LOAD SQLITE** — it dies with
    `TypeInitializationException` on `Microsoft.Data.Sqlite.SqliteConnection`, because native
    libraries are not extracted. Add `/p:IncludeNativeLibrariesForSelfExtract=true`, or publish to a
    folder, or just replace the DLLs as above.
- **Release publish is BLOCKED** by `Directory.Build.targets` FSG8001: `license-pubkey.bin` is still
  the committed DEV placeholder whose private half is in the repo. `-c Debug` bypasses it for a
  local smoke test. **This is the publishing blocker and it is still open.**

## What changed tonight (9 commits, all pushed to main)

```
ac0202c fix(windows): collapse USN bursts by parent reference when the folder name is gone
32810cd fix(windows): report skipped USN bytes, not realignment steps dressed as records
8bb5735 docs: correct W-FINDING-6 -- W-PATHLESS-ATTR does reach pathless rows
938dfb3 docs: W11 survival gate passed -- and $UsnJrnl is 87.6% pathless
0952244 test(macos): assert Spotlight decode RATES, not counts hand-copied off one host
2bd4171 fix(macos,core): collect the per-user Spotlight store, and never ship a silent zero
1a8fbf0 docs: M0 macOS baseline measured -- 85.4% noise removed, and the rescue finally fired
ecc6780 fix(core): a Low finding must not exempt the noise row it names
f694365 docs: M-FINDING-1 -- /Volumes/Macintosh HD defeats the macOS system-path exclusions
```

Suite: **3,217 passed, 0 failed.** `FactStoreBatchInsertTests.A_live_poll_is_served_while_AddRange_is_still_writing`
is a known timing flake — it fails only when the machine is loaded and passes in isolation. Do not
"fix" it by loosening the assertion.

### The one theme worth carrying forward

**Three of tonight's defects were disclosure defects: the code was right and the sentence describing
it was wrong.** In a tool whose footprint is part of the evidentiary record, that is a real bug class:

- **M-FINDING-2** — the footprint promised "a finding scored Medium or above" rescues a noise row.
  The code used `Scored()`, whose `ThreatAnomaly` arm is true for EVERY analyzer finding including
  Low. 11 of 14 macOS rescues were below the advertised bar. Fixed by splitting the predicate.
- **M-FINDING-3** — `FsEventsCollector` deleted 15,416 rows citing "the Spotlight index THIS SAME
  MODULE parses properly". Nothing parsed it. Fixed by making the claim true.
- **W-FINDING-7** — "147,759 corrupt/unrecognized record span(s)" next to 223,136 parsed records
  reads as two-thirds data loss. The counter counts 8-BYTE REALIGNMENT STEPS: the real figure was
  1.13 MiB of 33.04 MiB, 3.4%. Now reported in bytes.

**That sweep is DONE, 2026-09-21** — all 720 `Footprint.Record` sites, method and results under "B"
in `docs/NOISE-PROGRAMME-PHASES.md`. **Two more of the same class, both fixed:**

- **B-FINDING-1** — `MftDeletedCollector` claimed stamped deleted records are *"still COLLECTED, so the
  malware pipeline reaches every one of them"*. The collector writes **no hash field at all**, so hash
  matching and YARA can never reach them; and for `verdict=Hide` rows (no path) the §2a rescue is
  path-keyed too, so the advertised *"unless an analyzer scored it Medium or above"* **can never fire**
  — removal is unconditional, not conditional. M-FINDING-3's shape exactly.
- **B-FINDING-2** — `FsEventsCollector` reported a count of **abandoned pages** in a sentence reading as
  record spans, and promised *"every record parsed before and after each one is kept"*. The increment is
  followed by a `break` out of the page loop, so intact records after the fault **within that page** are
  never parsed. W-FINDING-7's shape exactly. Measured impact zero (the counter was 0 on M0) — a latent
  defect fixed before it could mislead.

Four other candidates were checked and are genuinely clean (journald, VSS, MFT timeline, the FSEvents
"another module" claim, which M-FINDING-3's fix made true) — listed there so nobody re-checks them.

### FINDING-SILENT-ZERO — the systemic fix, applies to all 19 collectors

A collector that FAILS was disclosed; one the operator SKIPS was disclosed; one that **ran clean and
produced nothing said nothing at all.** That is the single outcome indistinguishable from a broken
module — and this codebase's degrade-to-empty-never-throw rule guarantees a broken module lands
exactly there. `ScanRunner` now discloses it for every module. What caught the Spotlight regression
was the operator remembering an old number; that is not a control.

## WINDOWS — what is left

**W11 is complete and the survival gate PASSED.** 136,881 collected → 84,189 dropped → **52,692
shipped**; common subset (minus Carved File 281, RAM manifest 1) = 52,410 vs W9's 89,850, **−41.7%**.
The three artifacts R2 ruled untouchable are unchanged to the row: JumpList 877→877, LNK 617→617,
ShellBags 381→381. D-DOUBLE-BROWSER landed to the exact predicted numbers (History 4,668→2,334,
Cookies 3,838→1,919). The rescue fired **658 times** on Windows (vs 14 macOS, 0 Linux).

Remaining, in order:

1. **W12 is DONE — measured, recorded, nothing to re-run.** Parent-reference burst grouping cut
   $UsnJrnl output density from 46.4% to 31.0% of operations (a 33% relative reduction) while the
   journal window itself carried 48.6% MORE activity; burst absorption rose 9.3x. Full table in
   `docs/NOISE-PROGRAMME-PHASES.md` under "W12". Output on the laptop at
   `C:\ForenSight\out\W12-USN` if you want to re-read it.

2. **DONE 2026-09-21 — built and host-verified (W13).** Full write-up in
   `docs/NOISE-PROGRAMME-PHASES.md` under "W13". The short version, because the shape changed:
   **most of it was never a name problem.** `W-VENDORROOT` — round one's already-approved "path's
   first component is Program Files / Program Files (x86) / ProgramData" rule — had been wired into
   the File Activity Timeline only and never into `$UsnJrnl`. Extending it reached 1,228 of the 1,559
   path-resolved rows (78.8%), 1,186 of them Edge/Copilot self-update churn, with no filename
   involved. Only the pathless remainder needed a name rule (`W-APPXPKG`, the six reserved Appx/MSIX
   package members, 472 rows).
   - **The operator reversed the scope mid-build, and the reversal is what shipped:** both rules now
     SPARE any operation whose reason mask records a deletion or a rename. Measured on the real host,
     every surviving row under either rule is a delete/rename — non-delete churn went to zero in both.
   - **That reversal forced a code change, not just a condition.** Both rules had to move out of the
     per-record loop into `FilterOperations`: NTFS writes a record per reason-mask change, so a single
     record of a deletion may carry only `Close`, and judging records individually would have dropped
     pieces of the very deletions the exemption exists to protect.
   - `W-APPXPKG` is confined to rows with NO resolved path — with a location in hand there is always a
     better signal than the name, and it keeps the rule off a user's own `Downloads\AppxManifest.xml`.
   - Disclosed non-zero on the real host: W-VENDORROOT 2,117 operation(s), W-APPXPKG 184 operation(s).
3. **W-FINDING-8 part two — resolve parents against DELETED directory records.** Not built.
   `_entryIndex` holds **allocated** records only, so a deleted staging folder can never be named.
   `MftDeletedCollector` ALREADY builds the index you need (`directories`, around line 139) covering
   allocated AND deleted directory records, carrying sequence numbers precisely to defeat slot
   reuse. **Reuse it; do not write a second one** (CLAUDE.md: shared parsers live in `common/`).
   **The trap:** an unallocated record's slot may have been reused, so its name can belong to a
   different object — validate the sequence number in the file reference, exactly as `Consolidate`
   already does. Measure how many parents it actually recovers before deciding it is worth the risk.
4. **W-FINDING-2 (recall, premium feature).** Step 1: hash addressable deleted content into `sha256`.
   Step 2: re-decide image classification post-§2a — needs a fixture with real deleted photos.
   Step 3: fix the stale stamp text.
5. **W-FINDING-5.** Firefox `cache2` is still unparsed — an open recall gap.
6. **Amcache/Shimcache Authenticode fields** — R2 approved building them as a measurement
   prerequisite (no filter yet); CLAUDE.md §1 requires the signer. Measure on the next sweep.
7. **Cleanup on the laptop, keeping `RAM-X64-002`.** Also now present and disposable:
   `C:\ForenSight\out\W11-VERIFY` (incl. an 11 GB `memory-*.raw`), `C:\ForenSight\bin-w12`,
   `C:\ForenSight\out\W12-USN`, `$HOME\forensight-w12.exe`. **The volume is the constraint** — it sat
   at 62–68 GB free all night.

## macOS — what is left

**M0 done.** 300,262 collected → 256,577 dropped → **43,685 shipped, 85.4% removed**, 18 min.
FSEvents 252,374 dropped / 15,348 kept (94.3%). The scored-floor rescue **fired 14 times** here,
answering the open question Linux left (it measured zero there, so it looked like a case that never
occurs — it occurs).

1. **M1 — measure what the 2.33 GB NSRL known-good hashset suppresses. NEVER MEASURED, any OS.**
   This is the next task. It IS provisioned and wired, contrary to a stale line in
   `docs/PRIORITY-BUILD.md` — fix that line once measured.
2. **M2** — reason over what survives. Targets already identified: FSEvents is **35% of shipped
   output** even after losing 94.3% of itself; browser artifacts are another 32%.
   `crossplatform.deletedfiles` returned only 16 facts (14 Trash) — it reached real data, so not the
   broken-vs-empty trap, but thin.
3. **M3–M7** — propose · FP-check · build · re-verify · commit.
4. **M-FINDING-1, NOT FIXED.** `--target /` on a Mac walks the system volume TWICE and files the
   second pass as user data: `SystemPathExclusions` matches the absolute prefix `"/System/"`, but the
   System volume is also mounted at `/Volumes/Macintosh HD` (the ordinary state of a Mac), and
   `IsUserDataRoot` counts everything under `/Volumes/` as user data. **M0 sidestepped it by targeting
   the home directory.** The fix is volume identity (`stat -f %Sd` → `diskutil info`, as
   `MacDeletedCollector.ResolveTargetAsync` already does), NOT a `/Volumes/` denylist — external
   evidence drives legitimately mount there and must stay user data.
5. **Re-run M0 when convenient.** The baseline above was measured with the OLD code, before the
   per-user Spotlight store and the tightened rescue bar.

### This Mac's Spotlight state — do not misread it as a bug

The volume Spotlight index is **genuinely empty**, verified three ways: `mdfind` finds 0 PDFs in the
home directory (M0 extracted text from 5,174 documents there); `corespotlightd`'s own heartbeat at
`~/Library/Metadata/CoreSpotlight/IndexDropReports/spotlight_heartbeat_last.log` reports
`age_metadata_index_data_volume = -1` and every drop counter at 0 (so nothing is repeatedly wiping
it); and the volume sits at **6.3% free (14.35 GB of 228 GB)**, which is why macOS will not rebuild
it. The operator erased it once, months of files filled the disk, and the rebuild has never run.
`mdutil` says "Indexing enabled" — that is NOT the same as an index existing, and conflating the two
cost this session a wrong conclusion. To restore the 38,127-record artifact for testing: free
~25–30 GB, then `sudo mdutil -E /`.

**The per-user store is unaffected and now collected** (M-FINDING-3): 1 fact → **1,464**, including
352 contacts with real names, 204 calendar events, 17 Notes records.

## Standing operator preferences observed this session

- **Ask before acting on anything non-obvious**; the operator approves, then work proceeds.
- **Explain in plain language first**, with the technical detail underneath.
- Keep a visible todo list so progress is legible.
- `sudo` cannot be reached from the agent's shell (macOS `tty_tickets` binds the credential to the
  operator's own terminal). Write a script to the scratchpad and hand them ONE line to paste.

## Still open, not OS-specific

- **Release blocker:** `license-pubkey.bin` is the DEV placeholder. Nothing ships until it is
  regenerated on the offline signing station.
- **Seeded YARA fixture** — only 3 files reached the tier on Linux.
- **`AllocationMap` for ext4 → NTFS → APFS** — planned, assessed in
  `docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md`. Free-space-only stays OPT-IN; that doc explains why
  making it the default would be a recall regression.
