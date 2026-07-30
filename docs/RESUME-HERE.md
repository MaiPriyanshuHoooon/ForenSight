# RESUME HERE — ForenSight checkpoint

**Single source of truth for what's built vs. left:** [`docs/gateways/outrider-parity.md`](./gateways/outrider-parity.md).
Read that first. This file is only the short "where we are + how to build" pointer — keep it slim, overwrite
it, don't append.

_Last updated: 2026-07-30._
 
> **▶ RESUME POINT: Gateway #15 — OS Filesystem & System-Artifacts Suite is FULLY BUILT (all 3 OS
> tiers), NOT yet gated, NOT committed.** Full phase-by-phase build log lives in
> `docs/gateways/filesystem-system-artifacts.md` §7 — this entry is deliberately kept slim per this
> file's own rule; don't re-append per-phase detail here, it belongs in §7.
>
> **What's built:** `windows.artifacts`(.lab), `macos.artifacts`(.lab), `linux.artifacts`(.lab) — six
> modules, each OS's Live tier (STANDARD) + Lab tier (FULL, `--lab`-gated). Windows: Prefetch,
> Amcache/Shimcache, USBSTOR/MountedDevices, Run-keys, LNK/JumpLists, Scheduled Tasks (Live); `$MFT`
> super-timeline + `$UsnJrnl` (Lab; **EVTX explicitly deferred**, no offline-mirrorable library).
> macOS: persistence, knowledgeC/quarantine, TCC, recent/MRU, shell history, install/Gatekeeper (Live);
> FSEvents (Lab; **Spotlight + Unified Logs explicitly deferred**, same no-library/too-fragile
> reasoning). Linux: auth/logons, shell history, persistence, SSH, package history, recent/mount
> (Live); journald uncompressed-object path + syslog + audit.log (Lab; compressed journal objects
> disclosed/skipped, no offline XZ/LZ4/ZSTD codec). All three Lab-tier deferrals follow the same
> judgment call, made explicitly each time, not assumed: build what has a real bounded spec, defer
> what's proprietary/fragile/needs an unavailable codec.
>
> **Verified 2026-07-30 (by the orchestrator, not just the building agent):** build 0 errors, full
> suite **593 passed / 1 failed / 594 total** — the 1 failure is the pre-existing host-state
> `EncryptionFileTriageCliIntegrityTests.Flag_on_flags_only_…` (this dev host's real high-entropy
> `VirtualBox VMs/container.dat`), unrelated to this work.
>
> **Licence bundle REGENERATED** — all 6 module ids now entitled. Caught + fixed a real mistake during
> regen: the first attempt hashed placeholder bytes instead of the real committed
> `avml`/`winpmem.exe` binaries into the acquirer manifest; 3 tests caught it immediately, re-ran
> against the real binaries (hash-verified first), re-verified 593/594. Full story in §7 "Phase-3b
> notes". Any old off-repo dev `.lic` is now invalid; re-issue with `issue-dev`.
>
> **Flag for the batched security audit:** `OpenMcdf` 2.3.0 (reused for JumpLists) carries 2 moderate
> NuGet advisories (NU1902) — not blocking, note for the security-auditor.
>
> **▶ Gate round 1/3 (test-engineer) DONE 2026-07-30.** Found + **collector-dev fixed** 1 BLOCKING
> defect: macOS Live tier (`macos.artifacts`) had an undisclosed atime touch (every sibling tier
> discloses this; macOS Live was the one gap) — fixed with a module-level footprint disclosure,
> verified. Full suite **602/603** (same pre-existing unrelated host-state failure). Parser-hardening
> claims spot-checked and hold. Full report in §7 "Gate round 1 — test-engineer notes".
>
> **▶ IMMEDIATE NEXT STEP: code-reviewer, then security-auditor** (opus, per the model directive
> below), same batched-over-all-three-tiers scope. This also still needs to fold in phase-0's
> incomplete re-gate (5 fixed findings, never formally re-verified — see §7 phase-0 notes). Nothing in
> this gateway is committed yet.
>
> **▶ MODEL DIRECTIVE (user, 2026-07-30, cost-driven):** **ALL coding = sonnet** (incl. `core-backend`
> and `heavy-modules`, previously opus). **opus ONLY for `test-engineer` / `code-reviewer` /
> `security-auditor`.** Design/planning = fable (`gateway-researcher`). See `docs/agent-map.md`.
>
> Also still open: Gateway **#14 (Encrypted-Content Sweep)** drafted+awaiting-approval; Critical-Hits UI +
> thumbnails and Scan Templates (§13.1) have no gateway yet; the deferred **GUI live-scan facts grid**
> (Gateway #13 item) pairs with the Critical-Hits UI round. Gateway #13 (Filter Search) is BUILT — see
> git history / §7 of its own gateway doc for detail, not re-summarized here.

## Current state

- **Gateway #12 (Unallocated Carving, Option D) — Round 1 BUILT.** Separate **Lab** module
  `crossplatform.carving` (`CarvingModule` + `SignatureCarver`): validated header/footer + size-from-header
  signature carving (~14 families), Lab-Mode+opt-in (`--carve-unallocated`)+elevation gated, carved bodies+
  SHA256/MD5 → `--output/carved/` only, neutral fact each. Engine unit-tested (5) + demo-verified end-to-end
  (carved embedded JPEG+PNG, exact sizes, through the licence gate). Entitled FULL tier; **licence bundle
  regenerated again** (now includes `crossplatform.carving`). Deferred: fragmentation-aware carve,
  allocation-map free-space scan, streaming raw-device carve, PhotoRec-scale signatures. NOT committed.
- **Gateways #1–#11 BUILT.** Latest: **Gateway #11 (Deleted-File Recovery, Option B + §6 per-OS amendment)** —
  `crossplatform.deletedfiles` parent (`DeletedFileRecoveryModule`, **Live Triage / default pass**) fanning
  out to per-OS metadata-recovery tiers: `RecycleTrashCollector` (cross-platform trash/Recycle-Bin) +
  `MftDeletedCollector` (Windows NTFS `$MFT`) + `LinuxDeletedCollector` (ext4 jbd2-journal, extundelete/
  ext4magic technique, managed) + `MacDeletedCollector` (APFS **full snapshot-vs-live per-file recovery** —
  container-omap→volume-superblock→volume-omap→FS-tree walk (DIR_REC+INODE+FILE_EXTENT)→path reconstruction,
  snapshot enumeration + diff → individual deleted files; **entire traversal validated end-to-end against a
  real hdiutil APFS image**, incl. catching the FIXED_KV omap-node layout). All raw tiers Win/Linux/macOS+
  elevation+FS gated. Pure parsers unit-tested (25 tests total); trash tier demo-verified end-to-end.
  **Still TODO on #11:** multi-LEVEL APFS B-tree descent (single-leaf trees resolved today → large real
  volumes under-report), optional Windows `$UsnJrnl`, HFS+. NOT yet committed (see below).
- **Architecture note (Live Triage vs Lab):** #11 `crossplatform.deletedfiles` is the **Live-Triage**
  metadata-recovery module (default pass, bounded — reads MFT/journal/snapshot, not the whole disk).
  #12 `crossplatform.carving` is the **separate Lab module** (`--lab`+`--carve-unallocated`, FS-agnostic).
- **Gateway #10** (persistent content-search index) committed in `cfca289`; full solution builds 0 errors.
- **Licence bundle REGENERATED** this round so the new module id is entitled: `DefaultTable()` now lists
  `crossplatform.deletedfiles` at STANDARD, and `triage license keygen-dev` re-minted a fresh Ed25519
  keypair + sealed `entitlements.bin` + signed acquirer manifest. The public artifacts
  (`license-pubkey.bin`, `entitlements.bin`, `forensight-acquirers.manifest.sig`, `.manifest`) in
  `src/ForenSight.Modules/Resources/` and the test `dev-provisioning.json` were replaced as a consistent
  set — licensing + CLI-integrity tests re-pass. Any old off-repo dev `.lic` is now invalid; re-issue with
  `issue-dev`.
- **Gate status:** Gateways #10, #11, #12 are NOT gate-cleared. Per user plan, the test-engineer /
  code-reviewer / security-auditor gates for **#11 + #12 are BATCHED** — run together now that both are
  built (both approved; #12 round-1 built with deferrals noted). This is the immediate NEXT step.

## Queued gateways (build on the user's signal)

| # | Feature | State |
|---|---|---|
| **#15** | OS Filesystem & System-Artifacts Suite (Win·mac·Linux) — MFT/registry/EVTX/prefetch/USB · plists/knowledgeC/FSEvents · journald/wtmp/persistence | **✅ APPROVED (Option B, Q1–Q6 locked) — build deferred to next session.** Sequence: raw-volume reader → phase-1a Win Live (Prefetch+Amcache+USBSTOR+Run-keys) → Win Live rest → Win Lab (MFT/UsnJrnl/EVTX) → macOS → Linux. Reuse EZ/MIT/Apache parser libs. |
| **#14** | Encrypted-Content Sweep (§9 extension) — full-fs signature+entropy reach | DRAFTED — awaiting approval |
| **#12 refinements** | fragmentation-aware carve · allocation-map free-space scan · streaming raw-device carve · PhotoRec-scale signatures | round 1 built; refinements deferred (post-gates) |
| **GUI facts grid** | Gateway #13 live-scan smart-filter (needs an `ObservableCollection<Fact>` results grid first) | deferred — pairs with the Critical-Hits UI round |

Net-new gateway areas still unwritten: **Critical Hits UI + thumbnails**, **scan templates** (§13.1).
OS-metrics Linux+Windows collectors are stubs (only macOS wired) — finish, no new gateway needed.

## Out of scope (user directive, 2026-07-27)

- **CSAM / illicit-content detection + fuzzy image matching — NOT covered in this project (lowest
  priority).** No CSAM code was ever written. Only traces: a 1-line latent placeholder id
  `crossplatform.csam` in the LE-only licensing gate (`DevProvisioning.cs`, feeds the sealed
  `entitlements.bin` — left as-is, harmless) and the `Severity.CriticalCsam` tier (kept — it's guarded by
  tripwire tests that enforce "no analyzer emits it"). Parity rows marked descoped.

## Build / run gotchas

- **Offline NuGet:** `dotnet restore` can't reach nuget.org here. Restore from the local mirror:
  `dotnet restore ForenSight.sln --source /Users/priyanshu/nuget-offline`, then `dotnet build --no-restore`.
  Any new dep must have its full net8 closure hand-downloaded into that folder.
- **Licensed scan (Q7 gate is enforced — nothing runs unlicensed):** mint a dev FULL licence:
  `triage license issue-dev --provisioning tests/ForenSight.Tests/Resources/dev-provisioning.json --output <lic> --tier FULL [--le-verified]`,
  then `triage scan … --license <lic>`.
- **Content search demo:** `scan -m crossplatform.contentextraction -t <dir> -o <out> --lab
  --content-extraction --export-index --index-passphrase <p> --license <lic>` → `content-index.fts.db` +
  `report.html`; re-open with `search --index <db> --passphrase <p> [--evidence-root <dir>]` or the GUI.
- **OCR sidecar layout:** `<sidecar>/ocr/tesseract` + `<sidecar>/ocr/tessdata/` (needs `eng.traineddata`
  AND the `configs/` subdir, else TSV parse returns empty). Homebrew tesseract 5.5.1 was used for demos.

## Uncommitted right now

Gateways #11 + #12 build (user commits themselves):
- **New code (#11):** `src/ForenSight.Modules/crossplatform/{DeletedFileRecoveryModule,RecycleTrashCollector,MftDeletedCollector,LinuxDeletedCollector,MacDeletedCollector}.cs`,
  `tests/ForenSight.Tests/Functional/{DeletedFileRecoveryTests,LinuxDeletedRecoveryTests,MacDeletedRecoveryTests}.cs`.
- **New code (#12):** `src/ForenSight.Modules/{crossplatform/CarvingModule.cs,common/SignatureCarver.cs}`,
  `tests/ForenSight.Tests/Functional/SignatureCarverTests.cs`. (52 tests total across both.)
- **Edited code:** `ModuleRegistration.cs` (register both modules), `licensing/DevProvisioning.cs`
  (deletedfiles→STANDARD, carving→FULL), `DeletedFileRecoveryModule.cs` (wire per-OS collectors),
  `Core/{CollectionContext,ScanRunner}.cs` + `Cli/Program.cs` (thread the `--carve-unallocated` opt-in).
- **Regenerated licence artifacts (twice; final set is current):** `src/ForenSight.Modules/Resources/{license-pubkey.bin,entitlements.bin,forensight-acquirers.manifest,forensight-acquirers.manifest.sig}`
  + `tests/ForenSight.Tests/Resources/dev-provisioning.json` (commit as ONE consistent set). Old dev `.lic` invalid.
- **Docs:** `deleted-file-recovery.md` + `unallocated-carving.md` (status→BUILT), `outrider-parity.md` (rows), this file.

Still uncommitted from prior rounds: `filter-search-live-triage.md` (new, #13 draft). GUI/#10 code is in `cfca289`.
