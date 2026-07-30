# RESUME HERE — ForenSight checkpoint

**Single source of truth for what's built vs. left:** [`docs/gateways/outrider-parity.md`](./gateways/outrider-parity.md).
Read that first. This file is only the short "where we are + how to build" pointer — keep it slim, overwrite
it, don't append.

_Last updated: 2026-07-30._
 
> **▶ RESUME POINT:** Gateway **#13 (Filter Search, Live Triage)** is **BUILT** — approved 2026-07-29
> (Option B) + **smart-match amendment** approved 2026-07-30. Ships: `FactFilter` + `SmartMatch` engine
> (literal substring/token-AND + opt-in offline stemmer + curated DFIR `thesaurus.json`, short synonyms
> word-boundary-guarded), CLI `triage filter --facts <facts.json> [--smart] <query>`, and the report
> **Filter Search** view (smart toggle + expansion disclosure + dual-colour highlight + empty-state
> suggestion chips). 6 new `FactFilterTests` green; last full run **460/461** (the 1 failure is the
> **pre-existing host-state** `EncryptionFileTriageCliIntegrityTests.Flag_on_flags_only_…` — this dev host
> has a real high-entropy `VirtualBox VMs/container.dat` the test didn't expect; NOT caused by #13).
> Real 20k-fact report regenerated at `reports/filter-search-live/`.
>
> **⚠ Two loose ends before commit:** (1) a low-risk hardening edit — `try/catch` in
> `SmartMatch.LoadGroups` (degrade to literal if thesaurus corrupt) — was made AFTER the last green run
> and is **unverified** (a classifier outage blocked the rebuild); re-run `dotnet build ForenSight.sln
> --no-restore` + `FactFilterTests` to confirm. (2) Nothing in this session is committed.
>
> **▶ IN PROGRESS: Gateway #15 — OS Filesystem & System-Artifacts Suite (all 3 OSes).** APPROVED
> (Option B, Q1–Q6 locked). **Phase-0 (Windows raw-volume/sector reader) is BUILT** — full status in
> `docs/gateways/filesystem-system-artifacts.md` §7. Verified 2026-07-30: build 0 errors,
> **474 passed / 1 failed / 475 total** (the 1 is the pre-existing host-state `VirtualBox
> VMs/container.dat` `EncryptionFileTriageCliIntegrityTests`, NOT this work).
>
> **⚠ Gate state — READ THIS:** the first gate round returned **NOT APPROVED** from BOTH opus gates
> (5 blocking defects total). All 5 were **fixed and self-verified** (guards confirmed load-bearing by
> deletion). The **re-gate did NOT complete** — both agents died on the session token limit. Partial
> signal only: the reviewer confirmed *"All 6 theory cases go red with the guards removed"* before
> dying. **No formal gate verdict exists on phase-0.** Per the new batched-gate directive this rolls
> into the all-three-OS gate round.
>
> **▶ REVISED BUILD ORDER (user, 2026-07-30):** build **all three OS tiers FIRST**, then ONE batched
> test/review/audit round over all three. **Phase-1a (Prefetch/Amcache-Shimcache/USBSTOR-MountedDevices/
> Run-keys) and Phase-1b (LNK/JumpLists, Scheduled Tasks) are BUILT** — both fold into the same
> `windows.artifacts` module. **Phase-1c ($MFT super-timeline + $UsnJrnl) is BUILT** as a SEPARATE
> new module `windows.artifacts.lab` (FULL tier, Lab-Mode-gated) — mirrors the carving-split-from-
> deletedfiles precedent. **EVTX explicitly DEFERRED this round** (user decision — no offline-
> mirrorable EVTX library, hand-rolling binary-XML judged too risky to do implicitly; marked
> `ponytail:` in `WindowsArtifactsLabModule`, a future separately-gated decision). Build 0 errors;
> full suite **515/516** tests (1 pre-existing unrelated host-state failure; baseline was 501/502,
> this round added 14 passing tests, 0 new failures). Full notes in
> `docs/gateways/filesystem-system-artifacts.md` §7 "Phase-1c notes". **Phase-2a (macOS Live: persistence
> + knowledgeC/quarantine + TCC + recent/MRU + shell history + install/mount) is BUILT** as `macos.artifacts`
> (STANDARD tier, source-only). Build 0 errors; full suite **536/537** (same pre-existing host-state
> failure). Full notes in §7 "Phase-2a notes" — a few sub-artifacts got reduced-scope or deferred
> treatment (disclosed in-code): login items/`*.sfl2` (NSKeyedArchiver, string-only recovery),
> `.DS_Store`/`recentitems.plist`/disk-arb log/Gatekeeper DB (deferred, documented reasons). NOT
> committed; licence bundle NOT yet regenerated (deferred to after all 3 tiers, batched). **Flag for
> the batched security audit:** `OpenMcdf` 2.3.0 (reused for JumpLists) carries 2 moderate NuGet
> advisories (NU1902) — not blocking, note for the security-auditor. **Phase-2b (macOS Lab: FSEvents)
> is BUILT** as `macos.artifacts.lab` (FULL tier, Lab-Mode-gated), mirroring `windows.artifacts.lab`'s
> split-module shape. Hand-rolled `FsEventsParser` (DLS1/DLS2 page+record format, verified against the
> libyal `dtformats` public spec) + `FsEventsCollector` (targeted `/.fseventsd` + `/Volumes/*/.fseventsd`
> enumeration, gzip-decompress with a zip-bomb-defense cap). Spotlight and Unified Logs were
> investigated and explicitly DEFERRED (same posture as EVTX) — both are proprietary/largely-
> unreverse-engineered-in-any-official-spec formats with no offline-mirrorable library; Unified Logs is
> the bigger of the two remaining lifts (chunked+compressed+cross-referenced against separate uuidtext/
> dsc caches). Marked `ponytail:` in `MacArtifactsLabModule`. Build 0 errors; full suite **551/552**
> (baseline was 536/537, this round added 15 passing tests, 0 new failures; the 1 failure is the same
> pre-existing host-state `EncryptionFileTriageCliIntegrityTests` VirtualBox issue). Full notes in
> `docs/gateways/filesystem-system-artifacts.md` §7 "Phase-2b notes". NOT committed; licence bundle NOT
> yet regenerated (batched). Remaining: Linux tier → licence regen → batched GATE.
>
> **▶ MODEL DIRECTIVE (user, 2026-07-30, cost-driven):** **ALL coding = sonnet** (incl. `core-backend`
> and `heavy-modules`, previously opus). **opus ONLY for `test-engineer` / `code-reviewer` /
> `security-auditor`.** Design/planning = fable (`gateway-researcher`). See `docs/agent-map.md`.
>
> **▶ Phase-1a prerequisite — DONE:** `Registry` 2026.5.0 and `Prefetch` 2026.5.2 PackageReferences are
> re-added (read-only surface of `Registry` only — no write paths called). Shimcache is a hand-rolled
> blob parser (`ShimcacheParser.cs`), NOT the `AppCompatCache` package, per the NFluent/AlphaFS.New
> rejection.
>
> Also still open: Gateway **#14 (Encrypted-Content Sweep)** drafted+awaiting-approval; Critical-Hits UI +
> thumbnails and Scan Templates (§13.1) have no gateway yet; the deferred **GUI live-scan facts grid**
> (Gateway #13 item) pairs with the Critical-Hits UI round.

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
