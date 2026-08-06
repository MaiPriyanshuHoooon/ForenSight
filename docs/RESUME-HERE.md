# RESUME HERE — ForenSight checkpoint

**Single source of truth for what's built vs. left:** [`docs/gateways/outrider-parity.md`](./gateways/outrider-parity.md).
Read that first. This file is only the short "where we are + how to build" pointer — keep it slim, overwrite
it, don't append.

_Last updated: 2026-08-06._

> ## ▶ RESUME POINT — 2026-08-06 session
>
> All work below is **UNCOMMITTED** (`git status`). Nothing is half-finished; each item is done and
> verified, it just needs your commit.
>
> ### 1. Gateway #8 Release guard — BUILT ✅
> `Directory.Build.targets` (new, repo root) → target `ForenSightReleaseAnchorGuard`. Aborts
> `dotnet publish -c Release` with `error FSG8001` while any of the four embedded trust anchors still
> hashes to a committed dev placeholder. Hooked `BeforeTargets="PrepareForPublish"`, **not** `Publish`
> — `Publish` fires after `CopyFilesToPublishDirectory` and leaves the forgeable binary in `-o`.
> Verified: Release publish exits 1 and `-o` is never created; Debug publish and `build -c Release`
> unaffected. `ReleaseAnchorGuardPinTests` guards the pins against drift.
> **Ceiling:** denylist of the *committed* dev hashes — a locally regenerated dev key still slips through.
>
> ### 2. §17 "Ship the databases" — 3 of 6 done ✅
> `tools/provision-sidecar.py` (new) downloads + reshapes the offline DBs. **Run at HQ, never on-scene**;
> not part of the product, never bundled. Uses `curl` (system trust store) because python's certifi
> fails behind this network's TLS interception.
>
> ```
> python3 tools/provision-sidecar.py --out ./sidecar
> ```
>
> Output lives at **`sidecar/`** in the repo root — **78 MB, `.gitignore`d**, so it is on disk but never
> committed. At packaging time copy this tree next to the binary on the USB (`SidecarPaths` resolves it
> relative to the running executable — it is NOT compiled into the exe).
>
> | Provisioned | Count | Source |
> |---|---|---|
> | `hashsets/known-bad/abusech-malwarebazaar-sha256.txt` | 1,115,916 malware SHA-256 | abuse.ch, no auth |
> | `oui/oui.csv` | 39,903 MAC prefixes | IEEE, no auth |
> | `yara-rules/yara-forge-core.yar` | YARA Forge `20260802` core | licence-filtered per rule |
>
> **Verified by `ProvisionedSidecarLoadTests`** — the production loader reads the real files (skips
> cleanly if `sidecar/` is absent; a skip means UNVERIFIED, not passed).
>
> **Found + fixed a real loader bug doing this:** `HashsetLoader.ParseFile` sniffed the format from
> line 1 without skipping `#` comments, so a provenance header containing the text "SHA-256" tripped
> `LooksLikeNsrlHeader` and parsed the entire 1.1M-entry file as a headed CSV → **zero entries,
> silently**. Also serialized `KeywordHashFixRoundTests` + `ProvisionedSidecarLoadTests` into one xUnit
> collection: those tests mutate `HashsetLoader`'s **static** size caps down to 16 bytes, which made
> the real-file load flake when run in parallel.
>
> **STILL MISSING, and only one is a download problem:**
> - 🔴 **NSRL known-good — NOT fetchable.** RDS 2026.06.1 Modern Minimal = **72,877,109 distinct
>   SHA-256**, published only as multi-GB SQLite. `HashsetLoader` caps at **5,000,000** entries /
>   256 MB and has no SQLite reader. **14× over budget — needs the deferred H1 mmap store first.**
> - 🔴 **per-OS `yara` binary** — VirusTotal publishes source only, no release assets. Compile per RID.
> - 🔴 **keyword lists** — nothing public to fetch; case/jurisdiction specific, author them into
>   `sidecar/keywords/` + `keywords-regex/`.
>
> ### 3. Ledger drift sweep — all three docs re-verified against code
> `GATEWAY-TRACKER.md`, `DEFERRED-FEATURES.md`, `DEFERRED-FEATURE-MATRIX.md` were drifting in **both**
> directions. Closed as already-built: #7 acquirers, #8 release guard, #11 folder→device resolve, #16's
> A1 severity-chart bug, report lazy-render + router hash guard. **And one stale-OPTIMISTIC row, the
> dangerous kind:** FSEvents was ticked `[x]` built while returning **0 facts on every modern Mac**.
> A `[~]` legend state now exists for "code exists, does not work on a real host".
>
> ### ▶ BUILD QUEUE — read `docs/CAPABILITY-GAPS.md` first
> New file, 2026-08-06. Sequences everything left by **correctness before capability**: P0 the two
> actively-broken things, P1 NSRL/H1, P2 EVTX, P3 carving depth, P4 the rest. Also records the
> Live-Triage-vs-Lab decision for each database tier.
>
> ### ▶ DO NEXT (pick one)
> 1. **FSEvents page format** — run `dls-magic.sh` to identify the real magic; `FsEventsParser` accepts
>    only `1SLD`/`2SLD` and every real file fails. Blocks all FSEvents work incl. the Live-tier amendment.
> 2. **#11 FileVault RAW-tier blockers B1/B2** — see `GATEWAY-TRACKER.md` **Part D**. B1's approved fix
>    is *prove-completeness-or-refuse*; B2 is a symlinked `--output` escaping the F7 container check.
>    Read against committed code only — not re-run against the hostile matrix.
> 3. **Gateway #14** (Encrypted-Content Sweep) — drafted, awaiting your approval.
>
> **▶ MODEL DIRECTIVE (user, 2026-07-30, cost-driven):** **ALL coding = sonnet** (incl. `core-backend`
> and `heavy-modules`). **opus ONLY for `test-engineer`/`code-reviewer`/`security-auditor`** — EXCEPT
> #18 itself, where the user explicitly downgraded test/review to sonnet too (GUI-heavy, low-risk
> round) and skipped security-auditor entirely (no new target-read/footprint surface). Design/planning
> = fable (`gateway-researcher`). See `docs/agent-map.md`.
>
> **▶ NEXT UP:** Gateway #14 (Encrypted-Content Sweep) stays drafted-awaiting-approval
> (`gateways/encrypted-content-sweep.md`) — it was deferred by user request until after #16/#17/#18,
> which are now all done, so #14 is the next thing to revisit with the user.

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
