# RESUME HERE — ForenSight checkpoint

**Single source of truth for what's built vs. left:** [`docs/gateways/outrider-parity.md`](./gateways/outrider-parity.md).
Read that first. This file is only the short "where we are + how to build" pointer — keep it slim, overwrite
it, don't append.

_Last updated: 2026-07-27._

## Current state

- **Gateways #1–#10 BUILT.** Latest: **Gateway #10 (persistent content-search index, Lab Mode)** — core +
  CLI `search` verb + Avalonia "TOOLS → Search index" screen (severity badge, hierarchical
  module→sub-artifact facet, interactive evidence-verify flow, one-scroll layout fix). Committed in
  `cfca289`. Full solution builds 0 errors; net8 runtime present (8.0.29) so tests run normally.
- **Gate status on the #10 GUI round:** user reviewed it working end-to-end and chose to **skip** the
  formal test-engineer/code-reviewer/security-auditor gates for now. Not gate-cleared, by decision.

## Queued gateways (build on the user's signal)

| # | Feature | State |
|---|---|---|
| **#11** | Deleted-file recovery (Recycle Bin/Trash + NTFS `$MFT`) | APPROVED (Option B) — awaiting build go-ahead |
| **#13** | Filter Search utility (Live Triage) — metadata filter over the ephemeral fact store | DRAFTED — awaiting approval |
| **#12** | Unallocated-space carving | reserved, not drafted (deep-recovery, later) |

Net-new gateway areas still unwritten: **Windows filesystem-artifacts suite** ($MFT/$UsnJrnl/registry
hives/EVTX/Prefetch/LNK/Shellbags/Amcache/USB — `windows.mft` is a placeholder id, nothing built),
**Critical Hits UI + thumbnails**, **scan templates**. OS-metrics Linux+Windows collectors are stubs
(only macOS wired) — finish, no new gateway needed.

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

Three gateway docs only (user commits these themselves): `filter-search-live-triage.md` (new),
`deleted-file-recovery.md` (status→approved), `outrider-parity.md` (rows updated). All GUI code is in `cfca289`.
