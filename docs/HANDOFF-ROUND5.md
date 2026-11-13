# Handoff — round 5 (2026-11-13), report "next" + backend fixes

Branch `ui/apple-redesign`. Read this first, then `docs/HANDOFF-REPORT-NEXT.md` (rounds 1–4: standing rules §1, tools §4, lessons §5 — all still apply). The operator's untracked `docs/HANDOFF-RELEASE.md` is theirs; leave it.

## 1. New standing operator rules (all also in memory)

| Rule | Detail |
|---|---|
| **Never use Fable** | Planning, mockups, design passes all run on `model: opus` (Opus 5.5). CLAUDE.md and memory updated. |
| **Scan only the selected volume** | No module scans (walks, hashes, content-reads) a drive the operator didn't select. Shared rule: `src/ForenSight.Modules/common/MountBoundary.cs`. **Exempt** (fixed-path OS records, disclosed in footprint): Trash `.Trashes/<uid>`, FSEvents `.fseventsd`, Spotlight index presence, encryption state of attached drives, USB history. Tripwire: `tests/ForenSight.Tests/ForensicIntegrity/NoUnselectedVolumeTests.cs`. Gateway amendment in `docs/gateways/file-category.md`. |
| **One typeface** | SF Pro (system, not bundled) on macOS; Inter (OFL, bundled) on Windows/Linux — for text AND values/paths/numbers. **No monospace, no IBM Plex anywhere**; digit alignment via `tabular-nums`. CLAUDE.md line updated. |
| **Fix defect classes everywhere** | One reported UI defect = sweep every route for that class (columns, symmetry, scrollers, 1-record → spec sheet, briefs, jump index). |
| **Mockup first** for Story/App-Usage-scale redesigns. |
| **No review/audit for this merge** | Operator said skip code review and security audit for the merge to `main` (asked once whether that includes the PDF helper/volume code; no answer — confirm). |

## 2. Done and committed this session (oldest first)

- `b32e28f` Document-extraction reader, photo gallery + zoom lightbox (`views/lightbox.js`), "On this page" index (`views/toc.js`), 1-record → spec sheet rule (`views/registry.js`), fixed 680px drawer, persistence-board scrollers, Extensions bullets, card expand fix, flow strip label/size fix, dashboard: "What the tool did" full width and the findings-over-time chart removed, network blue flowing edges.
- `c0ffa23` Spec sheet: `%`, K/M/G sizes, fit label column.
- `b3cb435` Content extraction stays on the selected volume; skips prior ForenSight run folders; "file outside a home folder" label; Windows path-split bug in `UserFilePaths`. Verified with the operator's sudo run: 7 foreign mounts skipped, 0 rows under `/Volumes` (was 1,246).
- `bd360a0` Story redesign (chapters, year-bearing dates, current chapter open) + Screen-Time App Usage view; six `--cat-*` colour tokens in UI.md.
- `07491ff` App Usage backend (sittings: same app ≤300 s, broken by screen-off; <10 s runs counted not listed; `App Usage Day` facts; new `App Intents` sub-artifact; stream exclusions with footprint counts; off-hours analyzer fixed); volume rule applied to File Types + File Hash; Gallery top-level screen (829 tiles from 868); inline correlation flow/graph; Windows pdf-render build script `tools/pdf-render/build-sidecar.ps1`. Real host: 823 sittings, 136.4 h.
- `45bbba2` **Ceremony**: windows-x64 pdf-render signed into prod + dev acquirer manifests (10 names pinned), pins updated, 73/73 licensing tests. Built with NativeAOT on the operator's Windows laptop over SSH; rendered a synthetic PDF correctly (1,440,000 B, 80,000 blue px). Digests: `pdf-render.exe 775edb4a…`, `pdfium.dll 4b0dec92…`. Slot in gitignored `sidecar/pdf-render/windows-x64/`.
- `9d70bfe` Correlation: main's VirusTotal-style graph with flowing chevrons, full graph framed per finding with the rest dimmed, ~400px box; App Usage Day | Week | Month | All + "In the table, but not screen time" card.

Latest reviewable report: `/Volumes/exFAT/ForenSight-runs/2026-11-12-mac-sweep/2026-CF-1112/report-next-r9.html` (12 Nov data — App Usage there still shows OLD backend shape; a fresh `macos.artifacts` scan shows the new one).

## 3. Committed as WIP (this handoff's commit) — NOT verified, finish these first

Four agents were stopped mid-task. Their edits are committed as one WIP commit so nothing is lost; none is built/tested as a whole.

1. **Report font** (report-frontend). Done so far: Inter woff2 400–700 + licence in `src/report-template/src/fonts/`, Plex woff2 deleted, `src/modules/font.js` new, `fonts.css`, many CSS/JS files moved off mono. Remaining: finish grep for `Plex|monospace|Menlo|Consolas|SF Mono|JetBrains` across `src/report-template`, canvas font strings (correlation-net `MONO`/`SANS`, machine-net, charts), UI.md typography tokens, THIRD-PARTY-NOTICES, `npm run build:next` + `npm test`, verify `document.fonts.check('16px Inter')`, screenshots with SF Pro and with SF hidden (Inter).
2. **GUI font** (desktop-gui). Done so far: Inter TTFs + licence in `src/ForenSight.Gui/Assets/Fonts/`, Plex TTFs deleted, `UiFont.cs` (per-OS choice), `App.axaml(.cs)`, `Theme.axaml`, csproj, `tests/ForenSight.Tests/Gui/UiFontTests.cs`. Remaining: build, run GUI tests, grep leftover mono families, headless screenshot both families.
3. **Repeated hits → one fact** (analyzer-dev). Operator: a 50-page PDF with their email on every page must be ONE hit ("found on 50 pages"), not 50; don't show the same artifact again and again. Done so far: edits in `KeywordHashAnalyzerModule.cs`, `ContentExtraction.cs`, `ContentSanitizer.cs`, `docs/report-data-contract.md`, `field-labels.js`, `hits-gallery.js`, new `HitAggregationTests.cs`. Remaining: measure before/after on the 12 Nov sweep, finish aggregation (one fact per file+normalised value+kind with `occurrence_count`, pages, capped per-occurrence raw records; severity once; distinct-term lift), same-SHA-256-at-many-paths check, tests + ForensicIntegrity, real-host synthetic multi-page PDF run.
4. **Correlation drag feel** (report-frontend, NOT started beyond graph-calm/correlation-net edits). Operator: arrows smooth and colours fine, but graph is "static" — on drag, connected nodes should follow with smooth spring motion, chain more weakly, unconnected nodes barely move; on drop ease to rest and STOP in ~1–2 s, dropped node pinned, others keep new positions, no "keeps running" (main's old bug). Bounded reheat: alphaTarget ~0.15–0.3 during drag, 0 on drop, high velocity decay; reduced-motion → none.

Then: one full `dotnet test` (use `--blame-hang-timeout 5m`; 2 known timing flakes: `SqliteHardeningTests.Time_spent…`, `AppleBookmarkItemsBudgetTests.Shared_array…` — re-run alone), copy `src/report-template/dist-next/template.html` → `src/ForenSight.Core/Resources/template.html`, merge `ui/apple-redesign` → `main`, push.

## 4. Open items / decisions

- **Windows real-scan check of PDF previews**: needs the exFAT SSD plugged into the laptop (licence is bound to the medium). Laptop: `ssh "manisha malik@172.20.10.2"` on the operator's hotspot (key auth works; PowerShell; scp mangles the spaced user — stream with `ssh … 'type file' > local` or tar). Portable SDK at `D:\fs-ci\dotnet`, VS 18 BuildTools C++ installed.
- **Linux/arm64 pdf-render slots** not built (handoff §3.3 of HANDOFF-REPORT-NEXT).
- **Noise**: the sudo content scan still has hits in `/opt/homebrew` (69), `/Library/Frameworks` (63), `/Library/Java` (52), `/Library/Logs`, `/private/etc` — fold into the macOS noise pass.
- **Gallery**: hit facts have no timestamp, "Newest" sorts by date in file name. 687 of 868 image hits have no OCR region box (OCR region follow-up).
- **Story print**: collapsed chapters stay collapsed in print — ask the operator.
- **AOT warnings** IL3050/IL2026 in `MacExecutionUsageCollector.cs` JSON serialize — harmless today (CLI is not AOT) but move to source-gen if the CLI ever goes AOT.
- **Disk**: Mac Data volume at 85% after deleting 13 GB of `TestResults`. Operator declined deleting build outputs, old worktrees and `restored-anchors/` — **`restored-anchors/` (plaintext signing seed) and `/Volumes/exFAT/ForenSight-runs/ceremony-acquirers` still exist; remind the operator to delete them** (`rm -rf restored-anchors /Volumes/exFAT/ForenSight-runs/ceremony-acquirers`).
- Scratch for this round: `/Volumes/exFAT/ForenSight-runs/2026-11-13-round5/` (mockups, viewsA, screensB, corr2–3, gallery, r6, font, inter, segoe, scope, appusage, win-pdf-render).

## 5. Paste-ready briefs to relaunch

All: repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`, branch `ui/apple-redesign`, do NOT commit, one-line code comments, read CLAUDE.md + this file + `docs/HANDOFF-REPORT-NEXT.md` §1/§4/§5. Only one dotnet agent at a time (others wait on `pgrep -f "dotnet (build|test|publish)|vstest|testhost"`). `-p:NuGetAudit=false` on publish. Release publish needs the production anchors swap (copy `assets/release-anchors/*` into `src/ForenSight.Modules/Resources/`, publish, `git checkout src/ForenSight.Modules/Resources/`, then rebuild tests with `--no-incremental`). Screenshots: `swift tools/ui-next/shot.swift <html> "#/route" <dark|paper> <png> <width> <seconds> [js]`; reinject: `python3 tools/ui-next/reinject.py <data.html> src/report-template/dist-next/template.html <out>`; data: `/Volumes/exFAT/ForenSight-runs/2026-11-12-mac-sweep/2026-CF-1112/report-next.html`. LOOK at every screenshot before reporting.

- **report-frontend — font:** finish §3 item 1 exactly as listed. Rule in §1. Output `report-next-r10.html` in the 2026-CF-1112 folder.
- **desktop-gui — font:** finish §3 item 2. Per-OS choice at runtime; prove Inter loads on the Windows/Linux path via the test + a headless screenshot.
- **analyzer-dev — repeated hits:** finish §3 item 3; measure first; real-host run under `/Volumes/exFAT/ForenSight-runs/2026-11-13-round5/dedupe/`.
- **report-frontend — correlation drag feel:** §3 item 4 in `screens/correlation-net.js` / `graph-calm.js`; measure neighbours move, unconnected < few px, velocity ≈ 0 two seconds after drop and stable for two more; output `report-next-r10b.html`.
