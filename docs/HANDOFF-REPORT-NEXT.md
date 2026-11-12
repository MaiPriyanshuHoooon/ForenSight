# Handoff — report "next" redesign, round 3 (stopped 2026-11-12, operator asked for a fresh chat)

Branch `ui/apple-redesign`. The new report shell is `src/report-template/src/next/`. Build it with
`cd src/report-template && npm run build:next`, which writes `dist-next/template.html`. It is **not**
copied into `src/ForenSight.Core/Resources/template.html` yet. Do that only when the operator approves
the merge.

Commits this session:
- `12655e4`: parity batches 1 and 2, the table search box, and coloured borders removed.
- `b66d748`: round 3. Stretched cards, pagination, calm graphs, shell fixes, and hit previews written to `thumbs/`.
- The last commit, "round 3 WIP checkpoint", holds the unfinished severity, gallery and handoff work. Its state is in §3.

## 1. Standing operator rules (new this session; also in memory)

| Rule | Detail |
|---|---|
| **No coloured borders anywhere** | No `border`, inset `box-shadow` ring or `outline` coloured with `--sev-*` / `--tint-*` / an accent. Edges use `--hairline` / `--hairline-strong`, and state is shown by fill. Kept on purpose: keyboard `:focus-visible` rings, the outlined Critical-IOC pill (the spec requires the FDE/IOC split), and graph node/edge severity colour as data. Memory: `no-colored-borders.md`. |
| **Cards symmetric AND stretched** | This supersedes the old "never stretch" rule. Cards in a row are equal height, and every row, a lone last card included, fills the full width with no empty space on the right. Reference: `new/mac-ladder.html#/m/crossplatform.filecategory/Gaming%20Apps`. One shared flex-wrap rule (`flex:1 1 var(--min)`) is in `views/views.css`. The gallery tiles are the one exception and stay square. Memory: `balance-dont-stretch-cards.md`. |
| **Parity with main** | Every function of main's old report (`git show main:src/report-template/src/modules/...`) must exist and behave the same here. Only the presentation changes. |
| **Production quality, not mockups** | Every list scrolls, nothing clips, nothing overflows sideways, and every gap between stacked cards and toolbars is there. Check the screenshots yourself before reporting. |
| Table search box | Wanted (the operator reversed the "no search box" rule). There is still no filter bar and no chip row. |
| Sidebar order | Dashboard → Story → Machine → Activity → Network → Correlation, then **Critical hits / Malware detection / Filter search**, then Modules and Analyzers. |

## 2. Done and verified this session (on mac-ladder2 data, unless noted)

- **Parity batch 1 + 2** (`12655e4`):
  - Filter Search searches 47,444 records, as main does, and returns the same hit counts with the 500 cap.
  - Correlation has its date range filter and the UTC toggle. Print shows all 49 findings and all 3,874 critical hits.
  - The Dashboard shows 49 findings.
  - Default sort uses main's `RECENCY_FIELD_ORDER`.
  - Noise rows are hidden with a "Show N" toggle: 2,134 / 4,999 rows, matching main.
  - The footprint log shows all 1,099 entries.
  - Per-view CSV uses field keys plus the noise columns.
  - The column filter trims text, and the date range sits inside the date column's popover.
- **Table search box:** on every table's tools line. It is debounced, combines with the column filters, shows "N of M", and both export and the "This page only" print respect it.
- **Round 3 views** (`b66d748`):
  - Stretched, symmetric cards on all 67 mac sub-artifact routes. A probe found 0 JS errors and no overflow.
  - 250-row pagination, as in main.
  - The "click a row" line is removed, along with the grey fills.
  - The drawer widens automatically up to 1100px and never scrolls sideways.
  - The Document extraction and PII panes scroll again (fixed with `.av-split` clamp height).
  - The PII in-card kind chips can be clicked.
  - There is a gap between the tools line and the table.
- **File Types app sub-artifacts:** 1–2 records use the spec sheet, more use app cards that show every field. A probe confirmed no field is lost on 9 of 10; Stalkerware has no data.
- **Other sub-artifacts:**
  - Recoverability Disclosure shows one card per field.
  - Privacy Grant Risk uses a permission matrix (app × service, cells coloured by risk with H/M/L).
  - Column popovers close on a second click.
- **Shell:**
  - Export and every other `menu()` toggle closed on a second click, on Esc, or on an outside click.
  - The sidebar order matches §1.
  - Scroll no longer jumps. It is guarded in three layers: router same-route restore, a `.page` click guard in `shell/shell.js`, and an `inPlace()` helper. The jump never reproduced in WebKit, so ask the operator to confirm it in their browser.
  - Filter search is warmed in idle time from `main.js` and cached. It opens in ~15ms, and only a very early open shows the placeholder once.
  - Critical hits has gaps between groups, and each row shows "what · matched value · where".
  - The Activity timeline sits in a 560px scroll box. Programs sits in a 520px box with a Most / Rarely seen switch.
  - Story gaps of 7 days or more show as "N weeks / months / X.Y years with nothing recorded". The "quiet days" wording is gone.
  - The verdict gauge is spaced from the word, and its right edge lines up with "How this was decided" (within 1px).
- **Graphs:**
  - A new shared `screens/graph-calm.js` lays out invisibly, then freezes. A click moves nothing, a drag moves only that node, and it stays where dropped. Repaints happen only on events, and "Re-layout" is a button.
  - Measured displacement of the other nodes after a drag was 0.0 on network (44 nodes), correlation (27) and the iPhone call network (182).
  - The network map was rewritten in `machine-net.js`: flowing curved edges, a fit that covers every pill's full width, and full zoom / reset / expand / filters / search.
  - Correlation has Findings | Chains, and inside Chains a Graph | Flow strip switch (`correlation-flow-view.js`, main's `renderFlow`).
  - Edge animation is off in print and under reduced motion.
- **Hit previews backend** (`b66d748`, extends Gateway #16):
  - Every Medium+ hit inside an image gets a preview: 640px, JPEG q75 or PNG, unchanged quality.
  - ALL previews go to `<output>/thumbs/<sha256(path)[:20]>.jpg|png` with no cap. report.html inlines the 500 most severe (`ReportBudget.InlineThumbnails`), and facts.json and case.sqlite carry only `ThumbnailFile`.
  - The previews are covered by SHA256SUMS.
  - Adds about +3 s on the big sweep.
  - Tests passed 348/348 (filtered plus ForensicIntegrity).
  - The data contract is in `docs/report-data-contract.md`.
- **Operator decisions recorded:**
  - PDF render uses **Option A**: our own NativeAOT pdfium helper.
  - **Full-size thumbnails inline** (about +49 MB of report.html on the big sweep, accepted).
  - The hits gallery shows real thumbnails plus a highlight, with snippet cards for text, in Live AND Lab.

## 3. NOT done — next session, in this order

### 3.1 Confidence-based hit severity (analyzer-dev; code written, NOT verified)
- The operator wants severity to follow how SURE we are (the validation checks passed) × the inherent sensitivity: secrets > financial > national ID > contact > technical.
- Written so far (all in the WIP commit):
  - `docs/HIT-SEVERITY-RULES.md` (full rule table)
  - `src/ForenSight.Modules/analyzers/HitRater.cs`
  - edits to `PiiEngine.cs`, `PiiTiering.cs`, `KeywordHashAnalyzerModule.cs`, `AnalysisPostPass.cs`
  - tests `HitSeverityRulesTests.cs` and `HitSeverityReplayTests.cs`, plus updated Pii and KeywordHash tests
  - `CLAUDE.md`, `FEATURE-MATRIX.md`
- **Stopped at "final replays and the full suite".** Still to do:
  1. Build, then run the filtered tests (`Pii|KeywordHash|PhonePlain|TriageVerdict|Correlation|HitSeverity`).
  2. Run the replay (`HitSeverityReplayTests`, env `FS_HITRATE_FACTS` / `FS_HITRATE_OUT` / `FS_HITRATE_OS`) on the 2026-11-05 mac sweep facts.json and on the Windows VM sweep. Record the severity distribution before and after, and the verdict, in §7 of the rules doc.
  3. Calibration must hold: Windows VM = SEIZE, real laptop = LOW. Also check that correlation `HighPlus` tier inflation is acceptable.
  4. Run the full `dotnet test`. Known flaky tests: LevelDbFuzz PoC4, LightThemeTests.
  5. Review the rule table with the operator. In particular: Contact is capped at Medium, and Critical stays reserved for FDE/IOC, so no PII hit is ever Critical.

### 3.2 Hits gallery front-end (report-frontend; started)
- `views/archetypes/hits-gallery.js` (72 lines) exists, along with edits to `content.js`, `drawer.js`, `critical.js`, `page.js`, `views.css` and `archetypes.css`. None of it is verified. Test files are in `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/round3-views/gallery/` (`g.html` plus shots).
- Spec:
  - **Tiles.** Every Medium/High/Critical hit is a tile. Image hits show the thumbnail: `ThumbnailBase64` + `ThumbnailMime` inline, or else `./${ThumbnailFile}`, only if the value starts with `thumbs/`, with an onerror fallback to a snippet card. Other hits show a snippet card built from `contextSnippet` + `snippetMatchStart` / `snippetMatchLength`, with the match highlighted.
  - **Highlight box.** When `matchRegion` is present, draw a box scaled to `ThumbnailSourceWidth` / `Height`. Use a translucent fill, not a coloured border.
  - **On each tile:** severity pill, kind, matched value and file name.
  - **Controls:** filters by severity and kind, the table search, and paging or "Show more" with `loading=lazy`. Clicking a tile opens the drawer.
  - **Where it appears:** reachable from Critical hits and as a view toggle on each hit sub-artifact (PII Hit, Keyword Hits, …).
  - **Hidden fields.** Keep `Thumbnail*`, `snippetMatch*` and `matchRegion` out of the drawer's "All fields" list and out of the table columns, but keep them in exports.
- Test with FAKE previews in a copy of a reinjected report: generated JPEGs, never real case images. Cover the base64 / file-only / missing-file cases.

### 3.3 PDF page render helper (core-backend; BUILT 2026-11-12, macOS SIGNED 2026-11-12 `b09e99a`)

**Status 2026-11-12:** the ceremony signed the two macOS slots. Production was verified with a Release osx-arm64 build, the USB licence and a synthetic PDF: `cleared to exec` for both files and "PDF page previews: 4 of 4". **Still open:**
- **All 6 shipped RIDs.** The helper still knows only 4 slots. Add `windows-arm64` and `linux-arm64` to `LicenseService.AcquirerBinaryNames`, `build-sidecar.sh` and the slot lookup.
- **Builds on the ARM VMs.** Both VMs are ARM, so NativeAOT x64 can't build there. Decide: drop AOT for the helper (it then builds every RID on the Mac), or build x64 on the Windows laptop with VS C++ tools and cross-compile linux-x64.
- **A second ceremony** for those 4 slots.

- **Built** as designed, recorded in `docs/gateways/critical-hits-thumbnails.md` §A.1.1:
  - `tools/pdf-render/` holds the NativeAOT helper plus `build-sidecar.sh`. pdfium is `bblanchon/pdfium-binaries` `chromium/8125`, pinned per archive by SHA-256.
  - `PdfPageRender.cs` (Modules) is the render path. `PdfPageRenderDelegate` (Core) is the seam, wired in the CLI and the GUI.
  - The tests are `PdfPageRenderTests` and `PdfPageRenderIntegrityTests`.
- **What ships today.** The embedded manifest pins no `pdf-render/…` digest. Every PDF hit therefore keeps the snippet card, and the footprint says "PDF render helper not in signed manifest: N PDF hits shown as snippets". There is no bypass.
- **Measured** on the 2026-11-05 sweep's 399 PDF hits, with a dev-signed manifest through the test seam:
  - +10.6–12.0 s, which is ~0.35% of that 51.5-minute sweep;
  - 383 of 399 hits previewed, 367 with a box.
- **Operator ceremony.** Full text is in gateway §A.1.2; run it in your own terminal:
  1. `tools/pdf-render/build-sidecar.sh sidecar <rid>` for osx-arm64 and osx-x64 on the Mac, linux-x64 on the VM, and win-x64 in Git Bash on Windows.
  2. Stage `sidecar/acquirers/*` plus `sidecar/pdf-render/` in one folder `$S`.
  3. Run `./run-ceremony.sh --restore`.
  4. Run `license resign-acquirers --provisioning restored-anchors/production-release-provisioning.json --acquirers-dir $S --out-dir assets/release-anchors`. It must print 12 names.
  5. Run the same command with `--provisioning tests/ForenSight.Tests/Resources/dev-release-provisioning.json --out-dir src/ForenSight.Modules/Resources`. Then `cmp` the two manifests: they must be identical.
  6. In `Directory.Build.targets`, update the manifest `DevSha256` = `ReleaseSha256` (the new manifest hash) and the `.sig` `DevSha256` (dev sig) and `ReleaseSha256` (production sig). The other three anchors are unchanged.
  7. Run the ReleaseAnchorGuard, Licensing, RamAcquisition and PdfPageRender tests, then commit.
  8. Run `--install-anchors`, a Release publish and a real PDF-hit scan. The footprint must show "cleared to exec" and "PDF page previews: N of N". Then `git checkout src/ForenSight.Modules/Resources/`.
  9. `rm -rf restored-anchors $S`.
- **Still open.** The Linux and Windows helpers are not yet built or run on their own OS; only the archive pins were verified. The release-packaging doc and the notices are updated (§2–§9 of `docs/manual/14-release-packaging.md`, `THIRD-PARTY-NOTICES.md` §5.7).
- **Matched-region boxes for OCR images** are a separate follow-up. Tesseract word boxes are parsed and then thrown away today, so carrying them means changing content extraction and the analyzer.

### 3.4 Smaller open items
- **Programs "Most seen".** It is now pure count. Ask the operator whether to keep the old risk-first order (findings → unsigned → user folder) with count only as a tiebreak.
- **Unchecked by eye:** Search, Network, Machine and Correlation at 1100px and in paper for card gaps. The Windows, Linux and iPhone reports have not been swept by probe with the round-3 changes.
- **Never seen:** a SEIZE render (no dataset scores SEIZE), print to real paper/PDF, real-mouse column resize, and the drawer "Cited by" list.
- **PII "In context" chips** still need `prettyEnum` labels.

### 3.5 Then
1. Build ONE fresh Mac report for the operator to compare with `old/mac-lab.html`. Ask first: a fresh elevated sweep (needed for the new severities, the hit previews and `thumbs/`), or a reinject of `new/mac-ladder2.html`, which predates both. Per memory, it is one final sweep, not one per step.
2. Run the full `dotnet test`, then commit and push. The author is Priyanshu only, with no co-author line.
3. On merge approval, copy `dist-next/template.html` to `src/ForenSight.Core/Resources/template.html`.

## 4. Tools
- `python3 tools/ui-next/reinject.py <data.html> <template> <out>` puts a report's data into a new template.
- `swift tools/ui-next/shot.swift <html> "#/route" <theme> <png> <width> <wait> [js]` takes a screenshot.
  - The theme defaults to dark; light is `paper`.
  - The hidden window does NOT advance CSS transitions, so a segmented-control highlight can look stale in a shot.
- `swift tools/ui-next/probe.swift <html> "<js expr>" "#/route"` returns a JS value plus console errors. `parity-fix/probe2.swift` awaits async expressions.
- Scratch lives under `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/`:
  - `round3-views/`, `round3-shell/`, `round3-graphs/`
  - `parity-fix*/`
  - `new/mac-latest.html` and `new/mac-ladder2.html` (newest data)
  - `old/mac-lab.html` (main)

  Never put scratch on the Mac disk.
- The hit-preview bench harness is in `/Volumes/exFAT/ForenSight-runs/hit-previews/bench`.

## 5. Agent history this session (all stopped; agents die with the chat, so relaunch from the briefs in §6)

| # | Agent (type) | Task | Outcome |
|---|---|---|---|
| 1 | report-frontend | Parity batch 1 (search, correlation, print, dashboard count) | ✅ Done. Only edit was `shell/print.js` (removed the stamp on the complete record). |
| 2 | report-frontend | Parity batch 2 plus the table search box | ✅ Done, committed `12655e4` |
| 3 | report-frontend ("views") | Round 3 tables, cards, sub-modules (11 items), then the app-cards redo, then the hits gallery | ✅ Items and app cards done (`b66d748`). ⏸ **Gallery stopped mid-build** (§3.2). |
| 4 | report-frontend ("shell") | Round 3 shell and screens (9 items) | ✅ Done (`b66d748`) |
| 5 | report-frontend ("graphs") | Network flowy, correlation graph and flow strip, calm graphs, phone graph, clipping fix | ✅ Done (`b66d748`) |
| 6 | analyzer-dev | Confidence-based hit severity | ⏸ **Stopped before the replay and full suite** (§3.1) |
| 7 | core-backend | Hit previews to `thumbs/`, inline 500 | ✅ Done (`b66d748`). PDF helper built, unsigned; operator ceremony pending (§3.3). |

Lessons from these runs:
- The agents verify by probe numbers. Still open the key screenshots yourself: that is how the Gaming Apps regression (a thin app strip that dropped fields) and the network-map clipping were caught.
- Give parallel agents disjoint file ownership.
- The dotnet test agents can leave a `testhost` running after they're stopped. Run `pgrep -fl testhost` and kill only those PIDs.

## 6. Paste-ready briefs to relaunch

**Severity verify (`analyzer-dev`):**
> Repo ForenSight, branch ui/apple-redesign, do NOT commit. Read CLAUDE.md, `docs/HIT-SEVERITY-RULES.md`, `docs/HANDOFF-REPORT-NEXT.md` §3.1, `HitRater.cs` and the memory note `laptop-intelligence-layer.md`. The rule implementation is written but unverified. Steps:
> 1. Build, then run the filtered tests (Pii|KeywordHash|PhonePlain|TriageVerdict|Correlation|HitSeverity).
> 2. Run the replay harness on the 2026-11-05 mac sweep facts.json and the Windows VM sweep under `/Volumes/exFAT/ForenSight-runs/`. Record the severity distribution before and after, the verdict, and the correlation tier changes in rules §7.
> 3. Calibration must hold: VM = SEIZE, laptop = LOW.
> 4. Run the full `dotnet test` once.
> 5. Fix what fails. Report the numbers, plus anything in the rule table the operator should decide (e.g. the Contact cap at Medium).

**Hits gallery (`report-frontend`):**
> Repo ForenSight, branch ui/apple-redesign, do NOT commit. Read `docs/HANDOFF-REPORT-NEXT.md` §1 (rules), §3.2 (spec) and §4 (tools), plus `docs/report-data-contract.md` (hit-preview fields). Finish `views/archetypes/hits-gallery.js` and the related edits in `content.js`, `drawer.js`, `critical.js`, `page.js` and the CSS. Test with fake previews in a copy of a reinjected report on exFAT. Look at screenshots at 1440 and 1100 in dark and paper; there must be 0 JS errors. Scratch goes in `round3-views/gallery/`. Report per item.

**PDF render helper (`core-backend`):**
> Repo ForenSight, branch ui/apple-redesign, do NOT commit. Read CLAUDE.md, `docs/gateways/critical-hits-thumbnails.md` (Amendment 2026-11-12, §A.1), `docs/HANDOFF-REPORT-NEXT.md` §3.3, `ThumbnailStage.cs`, `src/ForenSight.Modules/licensing/AcquirerManifest.cs`, and the memory note `third-party-licensing.md`. Build Option A exactly as §3.3 describes:
> - Build now, sign later, with no verify bypass. Unsigned means a snippet fallback plus a footprint disclosure.
> - The pdfium download is approved, pinned by tag and SHA-256.
> - Write the operator's ceremony steps into the docs.
>
> Tests use synthetic PDFs and a test-signed manifest through the existing test seams, and include ForensicIntegrity with the no-socket test. Measure the time added on the 2026-11-05 sweep's PDF hits. One-line comments. Scratch goes on exFAT.

**Final re-audit (general-purpose, read-only, after the three above):**
> Re-run the parity audit (`/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/parity/PARITY.md` method) on a FRESH build, covering every screen and archetype on the mac, windows-vm, linux and iphone data, plus every rule in `docs/HANDOFF-REPORT-NEXT.md` §1: no coloured borders, stretched cards, no clipping or overflow, and scroll containers that scroll. Write `PARITY-3.md`, worst first.
