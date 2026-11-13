# Handoff — report "next" redesign, round 4 (updated 2026-11-12 after the fresh Mac sweep)

> **Newer: round 5 (2026-11-13) is in `docs/HANDOFF-ROUND5.md` — read that first.**

Branch `ui/apple-redesign`, everything pushed, the working tree is clean apart from the operator's untracked `docs/HANDOFF-RELEASE.md`. The new report shell is `src/report-template/src/next/`. Build it with `cd src/report-template && npm run build:next`, which writes `dist-next/template.html`. It is **not** copied into `src/ForenSight.Core/Resources/template.html` yet. Do that only when the operator approves the merge.

Commits, oldest first:
- `12655e4`, `b66d748`, `c5bcb44`: round 3 (see §2).
- `b8953ec`: hits gallery front-end, done and verified.
- `e6ab874`: hit severity replay results, recorded in `docs/HIT-SEVERITY-RULES.md` §7.
- `7d6036b`: PDF render helper (pdfium, NativeAOT) with the snippet fallback.
- `b09e99a`: **the ceremony**, which signed the macOS pdf-render slots into the production and dev acquirer manifests and updated the pins.
- `95e4c11`, `e380d00`: handoff notes.
- (this commit): Programs risk-first order, fresh Mac sweep results, this update.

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

## 3. Status and what is next

### 3.1 Confidence-based hit severity: VERIFIED, operator ACCEPTED all 5 decisions (2026-11-12)
- **Tests.** The full suite passed 6661/6661 with 2 skipped. Run 1 hit a timing flake (`ContentExtractionHardeningTests` deadline) and run 2 hung on an unknown test, so use `--blame-hang-timeout`.
- **Verdicts are unchanged.** The real numbers are in rules §7. Datasets: `reports/p2-sweep/VM-run2` and `LAPTOP` in the repo.
  - Windows VM: SEIZE 77
  - laptop: LOW 0
  - Linux VM: SEIZE 62
  - 2026-11-05 mac sweep: SEIZE 48 (it holds the seeded corpus)
- **Operator decisions: all 5 accepted as written** (2026-11-12). Still do the live spot-check in item 4.
  1. Contact (email/phone) is capped at Medium.
  2. No PII hit is ever Critical.
  3. Confirmed Aadhaar/PAN may reach High.
  4. Financial hits need a label word nearby to reach High. Windows VM Bitcoin went from 4 High to 0 High, which needs a live spot-check.
  5. 3+ distinct keyword terms in one user file lift each hit a tier. Keyword High went 0→202 on the mac sweep and 0→46 on the VM.
- Mac PII is now ~92% Low, so the hits gallery shows far fewer tiles. That is intended.

### 3.2 Hits gallery: DONE (`b8953ec`)
- **Spec.** Every item in the old §3.2 spec is built.
- **Verification.** Screenshots in `round3-views/gallery/r2-*.png` were checked by eye: region box aligned, no coloured border, snippet whole-line clamp, portrait centring, drawer painted.
- **Toggle coverage.** PII, Keyword and Regex Hit toggles were probed. Crypto Address Watchlist Hit and Hash Match were not.

### 3.3 PDF page render helper: macOS SIGNED and VERIFIED in production; Windows/Linux NOT built
- **Production check.** It was verified with a Release osx-arm64 build, the USB licence (`/Volumes/exFAT/ForenSight/license.forensight`) and a synthetic PDF. The footprint showed `cleared to exec` for both files and "PDF page previews: 4 of 4". The rendered page in `thumbs/` was correct. Output is in `/Volumes/exFAT/ForenSight-runs/pdf-render/ceremony-out/`, and `report-next.html` there shows it in the gallery.
- **Signed digests:**
  - macos-arm64: helper `3d9dbbff…`, dylib `a45c4464…`
  - macos-x64: helper `e624bbfe…`, dylib `a9f428a1…`
- **Where it lives.** The signed slots are in the repo's gitignored `sidecar/pdf-render/` and were copied to the USB at `/Volumes/exFAT/ForenSight/sidecar/pdf-render/`, where the hashes were checked. The USB's existing binaries (v0.9.x, Nov 6) predate this code, so the helper takes effect from the next release.
- **`build-sidecar.sh`.** It now passes `-p:NuGetAudit=false`, because the vulnerability fetch hung offline for about 10 minutes per publish.
- **Test changed.** `An_unsigned_helper…` is now `A_helper_not_matching_the_embedded_manifest…`, because the embedded manifest now pins the macOS slots.
- **NEXT. The operator wants all 6 RIDs: win/linux/osx × x64/arm64.**
  1. Add `windows-arm64` and `linux-arm64` slots in three places: `LicenseService.AcquirerBinaryNames`, `build-sidecar.sh` (bblanchon has `win-arm64` and `linux-arm64` assets; pin their SHA-256) and the slot lookup in `PdfPageRender.cs`/`OcrSidecarRunner.PlatformSidecarDirectories`.
  2. Decide how to build them. **Both VMs are ARM**: `/Volumes/APFS/Windows 11 64-bit Arm.vmwarevm` and `Ubuntu 64-bit Arm 26.04.vmwarevm`. Both were powered off this session. NativeAOT cannot cross OS, so pick one:
     - **(a)** Drop `PublishAot` for the helper: self-contained single-file, every RID built on the Mac, about 70 MB per slot, slower spawn (measure it).
     - **(b)** Keep AOT. The arm64 slots build on the VMs, which need the .NET 8 SDK plus clang (Linux) or VS C++ tools (Windows). win-x64 builds on the Windows x64 laptop with VS C++ build tools. linux-x64 needs a cross-compile on the ARM VM.
     The operator interrupted before choosing. **Ask again**, and recommend (a) unless the spawn cost is bad.
  3. Run each slot on its own OS (Real-Host Verification Gate).
  4. Run a **second ceremony**, with the steps in gateway §A.1.2:
     - Operator: `! ./run-ceremony.sh --restore` (passphrase).
     - Agent: resign the prod and dev manifests, `cmp`, update the pins, run the tests, commit, then `--install-anchors` plus a Release publish plus a real PDF scan, then `git checkout src/ForenSight.Modules/Resources/` and `rm -rf restored-anchors`.
     - Copy the new slots to the USB sidecar.
- **Cleanup done.** The operator deleted `/Volumes/exFAT/ceremony-acquirers` and `pub-check`.
- **Real-sweep proof.** The 2026-11-12 Mac sweep (§3.5) showed `cleared to exec` for both macos-arm64 files and "PDF page previews: 197 of 230" (62.1 s). The other 33 fell back to snippets: 26 over the per-file time budget, 6 with no text layer, 1 file gone.
- **Not verified:**
  - the full `dotnet test` after `7d6036b`/`b09e99a` (only the filtered suites were run: 73/73 + 113/113 + ForensicIntegrity 245/245)
  - the NU1903 advisory on ILCompiler 8.0.29
  - osx-x64 never run (no Intel Mac)
- **OCR region boxes** remain a separate follow-up.

### 3.4 Smaller open items (unchanged)
- **Programs "Most seen": DONE.** Operator agreed. Order is risk first (finding High+ → finding → unsigned → user folder → rest), count as tiebreak, in `screens/parts/programs.js`. If the operator meant pure count, move `rankOf` back after the count terms.
- **Unchecked by eye:** Search, Network, Machine and Correlation at 1100px and in paper. The Windows, Linux and iPhone reports have not been probed with the round-3/4 changes.
- **Never seen:** a SEIZE render, print to real paper, real-mouse column resize, and the drawer "Cited by" list.
- **PII "In context" chips** need `prettyEnum` labels.

### 3.5 Real Mac report: FRESH SWEEP DONE (2026-11-12)
- **Output.** `/Volumes/exFAT/ForenSight-runs/2026-11-12-mac-sweep/2026-CF-1112/`. The new UI is `report-next.html` in that folder, beside `thumbs/` so previews load. The old UI is `report.html`.
  - Run with `sudo` in Terminal.app, not with `!`: the `!` prompt cannot take a sudo password, so the command silently never ran the first time.
- **Numbers.**
  - 63m 53s, 14 modules.
  - 1,034,223 facts; 821,210 noise removed; 45,765 in the report.
  - Verdict REVIEW 40: 1 critical item (FileVault), 11 findings.
  - 538 critical hits (1 Critical, 537 High); 399 files in `thumbs/`.
- **Probe.** 0 JS errors and no overflow. The sidebar shows friendly module names and the real scan time, so the raw-id / "0s" problem in `new/mac-2026-11-12.html` was the old data, not the template. No fallback needed.
- **Checked by eye:** dashboard and Critical hits (dark, 1440). **Not yet checked:** gallery, drawer, Programs on this data.
- **NEW OPEN ITEM: the sweep scanned our own old outputs.** `--target /` walked `/Volumes/exFAT/ForenSight-runs/...`, which holds earlier reports and screenshots. Those raised High "API key" hits, labelled `user document`. Two questions to settle:
  1. Should content extraction skip earlier ForenSight output folders (`facts.json` + `footprint.json` + `SHA256SUMS.txt` side by side)?
  2. Should a path on an external volume be called a "user document" at all? `/Volumes/*` is not a home folder.
  This is a filtering change to an approved module, so no gateway is needed, but check `docs/MODULE-INTELLIGENCE-PASS.md` first.

### 3.6 Then
1. Run the full `dotnet test` once, then commit and push. The author is Priyanshu only, with no co-author line.
2. Run one review + audit over the whole branch diff when merging to main. This is a design branch, so it is not reviewed before then. The PDF helper and severity code touch licensing and process spawn, so give them full security-auditor attention.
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

## 5. Agent history (all stopped; relaunch from §6)

| # | Agent | Task | Outcome |
|---|---|---|---|
| 1-7 | (round 3) | parity, views, shell, graphs, severity, previews | See git history `12655e4`..`c5bcb44` |
| 8 | analyzer-dev | Severity verify + replay + full suite | ✅ `e6ab874` |
| 9 | report-frontend | Hits gallery finish, then round 2 (clamp, centring, region check, toggles) | ✅ `b8953ec` |
| 10 | core-backend | PDF render helper (Option A) | ✅ `7d6036b`. Ceremony done by main session, `b09e99a` |

Lessons:
- **Open the screenshots yourself.** The gallery round 1 shots hid clipped snippet text and an unpainted drawer.
- **Disable transitions in shots.** The hidden WebKit window doesn't advance them: inject `*{transition:none!important;animation:none!important}` and `.vw-sheet{opacity:1;transform:none}`.
- **Never run two dotnet agents at once** in this repo (`obj/` collisions). npm and dotnet in parallel is fine.
- **Pass `-p:NuGetAudit=false`** to any `dotnet publish` here. Without it, it can hang for about 10 minutes on the advisory fetch.
- **The rm safety check** blocks `rm -rf /Volumes/exFAT/<top-level>`. Put scratch one level deeper, under `ForenSight-runs/`.

## 6. Paste-ready briefs

**Six-RID PDF helper (`core-backend`, after the operator picks build option a or b):**
> Repo ForenSight, branch ui/apple-redesign, do NOT commit. Read CLAUDE.md, `docs/HANDOFF-REPORT-NEXT.md` §3.3, gateway `docs/gateways/critical-hits-thumbnails.md` §A.1.1–§A.1.2, `tools/pdf-render/*`, `src/ForenSight.Modules/common/PdfPageRender.cs`, `LicenseService.AcquirerBinaryNames`, and `OcrSidecarRunner.PlatformSidecarDirectories`.
> 1. Add the `windows-arm64` and `linux-arm64` slots (bblanchon `chromium/8125` assets; pin their SHA-256 after downloading and checking the licence).
> 2. Apply the operator's chosen build option <a|b>. The macOS slots are already signed (`b09e99a`): do NOT rebuild or replace them unless option (a) requires it, and say so if it does.
> 3. Produce all slots into `sidecar/pdf-render/`. Tests use synthetic PDFs and the dev-signed seam, plus ForensicIntegrity. Use `-p:NuGetAudit=false`.
> 4. Report the digests per slot and what still needs running on each real OS. Do not run the ceremony; the operator does that with the main session.

**Final re-audit (general-purpose, read-only, after a fresh sweep):**
> Re-run the parity audit (`/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/parity/PARITY.md` method) on a FRESH build. Cover every screen and archetype on the mac, windows-vm, linux and iphone data, including the hits gallery, plus every rule in `docs/HANDOFF-REPORT-NEXT.md` §1: no coloured borders, stretched cards, no clipping or overflow, scroll containers that scroll. Write `PARITY-3.md`, worst first.
