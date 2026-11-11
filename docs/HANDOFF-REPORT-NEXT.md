# Handoff — report "next" redesign, round 2 (stopped 2026-11-12 ~00:30 IST)

Branch `ui/apple-redesign`. Read this file first, then `docs/HANDOFF-APPLE-REDESIGN-REPORT.md` §2 for the
standing design rules: never stretch cards, don't invent data, SEIZE red in every theme, system font.
The new report shell is `src/report-template/src/next/`, built with `npm run build:next` into
`dist-next/template.html`. It is **not** copied into `src/ForenSight.Core/Resources/template.html`
yet. Do that only when the operator approves the merge.

Commits:
- `32149a1` holds the round 1 redesign and the PII evidence ladder.
- Round 2 (everything below) is committed as a **WIP checkpoint**. The commit right after `32149a1` is "Report next: round 2 WIP".

## 1. Operator decisions this round (2026-11-11/12)

| Decision | What the operator wants |
|---|---|
| Top-level tabs | **Dashboard → Story → Machine summary → Activity → Network → Correlation**. Each tab answers one question, so the report reads as a story. Phone reports keep Dashboard / Device summary / Correlation. |
| Sidebar | The per-module list comes before Critical hits / Malware / Filter search. There is no "All modules" tab. Clicking a module only expands its sub-artifacts and never navigates. |
| Verdict hero | A gauge of the score sits inline beside the SEIZE/REVIEW/LOW word. |
| Dashboard | Keep the "What the tool did" card (the footprint timeline). Show "N collected · M noise removed · K in this report". |
| Story | The Windows-VM look is the one design. When fewer than 6 findings have dates, add dated acts. "Where files went" is a list, not a sankey. |
| Activity calendar | Built around investigator questions: finding rings, busy and late-night markers, jump chips, an hour×weekday map, and a day panel. |
| Tables | No separate filter bar. Per-column filters only. CSV/JSON go in a Download menu on the title line. Columns resize. Height fits the rows. |
| Time zone | Exactly one switch, in the top toolbar. |
| Export | A real menu: three print modes, all facts as CSV/JSON, the current view's rows as CSV/JSON, and copy link. |
| Catalogue | All 18 archetypes are built (Conversation and People were the "phone catalogues"). |
| PII | Emails and phones **in a user's own file → Medium**; elsewhere they stay Low. |
| **Logic parity** | **"Everything must work according to main's logic, in every functionality."** The redesign changes presentation only. |

## 2. Done this round (all verified by the agents on real reports, unless noted)

- **Sidebar, toolbar, tables** (`shell/sidebar.js`, `toolbar.js`, `viewexport.js` (new), `views/table.js`, `views.css`, `page.js`, `router.js`).
  - Filter search: first paint went from 2.2s to 0.25s by indexing in the background. This restores main's deferral, which was lost in the port.
  - **Column drag and double-click resize have never been exercised in a real browser.**
- **Dashboard, Story, Critical hits, calendar** (`dash/verdict.js`, `flow.js`, `charts.js`, `screens/dashboard.js`, `story.js`, `critical.js`, `evidence.css`, `top.css`, `shell/kit.js`).
  - **A SEIZE render has never been seen.** No dataset scores SEIZE.
  - The calendar has not been checked at 1100px.
- **Restructure** (`screens/machine.js`, `activity.js`, `network.js` (new), `screens/parts/programs.js` (new), `machine-net.js`).
  - Counts matched before and after on mac, windows and linux: programs 155/262/21, sockets 83/32/19, documents 29/5/3, USB 9.
  - `#/machine/programs` redirects to `#/activity/programs`; `#/machine/network` redirects to `#/network`.
- **7 new archetypes** (`views/archetypes/{shared,conversation,people,execution-ledger,content,event-timeline,app-shelf,evidence-chain}.js`, plus `registry.js` and `archetypes.css`). Zero JS errors on 69 real routes.
  - The Gallery image path is unproven, because no dataset carries thumbnails outside PII hits.
  - The Evidence-chain "next step" match is unproven on real data.
- **Visual fix pass** from QA (`/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/qa-audit/FINDINGS.md`), totals over mac + windows + linux:
  - Truncated headers: 392 → 1.
  - "1 records": 32 → 0.
  - False scroll hints: 67 → 0.
  - Misaligned number headers: 160 → 0.
  - Columns that are ≥95% empty are dropped from the grid with a note. They stay in the drawer and in exports.
  - Spec sheets are used for exactly 1 record.
  - Integrity, Malware and phone device screens were also cleaned up.
  - I applied the spec-sheet CSS (`align-items:start`, `.ss-prose`, sticky journey rail).
- **Backend:** emails and phones in user files are now Medium (`PiiTiering.cs`, `PiiEvidenceLadderTests.cs`, FEATURE-MATRIX §4.8, the keyword-hash gateway note, and CLAUDE.md).
  - Filtered tests pass: 436/436 (Pii | KeywordHash | PhonePlain | TriageVerdict).
  - **The full suite was NOT completed.** Run it before merging.
  - Known load-flaky tests: LevelDbFuzz PoC4, LightThemeTests.
  - **Open question: does the change inflate correlation anchoring or the verdict score?** The verdict reads `checksumValid`, not Severity, but this needs a check on a real sweep.

## 3. NOT done — next session, in this order

### 3.1 Parity with main (the operator's top rule)
The audit is `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/parity/PARITY.md`. It has 26 rows, each citing main's file:line and next's file:line. Two fix agents were **stopped mid-work**.

**Batch 1 (partly landed, verify each):**

| Item | State | Where |
|---|---|---|
| Filter-search cap restored to 500 | ✅ | — |
| Verbatim whole-report export including the Triage Verdict | ✅ | `app.js:68` |
| "Cited by N records" and "Open in Filter Search" in the correlation sheet | ✅ | `correlation.js:91,122` |
| Filter-search record set and display-zone date matching (#7) | ? | — |
| Result cards showing the match (#8) | ? | — |
| Correlation date-range filter, UTC toggle on step times, viewer zone with no display zone (#12) | ? | — |
| Print modes, Cmd+P expand-all, print stamps; printing ALL correlation findings and critical hits (#1–#3) | ❌ | It stopped while editing `print.js` |
| Dashboard "48 vs 49 findings" | ? | — |

**Batch 2 (barely started, assume not done):**
- #4 Default sort: use main's ranked time fields (`modules/facts-table.js:127`, `:847-852`).
- #5 Noise rows hidden by default, with a "Show N" toggle (`facts-table.js:1007`). Expected counts: Files With No Findings 2,134; FSEvents 4,999.
- #10 Column text filter must trim (`google ` → 2,389). The date-range filter goes INSIDE the date column's popover. **Do not bring back a filter bar.**
- #1 "Complete record" print prints the full TABLE for every sub-artifact (`views/page.js:83`). "This page only" stamps the filters and rows in force.
- #3 Footprint log: the full log on screen and in print. Today it shows 400/1,117 entries and 220-character details while claiming "verbatim".
- #11 Phone integrity lists the collectors that ran (`integrity.js:111`).
- Record drawer "Cited by". Per-view CSV uses field keys and includes the noise columns, like main.
- Also:
  - Mac Browser Data "Extensions" overflows by 443px.
  - One truncated header on Recoverability Disclosure.
  - Windows Event Logs shows "Not run" twice.
  - The PII "In context" chips need `prettyEnum` (for the label only).

**After both batches:** re-run the parity audit on a FRESH build of every screen. The original audit used a stale `new/mac-lab.html`, so Dashboard, Story, Activity, Network and the new archetypes still need checking.

### 3.2 Then
1. Build ONE fresh Mac report and give it to the operator. They want one latest Mac report to compare against `old/mac-lab.html`.
   - Data: `new/mac-ladder2.html` is the latest sweep (`sweep-ladder2`, with content extraction).
   - **Re-sweep, or reinject?** The emails/phones → Medium change needs a re-run of the analyzers to show up. Reinjecting reuses the old severities. Ask the operator about a fresh elevated sweep, or say plainly that the report predates the email/phone change.
   - Delete the clutter of older `new/*.html` files only with the operator's OK.
2. Run the full `dotnet test`. Commit and push with Priyanshu as sole author and no co-author line.
3. On merge approval, copy `dist-next/template.html` to `src/ForenSight.Core/Resources/template.html`.

## 4. Tools
- `python3 tools/ui-next/reinject.py <data.html> <template> <out>`: put a report's data into a new template.
- `swift tools/ui-next/shot.swift <html> "#/route" <theme> <png> <width> <wait> [js]`. The theme is dark by default; light is `paper` (the word "light" silently renders dark).
- `swift tools/ui-next/probe.swift <html> "<js expr>" "#/route"`: JS value plus console errors.
- Scratch and reports live under `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/` (`old/`, `new/`, `qa-audit/`, `parity/`, `fixpass/`, `restructure/`, `agent-*`). Never put them on the Mac disk.

## 5. Paste-ready briefs to relaunch

**Parity batch 1 (`report-frontend`):**
> Repo ForenSight, branch ui/apple-redesign, do NOT commit. Operator rule: the new report (`src/report-template/src/next/`) must work exactly like main's logic (`src/report-template/src/modules/` + `src/main.js`; `git show main:<path>` is the authority) in every functionality. Presentation changes only. Read `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/parity/PARITY.md` and `docs/HANDOFF-REPORT-NEXT.md` §3.1. Finish the batch-1 items marked ? or ❌ there: search.js, correlation*.js, toolbar.js, viewexport.js, app.js, print.js, critical.js, dashboard.js, dash/*. Verify each one numerically against `old/mac-lab.html` with probe.swift, using a fresh reinject of the current template into `new/mac-lab.html`. Check print with print-media emulation and count the rendered rows. Scratch goes in `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/parity-fix/`. One-line comments. Report before → after numbers against main.

**Parity batch 2 (`report-frontend`, can run in parallel since it owns different files):**
> Same rules as batch 1. Own views/table.js, views.css, page.js, drawer.js, screens/integrity.js, module.js, modules.js, malware.js and archetypes/*.js (for the print fallback only). Fix the batch-2 list in `docs/HANDOFF-REPORT-NEXT.md` §3.1. Do NOT bring back a filter bar, search box or chip row; the operator removed them on purpose. Restore the date range inside the date column's filter. Scratch goes in `.../parity-fix2/`.

**Parity re-audit (general-purpose, read-only, after both):**
> Re-run the parity audit described in PARITY.md on a FRESH build of the current template, covering every screen: Dashboard, Story, Machine, Activity, Network, Correlation, Critical, Malware, Search, Integrity, all archetypes and print modes, on mac-lab, windows-vm and iphone. Write `PARITY-2.md` listing any remaining divergences, worst first.
