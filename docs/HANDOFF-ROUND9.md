# Handoff — round 9 (2026-11-18)

> **START HERE (new chat):** read CLAUDE.md, then this file. `main` is clean and pushed. Standing rules: HANDOFF-ROUND6 §1 and HANDOFF-ROUND5 §1. Keep this file updated after every piece of work.

Operator working rules confirmed this round (also in memory):
- Commit + push every feature and every fix as soon as it is green.
- Builders compile-check only. Run ONE full `dotnet test` + `npm test` per batch, then ONE review + ONE audit.

## 1. State at handoff

### On `main` (merged and pushed)

- **One hit per matched value** (`docs/PLAN-HIT-VALUE-AGGREGATION.md`, option B: value + kind + list + source module + source sub-artifact).
  - The report merges across sources by value, in the Gallery and the PII/Keyword/Regex tables ("Found In" column, "Each Source" list).
  - Fields: `alsoFoundAt` (uncapped), `recordCount`/`records`, `occurrences` (per place), `scoredAt` (Medium+ rescue), `alsoFoundSev` (per-path correlation severity), `userTextPath` (verdict doc-text check), and a `ThumbnailStrip` of up to 12 images per Medium+ hit.
- **App Intents relevance pass.**
  - Incoming donations (direction 2) are dropped, with per-app footprint counts.
  - Bursts are merged under 300 s.
  - A bad timestamp row is skipped and counted.
  - Schema fallback is disclosed.
  - Alarm intents map to `Scheduled`.
- **PDF text fix.**
  - `ContentExtraction.ExtractPdfAsync` uses `ContentOrderTextExtractor`, not `page.Text`.
  - Before, footers and sentence ends glued onto emails: `Kaksha1mallik…`, `tree.mallik…`, `tosakshi…`, `guitaryourday.comguitaryourday@…`.
  - Verified on the 5 real PDFs: 38+ fake values became 3 real ones.
  - Test: `Pdf_text_keeps_a_gap_between_a_footer_line_and_the_email_below_it`.
- **Gallery lightbox.**
  - ← / → and arrow buttons step **value to value**, landing on each value's cover photo. The counter counts values.
  - The right panel lists the same value's other photos.
  - A click anywhere closes, except on the controls. Esc also closes.
  - The card strip is a horizontal scroller, and each thumbnail opens that photo.
  - Double-click zoom was removed because it conflicted with click-to-close.
- `Resources/template.html` was rebuilt from `npm run build:next` (commit `1d2bb1f`), and the CLI was rebuilt.
- Last full suite: 6,931 / 0 / 2. Report: 274 / 0.

### Round-8 sweep (2026-CF-1119, `/Volumes/exFAT/ForenSight-runs/2026-11-18-round8/sweep/`)

- Facts: 98,643 → 78,142.
- Hits:
  - PII: 25,796 → 5,870.
  - Keyword: 236 → 20.
  - Regex: 200 → 84.
- App Intents: 6,526 → 672.
- Verdict unchanged: REVIEW, score 40, same reasons.
- Correlated Finding: 5 → 8.
- **This sweep predates the PDF fix**, so its Gallery still shows the glued emails.

### Design experiment — branch `design/constellation-ui` (NOT merged)

- Worktree: `../ForenSight-constellation`. Its `src/report-template/node_modules` is a symlink to the main checkout's.
- Commits:
  - `7c44bfa` Constellation v1.
  - `c88614c` Story / Device / Critical in an investigator layout. Search was reworked too and committed with `7c44bfa`.
  - `cbe2c41` Constellation v2.
- v2 copies the Dribbble/Fuselab "Control AI" look **for this view only**. The operator lifted the UI.md palette and the no-coloured-border rule for it.
  - Real modules are the hubs.
  - Group and correlation links connect them.
  - The row scroller is virtualised over all rows.
  - The fact panel is at-a-glance: a headline sentence, a risk banner, and key chips.
- Demo: `/Volumes/exFAT/ForenSight-runs/2026-11-18-constellation/report.html` (round-7 data).
- Reference frames from Dribbble, the Fuselab case study and LAB7 are in the old session's scratchpad, which is gone. Re-capture them if needed:
  - https://dribbble.com/shots/27388009
  - https://fuselabcreative.com/our-projects/control-ai/ (two mp4s in the page)
  - https://dribbble.com/lab7agency
- The branch is based on `cb7d0a1`, so it lacks later `main` work. Rebase or merge `main` before any further change.
- **v3 through fix round 4 (2026-11-18), latest `2b08199` on the branch, local only.** Rounds 1–4 restored v2's module zoom scene, glow and spheres; then moved to category-first semantic zoom, icon badges, a d3-force draggable graph (core included) with slow idle drift, a focus button, a Gemini-style aurora per theme (Blue and Horizon kept distinct), an in-screen theme picker, the perf fix (render loop idles, ~17.5 ms p95), state cached across views, and the Option A vertical calendar rail (years sized by days → click a year for its calendar → select a day, month or range). Story and the rail are anchored at first use (`screens/first-use.js`, the OS install date). `main`'s `story.js` has the same 2019 axis bug, so port `first-use.js` + `anchorCounts` once v3 is approved. The force engine `d3-force-3d` is transitive via force-graph; make it a direct dependency before merging. Demo: `/Volumes/exFAT/ForenSight-runs/2026-11-18-constellation/report-v3.html` (needs `thumbs/` beside it). **Operator verdict pending.** Adopting it needs a UI.md amendment.

## 2. Open items, in order (operator, 2026-11-18)

1. **Constellation design: act on the operator's feedback** (§1). Rebase or merge `main` into `design/constellation-ui` first. Get the operator's v2 notes at the start of the session.
2. **Spotlight hits ignore `reconstructed_path`.** Brief in §3b.
   - `KeywordHashAnalyzerModule.SourcePathFields` does not read that field, so a Spotlight hit is never rated as a user file.
   - It also never rescues its own row.
3. **Sweep:**
   - **Re-sweep** to confirm the PDF fix in a real report.
     - The operator runs `/Volumes/exFAT/ForenSight-runs/2026-11-18-round8/sweep/run.sh`, with the case number and output dir changed to round9.
     - Expect the Operating System / DBMS / Networking / Music Theory / Mini-Guide PDFs to give one email each in the Gallery.
     - Run it after item 2 lands, so one sweep covers both.
   - **Timing regression: 23m36s → 29m03s.** Brief in §3a. Not yet attributed: it could be host load, or the new `Track` / `coTerms` / uncapped places.
     - contentextraction and keywordhash span: 1,406 s → 1,732 s, on a document workload only 2% larger.
     - Analyzers phase: 38 s → 58 s.

4. **OCR O/0 email fold** (operator said yes, 2026-11-18). This is display-only and the brief is in §3c.
   - `mallikpriyanshu0O3@gmail.com` and `mallikpriyanshuO3@gmail.com` are OCR misreads of one address.
   - Fold O↔0 in the Gallery/merge key for OCR'd emails.
   - Evidence values stay verbatim.
5. **ContentIdentity back-fill.** Five places still hash or read file contents their own way, instead of through the shared once-per-scan SHA-256 (`ContentIdentity`, `docs/PLAN-CONTENT-IDENTITY.md`):
   - filecategory;
   - thumbnails;
   - liveioc (record);
   - linux.containers.lab (record);
   - `ContentSanitizer.HashAndPreview`.

   Do `ContentSanitizer.HashAndPreview` first. It uses a plain FileStream and can touch atime on Linux, which is a footprint issue. The rest are only duplicate reads.
6. **Shortcuts gate (audit F6, low).** The macOS Shortcuts relevance filter trusts the action id the app declares about itself, so a malicious app could label its action as a "user" action to stay visible. Fix it by keying the filter on a signal the app cannot set about itself.
7. **knowledgeC person-act streams.** Mine more knowledgeC streams that record a person acting, beyond App Usage and App Intents.
   - Measure first on the live DB copy, as the App Intents pass did.
   - Apply the Forensic Relevance Standard §1c per stream.
8. **Windows and Linux stricter noise rounds.** Re-run the investigator's-chair pass (CLAUDE.md §1c) on the Windows and Linux collectors, as was done for macOS in rounds 6 and 7.
   - This is the biggest item.
   - It needs the VMs and sweeps per `docs/NOISE-REDUCTION-PLAYBOOK.md`.
9. **Report nits:**
   - Label the module-card and dashboard hit counts as "hits", as the sidebar already does.
   - Bundle Inter weight 300 for the constellation's thin numerals on Windows and Linux.

## 3. Paste-ready briefs

### 3a. perf-engineer — attribute the round-8 slowdown

Repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`, branch off `main`. Do NOT commit. One-line comments.

Round 7 (2026-CF-1117) took 23m36s and round 8 (2026-CF-1119) took 29m03s. The footprint spans under `/Volumes/exFAT/ForenSight-runs/` grew in two places:
- contentextraction and keywordhash: 1,406 s → 1,732 s;
- the analyzers phase: 38 s → 58 s.

The document workload grew only 2%. Changes between the two sweeps are `git log 210866e..4fcd62b`, mainly:
- `KeywordHashAnalyzerModule` `Track`, with per-place dicts, uncapped paths, `coTerms` per record, and `PathSev`;
- `CorrelationEngine` per-path expansion;
- the `ThumbnailStage` strip.

Steps:
1. Measure `KeywordHashAnalyzerModule` on a replay of round-8 `facts.json` (JSONL), old commit vs new. Use a BenchmarkDotNet-free stopwatch harness in a test or tool.
2. Measure CorrelationEngine the same way.
3. Report which change costs what. Fix it only if a clear hot spot is found, for example O(n²) `List.Contains` on uncapped paths. Use `context.Workers`/`CapWorkers` rules (CLAUDE.md global standards).

Report the numbers, the cause and the diff.

### 3b. analyzer-dev — Spotlight hits use `reconstructed_path`

Same repo rules. In `analyzers/KeywordHashAnalyzerModule.cs`:
- Add `reconstructed_path` to `SourcePathFields`, after the existing path fields, so a Spotlight Store hit carries a path.
- It must then be rated per HitRater's user-file rule and be able to rescue via `scoredAt`.

Check the side effects:
- `WhereKey` grouping;
- `alsoFoundAt` size;
- the `ThumbnailStage` `RefusePreview` rule for `macos.artifacts.lab` (does that module read file bodies? If not, previews must stay refused);
- correlation projections.

Write tests on synthetic Spotlight facts. Compile-check only; the main session runs the suite.

### 3c. report-frontend — OCR O/0 email fold (operator approved)

Same repo rules. In `src/report-template/src/next/screens/gallery-model.js` `hitKey` (shared by the Gallery and `mergeHits`):
- For email values whose fact came from OCR (`extraction_method` mentions ocr/tesseract, or `probabilistic_transcription` is set), fold `O`/`o` ↔ `0` in the local part when the merge key is built.
- Never change the displayed value. The merged card lists each verbatim spelling.

Add a test in `test/hit-merge.test.mjs`, then run `npm test`.
