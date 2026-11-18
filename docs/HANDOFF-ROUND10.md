# Handoff — round 10 (2026-11-18)

> **START HERE (new chat):** read CLAUDE.md, then this file. Round 9's still-open backlog is `docs/HANDOFF-ROUND9.md` §2 items 2–9, and it carries over unchanged. `main` holds both merges and is pushed. Standing rules: HANDOFF-ROUND6 §1 and HANDOFF-ROUND5 §1, plus the memory index. Keep this file updated after every piece of work.

## 1. What landed this round

`main` now carries two merges:
- `4d54384`: `design/constellation-ui`, which includes the phone report work.
- `284026e`: `feat/filter-single-select`.

The operator approved the merge after clicking through the demos. **No review, audit or full `dotnet test` has run on the merged diff yet.** That is §2 item 1.

### Constellation v3 (rounds 1–9, operator-steered; spec in UI.md v2.9 "Constellation view", commit `0dd6847`)
- **Navigation**
  - Dashboard stays the landing page. Constellation is the next sidebar entry, and the Dashboard has an "Explore in Constellation" card.
  - Semantic zoom runs categories → category (sub-artifacts enlarged; module badge 58 px, sub-artifact badge 36 px) → v2 module scene (orb with module icon, fan links, cards; restored from `cbe2c41`) → fact rows.
  - The brand click goes home. Breadcrumbs work at every level. Esc steps back one level.
- **Graph**
  - Icon badges, with severity shown as a dot.
  - d3-force with `d3-force-3d@3.0.6` as a direct dependency. Every node is draggable, the core included. Dragging ripples to neighbours. Slow idle drift.
  - The render loop idles. p95 is about 17.5 ms.
  - State is cached across views.
  - Focus button.
- **Look**
  - Gemini-style aurora per theme. Blue and Horizon are kept distinct.
  - Theme switching uses the shared `themePicker()` in `shell/theme.js`.
- **Calendar rail (Option A)**
  - Years are equal height, newest first. Each has a GitHub-style green line (`--activity` token, straight segments, no glow) with severity marks.
  - Clicking a year opens and selects its calendar. Selection works by day, by month, by dragged box, or by shift-click extend.
  - The rail is anchored at first use (`screens/first-use.js`, OS install date). Nothing before first use is shown.
- **Fact panel**
  - Hover preview; click pins.
  - Photos with the Gallery lightbox.
  - "Open in table".
  - "Open this period in Story", using range routes `#/story/<from>..<to>`.
- **Story**
  - Same first-use anchor; this fixes the fake 2019–2021 gap.
  - Range scoping with a Clear chip.
  - Story, Device and Critical carry the investigator redesigns from `c88614c` (operator approved).
- **Filter Search**
  - The matched content cards are back, with the term highlighted.
  - A module pane scopes the results.
  - **No 500 cap:** results page in 100 at a time with infinite scroll inside their own card. Legacy `filter-search.js` keeps 200 per page and also has no cap.
  - The two columns have equal heights, aligned.
  - Suggestions are the start state.
  - Smart match and × sit at the right.

### Phone report
- **Call network** is the old **Flow** view only: tiers, slider, filters. Ego and the force-graph mode were deleted. It is ported into `device.js`; the legacy `modules/phone-network.js` is untouched.
- **Calls, Call network and Money in and out** are peer sidebar entries (`screens/calls.js`, `call-network.js`, `money.js`). `#/device/*` redirects to them. Device summary is now an overview.
- **Device summary**
  - The "null" is gone.
  - The risk card counts `analyzers.*`. It had read 0 High; it now reads 422.
  - "Saved Wi-Fi networks" and "Processes seen" (from Process Activity, third-party only) have per-sub-artifact column maps.
  - The timeline has an axis.
  - Empty sections are hidden.
- **Phone Dashboard** (`dash/phone.js`) uses the laptop components:
  - the hero with "No verdict computed for this scan";
  - "What needs a look first" as Order-of-work tiles;
  - Money / Calls / Messages cards;
  - What the tool did.
- **Why there is no phone verdict:** this is by design. `CorrelationVerdict.cs:218` returns null for phone-only scans. A phone verdict would be a new analyzer and needs its own gateway. Not requested.
- The Constellation menu and sidebar share `screenList(app, corr)` in `shell/sidebar.js`.

### Filter chips (whole report)
- Plain click is single-select. Re-clicking the only selected chip clears it. Shift, Cmd or Ctrl toggles a chip in or out.
- The shared helper is `next/shell/pick.js` (`pick`, `bindPick`, `pickChip`), with the test `test/pick.test.mjs`.
- Groups left unchanged: legends, checkbox lists, single-choice segments.

### Merge resolution
- **`device.js`:** taken onto `pickChip`. The branch's interim `single()` helper was deleted.
- **`Resources/template.html`:** took the constellation side. **It is stale.** It lacks the merged pick changes in `device.js` and every `feat/filter-single-select` chip change.
- **Report tests** on the merged tree: 302 / 0.

## 2. Open items, in order

1. **Verify the merge.** The operator deferred this to the new chat.
   - (a) Rebuild the template: `cd src/report-template && npm run build:next && cp dist-next/template.html ../ForenSight.Core/Resources/template.html`. Commit the result.
   - (b) Run one full `dotnet test` plus `npm test`. Run the CI filter on Windows and Linux before any tag (memory: pre-tag cross-OS suite).
   - (c) Do one code-review and one security-audit pass over `65891f8..HEAD` (report front-end only, plus `package.json`).
   - (d) Regenerate the iPhone report once through `ZzRegenReport` (`FS_REGEN=1`, next folder `-regen19`) and the Mac report, then open them for the operator.
2. **Unify the Filter Search module pane with `pick.js`.** `next/screens/search.js` still uses plain single-select for the module scope (a comment says "unifies at merge"). Route it through `bindPick` so shift-add works.
3. **Pre-existing boot jank.** The report's startup work (Gallery tiles and the search index) blocks the page for about 3–18 s on large payloads, on every screen. It was seen while measuring the constellation, and is not caused by it.
4. **Round-9 backlog**, `HANDOFF-ROUND9.md` §2, items 2–9:
   - Spotlight `reconstructed_path`;
   - re-sweep and the timing regression;
   - OCR O/0 fold;
   - ContentIdentity back-fill;
   - Shortcuts gate;
   - knowledgeC streams;
   - Windows and Linux noise rounds;
   - report nits.

   The "Bundle Inter 300 for constellation numerals" nit still applies.
5. **Clean-up:**
   - The worktree `../ForenSight-constellation` and the branches `design/constellation-ui` and `feat/filter-single-select` can be removed once item 1 passes (`git worktree remove`, `git branch -d`).
   - The mockups in `/Volumes/exFAT/forensight-phone-runs/mockups/` and `/Volumes/exFAT/ForenSight-runs/2026-11-18-constellation/timeline-options/` are obsolete.
   - CLAUDE.md "Commands" still says `npm run build` / `dist/`. The next UI builds with `npm run build:next` / `dist-next/`. Fix that line.

## 3. Demo reports (spliced via `tools/ui-next/reinject.py`, pre-merge template `0f76a55`)
- Laptop: `/Volumes/exFAT/ForenSight-runs/2026-11-18-constellation/report-v3.html` (needs `thumbs/` beside it).
- iPhone: `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105-regen18/2026-CF-0105/report-constellation.html`, and `2026-CF-0113-regen3/2026-CF-0113/report-constellation.html`.
- Filter chips: `/Volumes/exFAT/ForenSight-runs/2026-11-18-round8/filter-single-select.html`.

## 4. Lessons recorded this round (also in memory)
- **Don't redesign what wasn't asked.** v3's from-scratch rewrite threw away v2's module scene, glow and orbs, and the operator was angry. Briefs must say: keep existing code for anything not named, and list unrequested changes as questions (`dont-redesign-unasked`).
- **Scope report CSS.** An unscoped `.d` class in the constellation tinted the Dashboard's Order-of-work text, and a `.spark` class put a glow on the year line. All constellation CSS is now under `.cn`. Generic class names collide across screens.
- **Headless checks.** Virtual-time mode starves rAF and hangs. Drive real time over CDP, and keep each agent's driver script in its own scratch folder; one agent overwrote another's `cdp.mjs`.
