# Handoff — report module redesign round (2026-11-21)

> **START HERE (new chat):** read, in order:
> 1. CLAUDE.md
> 2. `docs/REPORT-REDESIGN-PRINCIPLES.md`: the operator's rules (now 43) and the §5 agent checklist. Every rule settled in a discussion is added there in the same session, without being asked.
> 3. `docs/WRITING-STANDARD.md`
> 4. this file.
>
> **Working rules for this round:**
> - Opus orchestrates; Sonnet agents code (`report-frontend`, `analyzer-dev`).
> - Compile-check only (`cd src/report-template && npm run build:next`). Run no tests, review or audit until the operator says everything is fine. Tests are batched at the end.
> - Commit only named paths (agents share the tree); one commit per change; author Priyanshu Malik; no Co-Authored-By trailer. Run `git pull --rebase --autostash` before pushing.
> - Do not copy `template.html` into `src/ForenSight.Core/Resources/` until the operator says so.
> - After every rebuild, reinject all three samples, check screenshots of every touched screen yourself, fix what you would flag straight away, then open **all three** reports in Brave.
> - Understand layout intent (balance, alignment, spacing) without being spoon-fed.
> - Use simple, professional English that gives an insight at first glance, with no duplication.

## 0. State at handoff (2026-11-21)

All work is pushed on `main`; the tree is clean.

The latest reports were rebuilt and opened from:
`/Volumes/exFAT/ForenSight-runs/wording-check/r6-all/{mac,linux,windows}.html`.
- They load with no console errors on any of the three.
- Rebuild and reinject:
  ```bash
  cd src/report-template && npm run build:next && cd ../..
  W=/Volumes/exFAT/ForenSight-runs/wording-check
  for p in mac/mac linuxd/linux win/windows; do python3 -I tools/ui-next/reinject.py $W/final/$p.html src/report-template/dist-next/template.html $W/r6-all/$(basename $p).html; done
  open -a "Brave Browser" $W/r6-all/mac.html $W/r6-all/linux.html $W/r6-all/windows.html
  ```
- Drivers:
  - `$W/cor-r2/driver/probe.mjs` dumps the correlation text and console errors.
  - `$W/hero-r1/driver/h.mjs` and `p.mjs` screenshot the Dashboard hero and key-finding panels.
  - `$W/r3/driver/full.mjs` drives the Evidence Map with real clicks and wheel events.
  - `$W/r5/driver/shots.mjs` screenshots correlation cards.
  - `/Volumes/exFAT/ForenSight-runs/spacing/tools/` measures spacing.
- The external SSD (`/Volumes/exFAT`) must be mounted.

### Built this round (marked built; the operator reviews in the reports)

**Dashboard**
- The verdict word (Seize/Review/Low) is at the full display size for every tier.
- Seize card balance:
  - Key Findings are on the left.
  - The criteria are on the right, with the Critical Findings and How the Assessment Was Reached buttons and the Not Examined note grouped under them.
  - A hairline separates them.
  - They move to whichever column is shorter (ResizeObserver, `act-right`).
- Key-finding, criterion and reason panels:
  - The real evidence leads.
  - Correlated finding references are compact rows using the Correlated Findings page summary (`screens/correlation-cards.js` `buildCards`), one row per merged card.
  - Sources, Modules, Open Artefact, Assessment Area and Points are removed.
  - The Reasons list is removed from How the Assessment Was Reached.
  - A subtitle that repeats the rows is dropped.
- Landing scrolls to the top but never past the content end (no spacer), with a 1 s highlight.
- Panel-to-panel hand-over and Back swap in place, with no fade or slide (`data-handover` in `shell/kit.js` / `views/drawer.js`).

**Correlated Findings (`#/correlation`)**
- **Merging:**
  - One card per item, merged across rules and groups.
  - One card per topic, linked by a shared trace: name stem (svchost-*), hash, non-generic drop folder, non-loopback download host, or remote session (`modules/correlation-topic.js`).
  - Command lines are reduced to their program for the merge key.
  - Same-rule log-clearing cards with the same program are merged.
- **Card counts:** Windows 17, Mac 4, Linux 10. The sidebar, Dashboard and Evidence Map counts all come from `buildCards`.
- **Card row:** one plain summary sentence, with no heading tag, path or jargon.
- **Topic cards:** add terse member lines ("Also: svchost-helper.exe — AppData\Local\Temp · set to start (Run key) · ran 3 times").
- **Expanded card,** in order:
  1. Other Explanations card.
  2. What Happened: Story / Graph.
     - The Story is plain-sentence boxes with the time gap on each arrow. It wraps onto rows that fill the full width.
     - The Graph is the restored force graph showing only that card. The item is in the centre, with labelled edges (starts / ran as / ran during / matched / same name). Each topic member has its own neighbourhood. Zoom In, Zoom Out and Reset are icon buttons inside the graph frame.
  3. Evidence: one row per act ("Ran · Prefetch, running process (7)"). A row expands to an aligned When | Event | Recorded In table, with source links that open the artefact with Back.
- **Removed:** every rule id, Rules Checked / Not Checked / Single Signals, the rules panel, Show in Timeline and Show All in One Graph.
- **Code:**
  - Meaning map: `RULE_INFO` in `modules/correlation-display.js`.
  - Act grouping and plain source words: `modules/correlation-acts.js`.
- **C# engine wording:**
  - Aligned in `aa90d62` / `583e8a6`: titles "<Meaning> — <object>", Other Explanations without "flagged", plain step names.
  - The sample reports still carry the OLD engine sentences, and the operator said to ignore that.

**Timeline:** the Investigation view is removed; only Chapters remains. `#/story/<id>` redirects to `#/correlation/<id>`.

**Evidence Map**
- Year cards are a fixed height (Mac size).
- The correlation lines between modules are removed.
- In an opened module, the mouse wheel over the module area steps to the next or previous module. It is debounced to one step, and the panel follows. There is no visible rail.
- Sub-module labels wrap and are never cut.
- The counter caption is removed.
- The regression where the artefact panel stayed empty after the `cross` clean-up is fixed (`8776400`), with interactions tested with real CDP clicks and wheel events.

**User Activity:** Programs Most Run / Least Run are ranked purely by real run counts (Prefetch / UserAssist / dated executions), with the basis labelled.

**Whole report**
- One spacing rhythm in shared CSS (`3738f8b` and the following commits):
  - 24 px from the page head to the first section.
  - 16 px from a heading to its card.
  - 24 px card padding.
  - 20 px grid gap.
- Side panels:
  - A tight head; 8 px from a section header to its content; 16 px between sections.
  - Sheets fit their content.
- The retired Machine Posture analyser is hidden at load (`modules/data.js` `HIDDEN_MODULES`).
- Raw module ids are replaced by display names in field values (`2edf45f`). The sweep was stopped part-way at the operator's request, and the operator will report any remaining `crossplatform.*` / `windows.*` text.
- Event XML in the artefact drawer is decoded into labelled rows.

### Evidence Map round 1 (2026-11-21, built, awaiting operator review)
- Reports: `/Volumes/exFAT/ForenSight-runs/wording-check/r7/{windows,linux,mac}.html`. Card-opening driver: scratchpad `r7.mjs` (copy of the agent's `t12.mjs`).
- Artifact panel: headline per artifact type (`screens/constellation-headline.js`, 128 types), jargon lines, no chips/risk/description/stat tiles, time once, All Fields open (event XML decoded), Prev/Next, correlated finding rows.
- Map: returns to overview, empty click zooms out, wheel steps every module, every artifact type reachable (pager card), unscored grey, exact severity filters, merged counts (rule 37), Analysis card from `buildCards` and real reasons/critical items, Legend and search chips removed.
- Whole report: side panels full height, outside click closes, Medium/High recoloured (UI.md), finding refs/rule ids hidden (`isHiddenField`), "artifact" spelling everywhere (code + C# + tests + manual).
- C# field-value caveats shortened in `5d4648e`. Stale test pins: AntiForensicsTorVpnTests:111-112, EncryptionCorroborationTests:45, CloudSyncCollectorTests:121, SqliteDeletedRecordsDecoderTests:612/625/626, plus the Linux deleted-file tests on path_note.
- Open: period counts for merged hit types still come from raw rows; "Linked to a Finding" flag in archetype views kept.

## 1. NEXT (operator, 2026-11-21): Evidence Map, then Correlated Findings again

The operator wants to work on the **Evidence Map**, and possibly **Correlated Findings** ("I don't like something in the reports").

1. Open both screens in all three `r6-all` reports. Screenshot every state:
   - Evidence Map: overview, module open, sub-module open, artefact open, wheel-switch, Back/Esc, filters, timeline dock.
   - Correlated Findings: the list, a topic card expanded, Story, Graph, Evidence expanded.
2. Wait for the operator's notes. Where a note is a layout goal, apply the full intent across similar elements, and check by screenshot before handing over.
3. Brief agents with the principles §5 checklist plus the working rules above. Interactive changes must be tested with real input events (`full.mjs` pattern).

## 2. Open items (not blocking)
- **Tests:** `npm test` / `dotnet test` have not run since the round started.
  - Known-stale pins: `test/correlation-display.test.mjs` (titles, `ruleSections`, `describe`).
  - C# tests asserting old titles and step names, listed in the `aa90d62` agent report:
    - `CorrelationEngineSmokeTests:36`
    - `CorrelationAccountAbuseTests:22`
    - `CorrelationP2B3Tests:514/523/532`
    - `CorrelationP2B1Tests:226`
    - `CorrelationP2B4Tests:368`
    - `CorrelationLayersTests:73`
  - Delete the unused `ShortNames` array in `CorrelationTable.cs` once the tests are updated.
- **Copy the template:** copy `dist-next/template.html` into `src/ForenSight.Core/Resources/template.html` and commit when the operator approves.
- **Review and audit:** one review and one audit over the whole round's diff, after approval.
- **Correlation:** the shared-hash and shared-session topic links are implemented but not exercised by the three samples.
- **Dashboard:** the Scan Activity, Integrity and Malware cards stretch to their row height (equal-height rule), leaving 30–66 px of bottom space.
- **Network Activity:** card rows add 11 px of padding inside the card edge. The screen still carries descriptions and control hints ("Drag a node to move it…"), but it has not had its redesign round, so do not change it unasked.
- **Leftover views:** the Timeline `story-model.js` exports are still used; `dossier.css` is no longer imported by `story.js`.

## 3. Paste-ready agent brief header (agents die with the chat)

```
You are working in the ForenSight repo at /Users/priyanshu/Desktop/Forensic Tool/ForenSight, report front end under src/report-template/src/next. Read CLAUDE.md, docs/REPORT-REDESIGN-PRINCIPLES.md (all rules + §5 checklist) and docs/WRITING-STANDARD.md. Operator's redesign round: compile-check only (`cd src/report-template && npm run build:next`), no tests, do not copy template.html into Resources. Commit only named paths, one commit per change, author Priyanshu Malik, NO Co-Authored-By/Claude trailer; `git pull --rebase --autostash` before push; push to origin main. One-line code comments only. Reinject samples with `python3 -I tools/ui-next/reinject.py /Volumes/exFAT/ForenSight-runs/wording-check/final/{win/windows,mac/mac,linuxd/linux}.html src/report-template/dist-next/template.html <out on /Volumes/exFAT>`, check your work with headless screenshots (and real click/wheel CDP events for interactions) on all three OSes, and report commit hashes + screenshot paths. Simple professional English, insight at first glance, no duplication.
```
