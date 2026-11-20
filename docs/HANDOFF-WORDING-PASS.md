# Handoff — professional wording pass (started 2026-11-19)

> **START HERE (new chat):** read, in order:
> 1. CLAUDE.md
> 2. `docs/REPORT-REDESIGN-PRINCIPLES.md` (**the redesign file**: the operator's rules for restructuring any report screen, learnt on the Dashboard)
> 3. `docs/WRITING-STANDARD.md`
> 4. this file. §0.1 is the next module and how to run it.
>
> Agents: Sonnet for all coding/review/audit; the main session (Opus) only plans and orchestrates.
> **Commits:** one per change; tests are always a separate commit from code.

## 0. State at handoff (2026-11-20) and what is left, in order

**Done and pushed on `main` (latest `9953704`):** Phases 0–3 complete, Phase 4 mostly, Phase 5 complete,
Phase 6 partly. Full `dotnet test` ran once over everything: 6,899 passed; the 19 failures were stale
wording pins, fixed in `ca9e7c1` (the 18 classes rerun: 261/261). `npm test` 169/169 incl. the new
`test/wording.test.mjs`; C# `WordingGuardTests` added (`d2f6cb3`). All 5 sample reports swept with the new
template (≈490 screenshots, 0 console errors) — outputs in `/Volumes/exFAT/ForenSight-runs/wording-check/final/`
(`win/`, `mac/`, `linuxd/`, `ip/`, `and/`; driver in `driver/`).

**Module round progress:** the **Dashboard is DONE** (2026-11-20, pushed, latest `3702363`). Plan: `~/.claude/plans/read-claude-md-then-docs-writing-standar-functional-ladybug.md`.

It covered two operator rounds:
- **Hero:** Key Findings mirror Reasons, specific flagged-file wording, Critical Findings button.
- **Panel:** reasons first, drill-down, Back, deduped and grouped artefacts with links; Confidence removed.
- **Areas and names:** plain area and criterion names; module display names everywhere.
- **Navigation:** landing at the top with a 3.5 s highlight.
- **Scan Activity:** hand-drag pan, wheel zoom, wide one-line tooltips.
- **Engine log:** about 1,000 Scan Activity Log first sentences reworded.

Operator closed the remaining technical log lines as "leave it".

Reports to compare against:
- `/Volumes/exFAT/ForenSight-runs/wording-check/dash-r1/{mac,linux,win}.html`: old payloads, new template.
- `/Volumes/exFAT/ForenSight-runs/wording-check/dash-r2-scan/2026-CF-1120/report.html`: a short real Mac scan with the new engine.

### 0.1 NEXT MODULE: Correlated Findings (`#/correlation`)
Run it exactly as `docs/REPORT-REDESIGN-PRINCIPLES.md` §3 says. Do not wait to be told the individual changes.
1. **See it.** Open Correlated Findings in the three reports above. Screenshot every state: list, expanded finding, flow strip, step drawer, filters, graph/alt view, empty. Reinject with `python3 -I tools/ui-next/reinject.py <old report> src/report-template/dist-next/template.html <out>`. Sources: `/Volumes/exFAT/ForenSight-runs/wording-check/final/{mac/mac.html,linuxd/linux.html,win/windows.html}`.
2. **Interrogate and classify** every element against principles §2. Expect in particular:
   - generic rule/step names where the object is known
   - vague labels
   - "other explanations" text
   - ids
   - cut-off titles
   - links that don't land
   - nested panels without Back
   - counts that don't open their items
3. **Bring the operator:** the change table, a mockup on a real reinjected payload (Sonnet builds it), and the open questions. Wait for approval, then build (Sonnet report-frontend; C# vocabulary to match via analyzer-dev).
4. **Carry over from the Dashboard (operator, 2026-11-20):** wherever a finding comes from a keyword, hash or YARA match, the report must say plainly that the file matched an entry on the loaded list, naming the matched value and the list. Example: the Mac "ForenSight Feature List - Updated.docx" matched the keyword 'Encrypted Container' from list `financial-crime-terms`. The Dashboard detail shows this. Make sure Correlated Findings, step rows and drawers say it too, and never write a bare "flagged".

**Left, in order (operator, 2026-11-20):**
1. **Module-by-module simplification round — FIRST.** The operator will name, one module or screen at a
   time, what to simplify (wording, removing clutter, plainer terms). Wait for each instruction; change only
   what is named (layout frozen, `dont-redesign-unasked`); report-frontend / C# work goes to Sonnet agents,
   commit + push each module as it lands. Do NOT run review, audit or the full test suite between modules.
2. **Manual (Phase 4 remainder), after the module round:** chapters 13–17 (maintainer procedures: validation,
   release packaging, Tesseract bundling, signing station, trust-anchor ceremony — ~136 hits of "you/your",
   "footprint", "§", "fact") to the standard, AND re-check 01–12 + README for any label the module round
   renamed. 01–12 + README were rewritten in `9953704`.
3. **Code review + security audit, once, over `62afd01..HEAD`** — only after items 1–2. Paste-ready briefs in
   §6 ("Review brief", "Audit brief"); widen the diff range to cover the module round. Fixes go back to an
   agent per area; commit each fix round.
4. **Full `dotnet test` once** after the review fixes (`--filter "Category!=Benchmark" < /dev/null`,
   watchdog on), plus `npm test`.
5. **Check the long "(Lab)" module names render** — "Windows Artefacts (Lab)" is ~23 chars vs ~11 before.
   Report sidebar and GUI Lab cards (GUI screenshots in `/Volumes/exFAT/ForenSight-runs/wording-check/gui/`
   predate the rename — reshoot).
6. **iPhone regen once** (`ZzRegenReport`, `FS_REGEN=1`, folder `-regen19`), then **one final elevated sweep
   per OS** (Mac, Linux VM; Windows blocked on HANDOFF-ROUND11 §3 item 2, the licence-timeout decision). Old
   payloads still show old C# wording — only new scans show the new text.
7. **Perf quiet re-measure** — driver and spliced reports ready in `/Volumes/exFAT/ForenSight-runs/perf-r11/`
   (`run-matrix.sh`, `driver/perf.mjs`, `agg.mjs`). Re-check the +2-point Constellation drift CPU and +45 ms
   category zoom on a quiet Mac.
8. **Phase 7 deliverables:** finish §4 (redundancies) and §5 (open questions), then return to
   `docs/HANDOFF-ROUND11.md` §3 items 1–9 (minus item 4, done).

For reviewing a module's current text, the swept reports with today's template are in
`/Volumes/exFAT/ForenSight-runs/wording-check/final/` (`win/windows.html`, `mac/mac.html`, `linuxd/linux.html`,
`ip/iphone.html`, `and/android.html`). To refresh one after a change: `cd src/report-template && npm run build:next`,
then `python3 -I tools/ui-next/reinject.py <payload> dist-next/template.html <out>` (payload paths in the
report sweep brief history, or reuse the spliced file as payload).

### What Phase 3 changed (summary)
- **Screen names:** Evidence Map, Timeline, System Summary, User Activity, Network Activity, Correlated Findings,
  Media Gallery, Critical Findings, Search, Scan Integrity; phone: Device Summary, Call Logs, Call Network,
  Financial Activity; "Analysers".
- **Dashboard:** "Triage Assessment" (gauge/size unchanged); Order of work tiles removed → top action on the card;
  one "Scan Activity" card; "Modules Not Completed" without the doubled "Not run"; count chain fixed
  (collected = saved + excluded; in report = saved − trimmed); one module count; Critical includes FDE/IOC.
- **Correlated Findings:** repeats removed (chain, "N steps, M sources", restated step 1); rule shown as
  "ID + name"; flow strip numbered in time order with plain step names and a link label on each connector.
- **Malware page:** load-error catch; YARA tally with duplicates; Hash Match (Conflict) counted; "No known-good
  set loaded".
- **Artefact descriptions:** all 213 rewritten as Description / Data Recorded / Investigative Relevance,
  intent-free; 73 corrected against emitted fields.
- **C# text:** 38 rule names, 93 step names, Triage Assessment text/actions/area names, 235 exclusion reasons,
  ~1,200 Scan Activity Log lines, module statuses, settings names (match GUI), module display names
  ("OS Artefacts", "Keyword Matches", "Windows Artefacts (Lab)", "Event Logs (Lab)"), PrivilegeLevel per OS,
  CLI help/console. New JSON fields `link_label`, `triage_group_label`.
- **GUI:** all screens; "Evidence Source", "Progress Log", scan-end "Triage Assessment".
- **Also:** dead legacy report code deleted; Timeline crash on undated acts fixed; per-day zone cache perf fix.

## 1. Operator decisions (2026-11-19)

| Question | Decision |
|---|---|
| Surfaces | Report UI (all 5 OS reports), C# text in reports, GUI, CLI, manual prose |
| Spelling | British/Indian |
| "Verdict" card | Triage Assessment (values SEIZE / REVIEW ON SCENE / LOW PRIORITY unchanged) |
| "Fact" | Artefact; the evidence kind is an artefact type |
| Screen names | Renamed per `WRITING-STANDARD.md` §4; routes unchanged |
| 6 restructured cards | Mockups first, operator approves, then build |
| Artefact-type names | Display aliases only; the keys are never renamed |
| Perf work | After this pass |
| Dead legacy UI code | Delete it, with the tests that cover only it |
| Side bugs fixed in this pass | Text contradicting behaviour; Malware page bugs; raw internals on screen; Dashboard "not run" doubling |
| Before/after table | None |
| Banned words | The stricter gateway ban applies everywhere |

## 2. Checklist

- [x] Phase 0: `docs/WRITING-STANDARD.md`, the CLAUDE.md "Wording" row, and the `MODULE-INTELLIGENCE-PASS.md` back-fill note
- [x] Phase 1: mockups built and reviewed; operator chose a wording-only pass (§3)
- [x] Phase 2: delete dead legacy report code and its tests (`04fabd0`; old `npm run build` entry removed too; npm test 165/165)
- [x] **Gate:** operator approved the direction 2026-11-20 (§3)
- [x] Phase 3: all agents merged to main by `58704be` (R1 b12a22d, R2 3270d4c, R3 1363ac2/a56bca9, B1 3fd4565/fc6f9b9, G1 b68088b, C1 4eca707, C2 4342470, C3a 58704be, C3b f5a9c1a/ea9044c); perf fix merged 6ca30f8 (quiet re-measure still pending)
- [~] Phase 4: manual 01–12 + README done (`9953704`); 13–17 left (§0 item 1)
- [x] Phase 5: guard tests — `wording.test.mjs` (`b8122c5`), `WordingGuardTests` (`d2f6cb3`)
- [~] Phase 6: merged, built, full suite once (fixed `ca9e7c1`), 5-report sweep done; left: review + audit, Lab-name render check, iPhone regen, final sweeps (§0)
- [ ] Phase 7: deliver the redundancies list and the open questions; then the round-11 perf work

## 3. Approved changes beyond wording (operator, 2026-11-20 — supersedes the six-restructure mockups)

The mockups (`reports/wording-mockups/`) were reviewed. The operator's direction: **do not move or resize any card**; keep the big SEIZE card first and the large keywords. Change tone and wording, delete repeats and filler, and simplify technical terms. Only these structural changes are approved:

1. **Order of work:** the tile list is removed. The single top action shows as one line on the SEIZE (Triage Assessment) card.
2. **Flow strip:** steps are numbered in time order (undated last, "No time recorded"), and each connector carries its link label ("same account name", "same file", "same hash"). Same size and place.
3. **Plain step wording** on the Dashboard, Correlated Findings, Flow strip and Timeline: use the rule's step name instead of the artefact-type name.
4. **Inside a card:** each point appears once; long paragraphs become one short sentence.

5. **Dashboard redesign (operator, 2026-11-20, supersedes item 1):** the top-action button and "Review N correlated findings" are removed; the card shows Key Findings (facts only), a Critical Findings button and How the Assessment Was Reached. The counts line and callout go. The Critical/Priority Findings card is deleted. The footline becomes six stat cards. New area and criterion names are in `docs/REPORT-REDESIGN-PRINCIPLES.md` and the plan.

Accepted points from the mockup review:
- Lab module display names follow "X (Lab)" (C2).
- A re-sorted connector shows the later step's link.
- A Name link between account records reads "same account name".
- Trace and fix the count chain: Collected, Excluded, Saved to facts.json, Shown in Report. The Windows sample is inconsistent: 25,381 − 19,450 < 11,910 (R1).
- One module count everywhere: the modules that ran.
- Encryption and live-indicator items count under Critical.
- The YARA candidate count notes identical copies.

## 4. Redundancies removed

Filled in as Phase 3 lands.

## 5. Open questions for the operator

- Module names "Windows Live" → "Windows Artefacts" (paired with "(Lab)") — keep or revert?
- C3a: several Windows/cross-platform disclosures still run 2–4 sentences (OsMetrics, WindowsRawVolumeReader, ContentExtraction, Carving, MemoryAcquirerRunner); a second hand pass would tighten them.
- Malware scope markers keep shouting caps (`were NOT hashed`, `LAB MODE ONLY`); rewording needs malware.js SCOPE_MARKERS to accept both forms.

Filled in as found.

- YARA engine version and hashset release are not emitted by C#. Should they be added (a small C# change)?
- The Dashboard module count (`app.shown`) and the Integrity count (`!NotRun`) disagree.
- "Artefacts Collected" includes correlation rows; "Artefacts in Report" does not.

## 6. Agent briefs

Each brief is paste-ready.

### Rules common to every brief
- Read `docs/WRITING-STANDARD.md` first. It is the rule.
- Change text only, plus any approved restructure you own. Keep every other layout, look and animation exactly as it is. No from-scratch rewrites. List any unrequested change as a question.
- UI briefs apply the `apple-design` skill; UI.md tokens win any conflict.
- Never alter evidence values, rule IDs, data keys, sub-artifact names (use the display-alias map), or the machine-read prefixes in standard §7.
- Write one-line code comments.
- Compile-check only (`npm run build:next` / `dotnet build ForenSight.sln -c Release`). Update the tests that pin the strings you change. Do not run the full suites; the main session runs them once.
- Do not commit unless the brief says so.

### Phase 3 shared brief (paste before each agent's own task)

```
COMMON RULES (ForenSight wording pass, Phase 3). Repo: "/Users/priyanshu/Desktop/Forensic Tool/ForenSight".
1. Read CLAUDE.md, docs/WRITING-STANDARD.md (THE rule — every string you touch must pass it) and docs/HANDOFF-WORDING-PASS.md §1 and §3.
2. WORDS ONLY. Do not move, resize, add or remove cards, sections, columns, controls or animations, except the approved changes in HANDOFF §3 that your brief assigns to you. Delete repeated lines and filler inside a card; shrink long paragraphs to one short sentence. Report-UI agents apply the `apple-design` skill only to text hierarchy; never change layout.
3. Tone: like a commercial triage product (Magnet OUTRIDER-style): short Title Case labels, one-line neutral facts, plain common words, no explanation the investigator does not need to act. British/Indian spelling. Glossary terms (artefact, artefact type, finding, correlated finding, Triage Assessment, Scan Activity Log, excluded as system activity, analyser). No you/your/we/the tool, no banned words, no intent attribution, no developer refs (Gateway #, §, CLAUDE.md, milestone codes), no raw enum names, no all-caps emphasis.
4. NEVER change: evidence values, rule IDs, data/JSON keys, sub-artifact names (they are keys), file names (facts.json, footprint.json), `${...}` variables, or the machine-read prefixes in WRITING-STANDARD §7 (text up to the marker stays byte-identical; rewrite only after it). If you change a string that some code parses, update the parser so it accepts BOTH old and new wording.
5. Update the tests that pin the strings you change (only your own). Compile-check only (`npm run build:next` for report work; `dotnet build ForenSight.sln -c Release` for C#) — do NOT run the full test suites; at the end run ONLY the test files/classes you edited (C#: `dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~<Class>" < /dev/null`, foreground, with a timeout; never broad pkill).
6. One-line code comments. Do not touch files outside your ownership list; if a needed change is in someone else's file, list it in your report.
7. Do NOT commit, do NOT copy template.html into Resources (the main session does both).
8. Report: files changed, notable rewrites (5–10 before→after examples), redundancies removed (list), anything you could not verify or that needs an operator decision, tests touched and their result.
```

Phase 3 agents launched 2026-11-20, all on Sonnet. R1 (shell, dashboard, integrity, critical, malware, field labels, names.js), R2 (correlation, flow strip, timeline, evidence map, activity, network, system, search, gallery), R3 (phone screens, archetypes, report-groups) and B1 (sub-artifact-briefs.json) work in the main tree. C1 (analysers + noise-rules), C2 (Core + CLI + DisplayNames), C3a (windows/crossplatform/common footprint), C3b (macos/linux/mobile footprint) and G1 (GUI) each work in their own worktree and commit to their own branch. The perf agent (HANDOFF-ROUND11 §4 B) also works in a worktree.

### Review brief (code-reviewer, Sonnet) — paste as is

Review the ForenSight professional-wording pass. Repo "/Users/priyanshu/Desktop/Forensic Tool/ForenSight", diff `62afd01..HEAD` on main (exclude `src/ForenSight.Core/Resources/template.html`). Read CLAUDE.md and docs/WRITING-STANDARD.md. The pass changed words, plus: Order-of-work tiles removed (top action on the Triage Assessment card); flow-strip steps sorted by time with connector link labels; dead legacy report code deleted; dashboard count chain (dashboard.js/data.js `modulesRan`); malware page fixes; new `link_label`/`triage_group_label`; per-day zone cache in `src/report-template/src/modules/dom.js`; Timeline null guard in story-model.js. Hunt for correctness bugs from mass text edits: altered code inside C# interpolation holes or JS `${}`; broken plural switches; any regex/StartsWith/Contains/includes that reads footprint Detail, IncompleteReason, statuses, yara_outcome, risk_indicator or noise_reason — confirm producers still match (WRITING-STANDARD §7 list, RunIdentity.TryParse, CorrelationVerdict "Keyword/Hash: loaded", correlation-summary/verdict "not evaluable|did not run|0 rows|not applicable", "Not run: " handling, phone.js "Phone indicators", mac-volumes.js); enum label maps missing keys; flow-strip sort (undated, equal times, link from the later step in rule order); count-chain arithmetic on phone and laptop payloads; malware.js YARA tally parse; zone cache on DST and zone-change days; anything still importing deleted files. Verify by reading code; `cd src/report-template && npm test` is allowed. Report findings by severity with file:line, failure scenario, minimal fix. Do not edit files.

### Audit brief (security-auditor, Sonnet) — paste as is

Security and forensic-footprint audit of ForenSight's wording pass, diff `62afd01..HEAD` on main (exclude template.html). Read CLAUDE.md. Check: (1) report XSS — new/changed template code putting payload/evidence strings into the DOM without the el()/escaping helpers (malware.js YARA rows and meta.*, Hash Match (Conflict) list, dashboard/verdict action text, correlation-flow link labels and step names, names.js, field-labels prettify); (2) licensing and integrity paths still fail closed — wording-only edits in src/ForenSight.Modules/licensing/** (incl. ToolUpdater.cs) and CLI refusal paths; (3) Scan Activity Log honesty — compare removed vs added footprint Detail strings in ScanRunner.cs and collectors: no disclosure of a side effect or deliberate non-use deleted or softened (RAM capture, opt-in network calls, elevation, carving refusal, version-pointer mismatch, facts.json hash rejection); (4) no new network calls, target writes, process spawns or secret logging. Report by severity with file:line, scenario, minimal fix. Do not edit files.
