# Handoff — professional wording pass (started 2026-11-19)

> **START HERE (new chat):** read CLAUDE.md, `docs/WRITING-STANDARD.md`, then this file. The plan is at
> `~/.claude/plans/read-claude-md-then-docs-handoff-round11-whimsical-giraffe.md`. After this pass, the
> round-11 perf work (`docs/HANDOFF-ROUND11.md` §4 B) runs on a quiet Mac. The rest of round 11 waits.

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
- [ ] Phase 3: parallel rewrite (R1, R2, R3, B1, C1, C2, C3a, C3b, G1)
- [ ] Phase 4: manual prose
- [ ] Phase 5: guard tests (JS `wording.test.mjs` and a C# source scan)
- [ ] Phase 6: merge, build, run both suites once, splice into 5 reports, Brave route sweep, review and audit, iPhone regen, one final sweep per OS
- [ ] Phase 7: deliver the redundancies list and the open questions; then the round-11 perf work

## 3. Approved changes beyond wording (operator, 2026-11-20 — supersedes the six-restructure mockups)

The mockups (`reports/wording-mockups/`) were reviewed. The operator's direction: **do not move or resize any card**; keep the big SEIZE card first and the large keywords. Change tone and wording, delete repeats and filler, and simplify technical terms. Only these structural changes are approved:

1. **Order of work:** the tile list is removed. The single top action shows as one line on the SEIZE (Triage Assessment) card.
2. **Flow strip:** steps are numbered in time order (undated last, "No time recorded"), and each connector carries its link label ("same account name", "same file", "same hash"). Same size and place.
3. **Plain step wording** on the Dashboard, Correlated Findings, Flow strip and Timeline: use the rule's step name instead of the artefact-type name.
4. **Inside a card:** each point appears once; long paragraphs become one short sentence.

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
