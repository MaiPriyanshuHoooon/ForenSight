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
- [x] Phase 3: all agents merged to main by `58704be` (R1 b12a22d, R2 3270d4c, R3 1363ac2/a56bca9, B1 3fd4565/fc6f9b9, G1 b68088b, C1 4eca707, C2 4342470, C3a 58704be, C3b f5a9c1a/ea9044c); perf fix merged 6ca30f8 (quiet re-measure still pending)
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
