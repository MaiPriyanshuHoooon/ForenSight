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
- [ ] Phase 1: mockups of the 6 restructures, in `reports/wording-mockups/` (gitignored)
- [x] Phase 2: delete dead legacy report code and its tests (`04fabd0`; old `npm run build` entry removed too; npm test 165/165)
- [ ] **Gate:** operator approves the mockups and the standard
- [ ] Phase 3: parallel rewrite (R1, R2, R3, B1, C1, C2, C3a, C3b, G1)
- [ ] Phase 4: manual prose
- [ ] Phase 5: guard tests (JS `wording.test.mjs` and a C# source scan)
- [ ] Phase 6: merge, build, run both suites once, splice into 5 reports, Brave route sweep, review and audit, iPhone regen, one final sweep per OS
- [ ] Phase 7: deliver the redundancies list and the open questions; then the round-11 perf work

## 3. The 6 restructures (for the Phase 1 mockups)

1. **Dashboard top summary.**
   - What was scanned: host, OS, target, duration, modules.
   - What was found: counts by severity.
   - What to review first: Recommended Actions, then Priority Findings.
   - Metric row: Artefacts Collected · Excluded as System Activity · Artefacts in Report · Items Examined · Scan Duration · Modules Run.
2. **Incomplete Modules table:** Module | Status | Reason. Strip the `Not run: ` prefix. A supersede reads "Not run — included in X", not as a failure.
3. **Correlated finding:**
   - Title / Severity / Rule (ID plus a plain name, from Coverage `rules[]`).
   - Why It Matters (one sentence).
   - Evidence (a table of steps).
   - Related Artefacts (`finding_refs`).
4. **Flow strip:**
   - Numbered steps in time order; undated steps last, marked "No time recorded".
   - Each step shows [Time] [Artefact type] [Action or value] [Source].
   - The link reason on each connector.
   - One reading line.
5. **Malware coverage card:** rows Scanned · Not Scanned · Method · Engine and Rule Version · Result · Limitations.
6. **Artefact description card:** Description · Data Recorded · Investigative Relevance, plus the compact Evidence Map version.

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
