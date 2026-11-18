# Handoff — round 8 (2026-11-14): one hit per value, App Intents noise pass, full suite

> **Superseded by `docs/HANDOFF-ROUND9.md`** (2026-11-18).

> **START HERE (new chat):** read CLAUDE.md, then this file. Round 7 is MERGED to `main`. Cut `feat/hit-value-aggregation` from `main`. Run §3a and §3b in parallel (different files), then §4.

## 1. State at handoff

- Round 7 (`docs/HANDOFF-ROUND7.md`) is merged and pushed. It added content-identity dedupe, the macOS FSEvents/Spotlight noise round, one row per VM disk, iCloud-safe reads and the dataless/FIFO hang fix.
- Final elevated sweep, case `2026-CF-1117`, at `/Volumes/exFAT/ForenSight-runs/2026-11-14-round7/sweep/`:
  - exit 0, 23m16s (was 63m53s);
  - facts 213,014 → 98,643;
  - report `2026-CF-1117/report-r7.html`.
  - Survival set checked; see the ROUND7 log for the FSEvents store-reset explanation.
- **Not run since round 6: the full `dotnet test`.** Only targeted filters ran in round 7. The last wide one was 3,216/0/2, plus 435/0 after the hang fix. §4 runs it.
- **`template.html` rebuild uses `npm run build:next`, then `cp dist-next/template.html ../ForenSight.Core/Resources/template.html`.** `npm run build` is the OLD shell; round 7 nearly shipped it by mistake.
- Sweep script, reusable: `/Volumes/exFAT/ForenSight-runs/2026-11-14-round7/sweep/run.sh`. It needs sudo, so the operator runs it. It lacks `--capture-ram`, so Live Memory = 0 on Mac. That is by design.
- Standing rules: HANDOFF-ROUND6 §1 and HANDOFF-ROUND5 §1. Keep this file updated after every piece of work.

## 2. Operator asks (2026-11-14)

1. **One matched value is one row** (operator, verbatim intent).
   - "One email shown in many different photos, one number shown in many photos: if the matched value comes again and again, even though the file name is different or the pic is slightly different, but the match is the same, we need to fix this."
   - It shows in the **Gallery** and in PII/Keyword/Regex hits.
2. **Pathless hits explode.** `WhereKey` (`analyzers/KeywordHashAnalyzerModule.cs:1052`) returns `fact:<index>` for a fact with no path, so every Spotlight/CoreSpotlight record is its own group.
   - Measured on `2026-CF-1117`: `+917903315754` sits in 382 Spotlight rows and makes 780 PII hits.
   - Spotlight PII hits went 5,668 → 21,549, while distinct values stayed about the same (3,825 → 3,516).
   - Total PII Hit is 25,796.
3. **App Intents** (`macos/MacExecutionUsageCollector.cs:26`, `SubIntents`, from commit `07491ff`) has 6,526 rows and has never been through the Forensic Relevance pass.
4. After those: full test suite, then review + audit, then sweep, then report.

## 3. Paste-ready briefs

### 3a. Opus 5.5 planner → then analyzer-dev: hit aggregation by VALUE

Repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`, branch `feat/hit-value-aggregation`. Do NOT commit. One-line comments.

**Read first:**
- CLAUDE.md §1c, §2c, and the hit-severity rules;
- `docs/HIT-SEVERITY-RULES.md`;
- `docs/HANDOFF-ROUND8.md`;
- `analyzers/KeywordHashAnalyzerModule.cs`: `HitKey` ~L1033, `HitAgg` ~L1036, `WhereKey` ~L1052, `Track` ~L1073, `CoalesceHits` and the `alsoFoundAt` / `MaxAlsoPaths=200` output ~L1150-1165;
- `HitRater.cs`;
- `ScanRunner` `scoredPaths` / `AlsoFoundAtPaths` (Medium+ rescue);
- `NoiseClassifier.PathsWithFindings`;
- the report's Gallery and hit views (grep `alsoFoundAt`, `pathCount`, `occurrenceCount` under `src/report-template/src`).

**Problem.** Today a finding is keyed per (value, module, sub-artifact, WHERE = file content or path or fact index, field, list). The same email or phone in 40 different screenshots gives 40 findings. A pathless Spotlight value in 382 records gives one finding per record, plus one per field.

**Operator rule:** one matched value is one row, listing every place it was seen.

**Plan first** (append a section to `docs/PLAN-CONTENT-IDENTITY.md` or a new `docs/PLAN-HIT-VALUE-AGGREGATION.md`, measured on `/Volumes/exFAT/ForenSight-runs/2026-11-14-round7/sweep/2026-CF-1117/facts.json`, which is JSONL). Decide:
- **Grouping key.** Normalised value + entity kind (+ list name for keyword/regex). Across files AND records within one sub-artifact, or across sub-artifacts too? Recommend, with counts per option.
- **Headline.** Strongest occurrence wins: Track already re-rates. A user-file occurrence must still be able to lift severity (§1c). Check `HitRater`'s "outside a user file drops one tier" still applies per occurrence.
- **Evidence kept.** Every location must stay reachable:
  - `pathCount`, `alsoFoundAt` (paths) and, for pathless records, a record-id list;
  - `occurrenceCount`;
  - per-location snippet for at least the first N.
  - Nothing may be lost from facts.json. The Gallery must show one card per value with a "seen in N photos" strip.
- **Rescue.** Medium+ rescue and `PathsWithFindings` must still name every path in the group.
- **Correlation.** CorrelationTable projections of PII/Keyword hits and join keys must stay valid.
- **Modelled counts.** Before → after per sub-artifact, from the 2026-CF-1117 facts.

STOP after the plan and report it to the main session for the operator's approval.

**Then build** (analyzer-dev, plus report-frontend for the Gallery/hit views):
- tests on synthetic facts;
- `dotnet test --filter "KeywordHash|HitAggregation|HitRater|NoiseDropScoredFloor|Correlation|Brief|Tripwire"`;
- report `npm test`;
- do NOT rebuild template.html; the main session does that once.

### 3b. collector-dev: App Intents relevance pass (macOS)

Repo and rules as above, same branch, different files.

**Read:** CLAUDE.md §1, §1a-§1c, §2a-§2c, §4; `docs/NOISE-REDUCTION-PLAYBOOK.md`; `docs/MODULE-INTELLIGENCE-PASS.md`; `macos/MacExecutionUsageCollector.cs` (App Intents ~L26, ~L377, ~L392).

**Measure first** on `/Volumes/exFAT/ForenSight-runs/2026-11-14-round7/sweep/2026-CF-1117/facts.json` (6,526 App Intents rows): group by intent/bundle/app and by whatever field says who triggered it. Then state, per §1c:
- (a) the examiner's questions;
- (b) the rows kept;
- (c) the rows removed and why;
- (d) the edge case, and how the rule keeps it.

**The key question:** which intents record a PERSON acting (sent a message, ran a shortcut, opened a document), and which are system/app donations made while the person was asleep (§1a heuristic)?
- Apply §1b: is the bundle id the writer or the actor?
- Apply §2c: aggregate repeat donations of one act.

Build the rule with survival asserts, footprint counts (zero-match rules visible), the `sub-artifact-briefs.json` entry check, and a correlation projection check. Add a MODULE-INTELLIGENCE-PASS row. Unelevated real-host spot check of `macos.artifacts`, output under `/Volumes/exFAT/ForenSight-runs/2026-11-14-round8/`.

**Report:** the measurement table, the rule, the diff file:line, the tests and the before→after.

## 4. Then (main session)

1. Operator approves the 3a plan, then 3a is built.
2. **Full suite:** `dotnet test tests/ForenSight.Tests -c Release`. About 13+ minutes. A flat-CPU check before calling it a hang: compare testhost `ps -o time=` over 20 s.
3. ONE review + ONE audit over the branch diff, then fixes.
4. `npm run build:next`, copy `template.html`, rebuild the CLI.
5. Operator runs `run.sh` (change the case number and output dir to round8).
6. Before → after against 2026-CF-1117 (PII Hit 25,796; App Intents 6,526), Gallery checked by eye, then reinject and show the report.
7. Commit, merge, push.

## 5. Queue (carried)

- ContentIdentity back-fill rows OPEN in MODULE-INTELLIGENCE-PASS: filecategory, thumbnails, liveioc (record), linux.containers.lab (record), `ContentSanitizer.HashAndPreview` (plain FileStream, Linux atime).
- Shortcuts gate trusts the app-declared action id (audit F6, low).
- Windows + Linux stricter noise rounds (investigator's chair), round-5 carry-overs, knowledgeC person-act streams.

## 6. Progress log

- **3b DONE, committed `4faf270`.** App Intents: incoming (direction 2) dropped with per-app footprint counts; outgoing + no-direction kept; same app/intent/direction donations <300 s merged into burst rows (`record_count`, `raw_times`). Real host unelevated (case 2026-CF-1118): 6,826 donations → 638 rows (5,929 kept in bursts + 897 incoming dropped). Targeted tests 1271/0/1. Correlation moved to `Range` with `bundle_id` join key. Output `/Volumes/exFAT/ForenSight-runs/2026-11-14-round8/intents/`.
- **3a plan saved** `docs/PLAN-HIT-VALUE-AGGREGATION.md` (option B, 26,232 → 5,946 hits modelled). Operator said "continue" 2026-11-18 → recommended defaults adopted; build launched (analyzer-dev C#, report-frontend views).
- **3a BUILT + reviewed + audited (2026-11-18).** Commits c1a1f07 (C#), f561def + cb7d0a1 (Gallery value cards, cross-source merged hit rows), c5fe3aa, 2727545 + a93c0dd (review/audit fixes: strip field contract, per-file correlation severity `alsoFoundSev`, verdict `userTextPath`, App Intents bad-row skip + schema-fallback disclosure, alarm → Scheduled). Full suite 6,931/0/2; report npm test green. template.html rebuilt (`build:next`) and CLI rebuilt.
- **NEXT: operator runs** `/Volumes/exFAT/ForenSight-runs/2026-11-18-round8/sweep/run.sh` (case 2026-CF-1119). Then compare vs 2026-CF-1117: PII Hit 25,796 → ~5,820 modelled; App Intents 6,526 → ~640; verdict unchanged; correlation counts not lower; timing vs 23m16s (uncapped alsoFoundAt — audit item 4); Gallery strip by eye. Then merge to main.
- **Design branch `design/constellation-ui`** (worktree `../ForenSight-constellation`, off cb7d0a1): Constellation landing screen (7c44bfa) + Story/Device/Search/Critical investigator layouts (c88614c), all in UI.md Dark Glass tokens. Demo: `/Volumes/exFAT/ForenSight-runs/2026-11-18-constellation/report.html`. Awaiting operator feedback; not for merge yet (UI.md amendment needed if adopted).
- **Round-8 sweep (2026-CF-1119, 2026-11-18) — exit 0, 29m03s.** Facts 98,643 → 78,142. PII Hit 25,796 → 5,870; Keyword 236 → 20; Regex 200 → 84; App Intents 6,526 → 672. Verdict unchanged (REVIEW, 40, same reasons); Correlated Finding 5 → 8 (new COR-CLOUDHIT via per-path expansion). Gallery checked by eye: "Seen in N photos" strips render (44 strip facts). Max alsoFoundAt 14.7 KB, max occurrences 318 KB per fact.
- **OPEN — timing:** 23m36s → 29m03s. Span growth is in contentextraction/keywordhash (1,406 s → 1,732 s; workload +2%: 21,609 → 22,019 docs); analyzers phase 38 s → 58 s. Not yet attributed (host load vs new Track/coTerms cost) — perf-engineer to measure keywordhash Track on facts replay before next release.
- **FIXED (fix/pdf-text-run-separators) — PDF text glued runs:** ContentOrderTextExtractor replaces page.Text; verified on the 3 real PDFs (38 glued values → 1 email). Was: 12 Gallery cards "Kaksha1…Kaksha12mallikpriyanshu03@gmail.com" are ONE email; the PDF extractor joins footer text + page number + email with no separator ("Apni Kaksha1mallik…"). Fix in contentextraction (insert whitespace between text runs/lines), not in the PII regex.
