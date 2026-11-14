# Handoff — round 7 (2026-11-14): build global dedupe + macOS noise round

> **START HERE (new chat):** branch `feat/dedupe-mac-noise` (cut from `main` after the merge `15c5b1b`). Read CLAUDE.md (new §1c), then this file. Both plans are APPROVED; every decision is recorded in the plan files. Launch §3 briefs, run them in parallel (different files), then §4.

## 1. State at handoff

- `ui/apple-redesign` merged into `main` and pushed (`15c5b1b`): new report shell is the shipped `template.html`. Full `dotnet test` 6735/0/2, npm 257/0.
- Earlier work: `._` AppleDouble skip in content extraction (`9ec8792`). Apple-volume fold in the report. RAM Capture Manifest card ported and verified on a real Linux LiME (`/Volumes/exFAT/ForenSight-runs/p5/vmout/FINAL-20261023T174324Z/2026-CF-0042/report-next.html`).
- Operator kept the Mac name "Live Memory" for `crossplatform.ramacquisition`. No change.
- Standing rules still apply: HANDOFF-ROUND6.md §1 and HANDOFF-ROUND5.md §1. Keep this file updated after every piece of work.

- **2026-11-14 session:** §3a + §3b builders launched in parallel. Shipped `main` template reinjected into the 12 Nov sweep: `/Volumes/exFAT/ForenSight-runs/2026-11-12-mac-sweep/2026-CF-1112/report-main-2026-11-14.html` (shown to operator; pre-dedupe/pre-noise data).
- **§3b DONE (uncommitted):** B1-B5, B7 built; 826 targeted tests green. B6 (VM-disk row merge) NOT built — needs live-publish change in FileCategoryEngine/ScanRunner; operator decision. S11 premise failed: all 184 `com.apple.toolkit.tool` rows are stock Shortcuts actions; type-keyed drop would also drop third-party App Intents rows — operator decision. D1 narrowed to tool-managed trees (777 rows) because `entity_hits=none` rows elsewhere are exempted BINARY/ENCRYPTED rows. Details: MODULE-INTELLIGENCE-PASS.md "round 7".
- **§3a DONE:** content-identity dedupe built (`common/ContentIdentity.cs`), 2034 filtered tests green. Real host: 2-PDF target → leader + light copy row, `alsoFoundAt` pathCount=2. Scale (34% copies) unverified — needs the final sweep. Known-hash findings deliberately NOT folded (per-path evidence). Back-fill rows added. Operator 2026-11-14: toolkit.tool → drop only `com.apple.`/`is.workflow.` ids (third-party App Intents kept); V1 VM-disk merge → BUILD this round (222 → ~10, one row per logical disk, extents listed). DONE: S11 now gates on `kMDItemIdentifier` prefix (baseline still drops 184, 0 third-party); V1 real host `/Volumes/APFS` 222 → 7 disks (104 extents collapsed). 2103 targeted tests green. Review + audit DONE (review: 4 blocking, 3 confirmed bugs; audit: 2 blocking). ONE core-backend fix batch launched (15 items: copy-row signals + identity re-check, YARA SHA-256-only, zero-count FSEvents disclosure, VM ordinal case, FSEvents mtime order, F10 narrowed, D1 exempts encrypted/password rows, S10 keeps archives/keys/chat stores, alsoFoundAt rescue). Skipped low: Shortcuts id trust, ContentSanitizer back-fill. Fix batch DONE: 3216/0/2 on the wide filter (13-14 min — that filter is slow, not hung). D1 now matches 0 on the 12 Nov baseline (all 777 were encrypted/binary) — operator to choose keep-at-zero or delete. NEXT: elevated sweep (§4.3).

## 2. Operator decisions (2026-11-14)

**Global dedupe** (`docs/PLAN-CONTENT-IDENTITY.md` → Decisions): all as recommended.
- No walk-wide hashing in Live Triage.
- Copy facts are light (no text).
- **Add a SHA-256 correlation join.**
- Keep `source_doc_sha256`, labelled "File SHA-256".
- Leader is the first copy in sweep order.

**macOS noise round** (`docs/PLAN-SYSTEM-NOISE-FILTERING.md` §14 → Decisions):
- S10 is interaction-gated (~50.7k rows).
- **Unpathed Spotlight 14,592 rows are CLASSIFIED (operator override)**, gated on the S10 no-interaction attributes.
- D1 removes only the 755 rows with no hit.
- `.claude/skills/synced` and `.agents/skills` are excluded.
- §1c is now in CLAUDE.md.

## 3. Paste-ready briefs

### 3a. collector-dev / core-backend — global content-identity dedupe
Repo `/Users/priyanshu/Desktop/Forensic Tool/ForenSight`, branch `feat/dedupe-mac-noise`. Do NOT commit. One-line comments.

Read first: CLAUDE.md, `docs/PLAN-CONTENT-IDENTITY.md` in full (Decisions section is binding) and `docs/HANDOFF-ROUND7.md`.

Build the plan's "Build order", step by step, including:
- the SHA-256 correlation join in `CorrelationTable.cs` with a `JoinKeys` normaliser;
- the briefs and correlation tripwire for any new sub-artifact or field;
- the footprint disclosure with counts;
- the field relabel.

Tests are xUnit on synthetic dirs. Run `dotnet test tests/ForenSight.Tests -c Release --filter <your areas>`. Wait-loop: `ps ax | grep -E "[d]otnet (build|test|publish)|[v]stest|[t]esthost"`.

Real-host check: run from the REPO build, because the licence is bound to the Mac disk:

```
src/ForenSight.Cli/bin/Release/net8.0/forensight scan -m crossplatform.contentextraction --lab --content-extraction \
  -t /Volumes/exFAT/ForenSight-runs/2026-11-13-round5/dedupe/target \
  -o /Volumes/exFAT/ForenSight-runs/2026-11-14-round7/dedupe \
  --case-number 2026-CF-1116 --license dev-license/license.forensight
```

`facts.json` is JSONL. Report: the diff with file:line, tests, and real-host counts against the plan's modelled numbers.

### 3b. collector-dev — macOS FSEvents/Spotlight noise round
Repo/branch/rules as above.

Read first: CLAUDE.md (§1a, §1b, §1c, §2a), `docs/NOISE-REDUCTION-PLAYBOOK.md`, `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §14 in full (Decisions binding, incl. the unpathed-Spotlight CLASSIFY override) and `docs/MODULE-INTELLIGENCE-PASS.md`.

Build §14.6 B1..Bn, one logical step at a time, with survival-set asserts (§14.5) and the §14.7 footprint lines, per-rule counts included, zero-removal rules visible. Builders never run the elevated sweep; the main session does ONE final sweep (memory: one-final-sweep). You may run unelevated real-host spot checks of `macos.artifacts` / `macos.artifacts.lab`. Update the `MODULE-INTELLIGENCE-PASS.md` rows.

Report: per step, the diff, tests and any premise that failed.

## 4. Then (main session)
1. ONE review + ONE audit over the whole branch diff.
2. Fix what they find.
3. ONE elevated Mac sweep: before→after counts against §14.4, and the survival set checked by name.
4. Regenerate the report and show it to the operator.
5. Commit, merge, push.

## 5. Queue (unchanged from HANDOFF-ROUND6.md §5)
Windows + Linux stricter noise rounds (investigator's chair), round-5 carry-overs, audit low items, knowledgeC person-act streams.
- **D1 DELETED** (operator 2026-11-14): matched 0 after the review fix; dead rule removed. Recorded in MODULE-INTELLIGENCE-PASS B5. Committed; 233 noise/identity tests green; CLI rebuilt before the sweep. Sweep script: `/Volumes/exFAT/ForenSight-runs/2026-11-14-round7/sweep/run.sh` (case 2026-CF-1117, operator runs with sudo).
- **SWEEP FROZE** at Document Text (items=34889): pre-pass hash had no per-file deadline; threads blocked in open/pread (likely iCloud dataless files). Fix builder launched: skip dataless + non-regular files everywhere in extraction (no iCloud download), per-file deadline on pre-pass hash. Sample: `2026-11-14-round7/sweep/stuck-sample.txt`. Rerun the sweep after the fix.
- **Hang FIXED** (uncommitted→committed below): dataless + non-regular files skipped with counts; 120s deadline on identity hash; process-wide `setiopolicy_np` materialize-off in ScanRunner (no read can trigger an iCloud download). 435/435 tests. Real host $HOME: 353 dataless not read, exits 0. Note: 12 Nov sweep had OCR'd dataless CloudDocs files (silent iCloud download) — now impossible. NEXT: operator reruns run.sh.
- **SWEEP DONE** (2026-CF-1117, `/Volumes/exFAT/ForenSight-runs/2026-11-14-round7/sweep/`): exit 0, 23m16s (12 Nov: 63m53s). facts.json 213,014 → 98,643. Spotlight 99,315 → 36,557 (survival set intact: where-froms 313, last-opened 5,295, messages/calls/contacts/calendar/chatSessions unchanged). FSEvents 70,178 → 6,861; survival rows "lost" because macOS RESET the fseventsd store between runs (12 Nov ids 0x084e…–0x10e1…, 675 logs; now 0x0007…–0x0039…, 127 logs; 0 of 5,883 lost rows' source logs exist) — replay test asserts the names survive the rules. VM 3 rows (`/Volumes/APFS` excluded by scan-only-selected-volume; 7 when targeted). Live Memory 0 = run.sh lacked `--capture-ram` (12 Nov had it). template.html rebuilt with `build:next` (NOT `build` — that is the old shell). Report: `report-r7.html`.
- **Open (pre-existing on main, not round 7):** (1) PII Hit 14.5k → 25.8k: pathless (Spotlight) hits group per fact (`WhereKey` → `fact:<index>`, round 5) so one phone in 382 records = 780 hits; §2c says one value per sub-artifact. (2) App Intents (macos.artifacts, from 07491ff) = 6,526 rows, never through the relevance pass.
