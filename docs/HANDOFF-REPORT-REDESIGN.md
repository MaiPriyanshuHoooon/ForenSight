# Handoff — report redesign round, part 4 (2026-11-22)

> **START HERE (new chat):** read, in order:
> 1. CLAUDE.md
> 2. `docs/REPORT-REDESIGN-PRINCIPLES.md`: the operator's 59 rules plus the §5 agent checklist. This is the spec for every screen. Add a rule there in the same session whenever the operator settles one.
> 3. `docs/WRITING-STANDARD.md`. Spell **artifact**, never "artefact"; every other word stays British.
> 4. This file. Then do §1 (three fixes) before Task B (§2).

## 0. Where the round stands

**Update 2026-11-22 (part 5):** §1 (all three) and Task B (all four agents) are built, pushed and awaiting operator review in Brave. Latest reports: `/Volumes/exFAT/ForenSight-runs/wording-check/r10/`. Open items added by this pass:
- **Extension name:** "Edge Copilot Bridge" is grouped under Chrome. It is a leftover entry in Chrome Preferences that took its name from the Edge manifest. A collector fix (show the id for leftover entries) awaits the operator.
- **Medium/Low tiles:** these Risk Summary tiles on Device Summary are not clickable, because no screen lists Medium or Low findings.
- **Timeline zoom:** Device Summary's timeline zooms on Ctrl+wheel only and has no double-click reset (shared chart helper).
- **Phone-only views not seen:** Calendar and Screen Time are not reachable on either phone payload.
- **Bundle ids:** iPhone Contact Interactions show raw bundle ids (com.airbnb.app). An optional C# display map would fix it.
- **Two High counts:** Critical Findings counts 244 deduplicated High findings, while the Dashboard meter says 422 High matches.
- **New C# strings:** the extension state (`ChromiumBrowserCollector.StateLabel`) and the scan settings note (`ScanSettings.cs:163`) show only after a new scan.

- **Done and operator-reviewed:** Dashboard, Evidence Map, Timeline (Chapters), Correlated Findings.
- **Done in Task A (2026-11-22), operator reviewed in Brave:** System Summary, User Activity, Network Activity, Media Gallery, Critical Findings, Malware Detection, Search, Scan Integrity, artifact pages (page head, Table, drawer, all archetype views). The operator found the defects in §1; everything else in Task A stands.
- **C# done in Task A:** PII shape rules (`077bda9d`: cards need Luhn/boundaries, passports need a label, version strings are not IPs, failed-checksum crypto Low, Brave Wallet token lists dropped); analyser wording (`cafd9c36`); collector/Core wording (3 commits) and the plain-English sweep (`605a1028`: no "probed", "enumerate", "emitted", tool or API names; no Gateway/§/CLAUDE.md in any string). The sample payloads come from the older scanner, so these show only after a new scan.
- All work is pushed on `main` (HEAD `876f58a0` at writing, ~120 commits since `65c5228`). `template.html` is **not** copied into `src/ForenSight.Core/Resources/` yet — wait for operator approval.

## 1. Fix first (operator, 2026-11-22) — before Task B

### 1.1 Table cells overflow every table (rule 57)
- **Symptom:** in every artifact Table view (example: Browser Data → Browsing History), long values show at full length. They spill into the next row and overlap its text, and rows grow tall for one long value.
- **Wanted:** one line per cell at a fixed row height, ending in "…" when longer than the column. Full value in the hover and the drawer.
- **Cause:** the Task A artifact-page agent made table cells wrap (rule 5) and set row height per table from the longest cells, capped at 3 lines (`afb42337`, `views/table.js` + `views/views.css`). Wrapped text past the cap overflows because the virtualised rows have a fixed height.
- **Fix:** in `views/table.js` / `views/views.css`: `white-space: nowrap; overflow: hidden; text-overflow: ellipsis` on cells, one fixed row height, `title` (or the existing hover card) carrying the full value. Remove the per-table tall-row logic. Check every table on all three laptop reports (walk each sidebar module page; the survey driver `a5/drv/survey.mjs` lists them), and the phone reports.
- Rule 5 still applies to headlines, cards and panels — do not add "…" anywhere else.

### 1.2 Media Gallery (rule 58 and rule 55)
1. **Glued email is back.** `mallikpriyanshu03@gmail.com` again shows joined to words that sit far away on the PDF page (the address is at the right edge, the glued word at the end of the page).
   - Front-end fold: `setEmailCanon` in `screens/gallery-model.js`, called from `next/app.js:63` over `MERGED_HIT_SUBS`. Check whether the Task A per-picture grouping (`3f90f0e`, `1571db2`: keys pictures on image bytes) now builds tiles from values that bypass the canonical fold — likely regression point.
   - Root cause is the PDF text order: runs far apart on the page are joined with no space. Fix at the source in C#: the PDF extractor (`ContentOrderTextExtractor`, see `2286285`) should insert a space or newline between text runs separated by a large horizontal gap or a line change. The matcher already cuts glued words (`a2569f3`, `PiiEngine.cs`); keep both.
   - Verify on the Mac sweep that holds the glued-email PDFs: `/Volumes/exFAT/ForenSight-runs/2026-11-12-mac-sweep/2026-CF-1112/report.html` (reinject it).
2. **Merge pictures by matched value.** Byte-identical copies are already one tile. Also merge pictures that hold the **same matched value set** even when the images differ (same PAN on several photos/scans) into one tile; the other pictures are listed as further locations in the lightbox.
3. **Values only, all of them.** A tile shows only the matched values, without the type label ("7548 9274 6939", not "Aadhaar Number 7548 9274 6939"), and lists **every** value, not "2 more matches". Keep tile heights in a row equal (rule 12): wrap values, let the row take the tallest tile.
- Files: `screens/gallery.js`, `gallery-model.js`, `gallery.css`, `views/lightbox.js`; C# PDF extractor under `src/ForenSight.Modules` (search `ContentOrderTextExtractor`).

### 1.3 Artifact page head (rule 59)
- **Description line back under the title.** Task A (`134b0998`, `views/page.js`) moved the one-line description of the artifact type into the "About This Artifact Type" card. Put that one line back directly under the artifact-type title, and **delete the About This Artifact Type card** (its `shows` / `matters` text is no longer shown on the page).
- **View switcher in the title row.** The view toggle (Ledger / In Context / Matches Gallery / Spec Sheet / Table) currently sits on its own row above the content (the "view bar", `236d7e3`). Move it into the title row, right-aligned beside the title, so it takes no extra row. Keep the table search and Download where they fit best on the same line as the content controls; no new empty row.
- Files: `views/page.js`, `views/views.css` (and wherever the view bar is built). Check every sidebar module page on all five reports, including narrow widths.

## 2. Task B — the phone reports

Do the same pass for the **Android** and **iPhone** reports: the four phone-only screens and every shared screen as it renders for a phone payload. Apply the principles directly (analyse, delete/merge/reword/make specific, build) — the operator does not want proposals first.

| Screen | Files | Notes |
|---|---|---|
| Device Summary | `screens/device.js`, `dossier.css` | Reads `caveat` from the verdict — now empty (`CorrelationVerdict.Caveat = ""`); hide the row when empty |
| Call Logs | `screens/calls.js` | |
| Call Network | `screens/call-network.js` | Graph rules 10, 29, 39, 49, 52 |
| Financial Activity | `screens/money.js` | |
| Shared screens on phone payloads | Dashboard (`dash/phone.js`), Evidence Map, Timeline, Correlated Findings, Media Gallery, Critical Findings, Search, Scan Integrity, artifact pages and archetypes (Conversation, People, Calendar, Lifespans and Screen Time are reachable only on phone data — they were never seen in Task A) | Check after §1 lands |

**Suggested agent split** (disjoint files): (1) Device Summary + Financial Activity; (2) Call Logs + Call Network; (3) phone-only archetypes (conversation, people, calendar, lifespan, screen-time) + `dash/phone.js`; (4) one agent walking every shared screen on both phone reports, reporting defects per file to the orchestrator, who routes them (the shared files have no owner otherwise).

Payloads: `/Volumes/exFAT/ForenSight-runs/wording-check/final/{ip/iphone,and/android}.html`.

## 3. Working rules (both §1 and §2)

- **Fix, don't test.** Compile-check only: `cd src/report-template && npm run build:next`; `dotnet build ForenSight.sln -c Release` for C#. No `npm test` / `dotnet test`, review or audit until the operator says everything is done. Small interaction checks are expected (headless CDP clicks, drag, wheel, Esc, Back) — run them without asking.
- Screenshot the states yourself and fix what you would flag before handing over (rules 17, 43). Opus orchestrates and checks screenshots; Sonnet agents code.
- **Git with parallel agents (learnt the hard way in Task A):** all agents share ONE working tree and one local `main`. **Never `git pull` / `stash` / `rebase` while agents run** — one agent's `pull --autostash` wiped another's uncommitted edits. Each agent: `git add <its paths>` (never `-a`), commit, `git push origin main`; if the push is rejected, stop and report. One commit per change, author Priyanshu Malik, **no Co-Authored-By trailer**.
- **Disjoint file ownership.** Give each agent an explicit file list. Shared files (`screens/evkit.js`, `evidence.css`, `top.css`, `dossier.css`, `graphs.css`, `shell/*`, `modules/*`, `views/*`) get one owner at a time or none; agents report needed shared changes instead of editing.
- **Builds collide** if agents all run `npm run build:next` (one `dist-next/`). Each agent builds to its own folder: `npx vite build --config vite.next.config.js --outDir /Volumes/exFAT/ForenSight-runs/wording-check/<agent-dir>/dist` (output is `next.html`).
- **Payloads are read-only.** Never write under `wording-check/final/`. `driver-r4/dump.py <path>` WRITES its JSON to the path given — never pass a payload path; import `facts()` from it instead (`python3 -I`). A Task A agent overwrote `final/win/windows.html` this way; it was restored (11,986 artifacts). Check counts before trusting a payload: Windows 11,986 · Mac 45,907 · Linux 14,287.
- Never remove an alternate view the operator built for readability (Spec Sheet) without asking. Rule 25 is for views that repeat another *screen*.
- At every hand-over, open **all three** laptop reports in Brave, plus the two phone reports when phone work changed.
- Start replies that report a result with "Hey Priyanshu,".

## 4. Reports and drivers

- Rebuild and reinject all five:
  ```bash
  cd src/report-template && npm run build:next && cd ../..
  W=/Volumes/exFAT/ForenSight-runs/wording-check; O=$W/r10; mkdir -p $O
  for p in win/windows mac/mac linuxd/linux ip/iphone and/android; do python3 -I tools/ui-next/reinject.py $W/final/$p.html src/report-template/dist-next/template.html $O/$(basename $p).html; done
  open -a "Brave Browser" $O/windows.html $O/linux.html $O/mac.html
  ```
- Latest rebuilt reports (after Task A): `$W/r9/`.
- Screenshot driver: `node $W/r3/driver/shot.mjs <report> <outdir> <prefix> "<hash>,<hash>" [js]`.
- Interaction harness: `$W/driver-r4/h.mjs` (open, click, clickSel, wheel, key, shot), `land.mjs`, `pg.mjs`, `fade.mjs`. Task A agents' drivers: `$W/a1/t2.mjs`, `t3.mjs` (map), `$W/a3/gl.mjs` (gallery lightbox), `cf.mjs` (Critical landing), `$W/a5/drv/survey.mjs` (every module page, table + drawer), `int.mjs` (drawer keys, outside click, filter popover).
- The external SSD (`/Volumes/exFAT`) must be mounted.

## 5. Open items and pending decisions

- **Operator decisions pending:** (a) restore the Steps view on Correlated Finding artifact pages? It was removed as repeating the Correlated Findings screen. (b) Reword the licensing refusal text "CLOCK ROLLBACK SUSPECTED" (security text tests match; left as is).
- **Email collapse trade-off:** a real alias `john.doe@x.com` next to `doe@x.com` in one text folds into the shorter address; operator has not decided.
- **Glued-email fold in tables:** PII tables learn addresses only from Keyword Hits; the Gallery learns from every module.
- **Dashboard:** Scan Activity, Integrity and Malware cards stretch with 30–66 px empty at the bottom.
- **Correlation:** shared-hash and shared-session topic links are not exercised by the samples.
- **Archetypes left as is:** graph node labels still cut at 24 characters (IPv6), full value on hover.
- **Delete the `ShortNames` array** in `CorrelationTable.cs` after the tests are updated.
- **Tests (batched at the end), known stale:**
  - `test/correlation-display.test.mjs`; the wording test now bans "artefact".
  - Correlation title/step tests: CorrelationEngineSmokeTests:36, CorrelationAccountAbuseTests:22, CorrelationP2B3Tests:514/523/532, CorrelationP2B1Tests:226, CorrelationP2B4Tests:368, CorrelationLayersTests:73.
  - Earlier field-value rewrites: AntiForensicsTorVpnTests:111-112, EncryptionCorroborationTests:45, CloudSyncCollectorTests:121, SqliteDeletedRecordsDecoderTests:612/625/626, the Linux deleted-file tests on `path_note`; new `PiiEmailGlueTests.cs`, never run.
  - Task A C#: AuthenticodeVerifierTests:74, MacAppUsageTests:261-262, SqliteDeletedRecordsDecoderTests:466-467, RamAcquisitionModuleTests:452, PdfPageRenderTests:183, SelfExecutionFootprintTests:42,46, WindowsArtifactsPhase1bTests:522, AuditFixTests:41, ActiveNetworkSweepTests:202/312/402, ContentIdentityTests:205, WalletDeepParseTests:342, ArchiveConcealmentTests:76, CancelledScanFootprintTests:10 (maybe), LiveIocAnalyzerTests:44/111, KeywordHashAnalyzerTests:424, CorrelationVerdictTests:59 (Caveat now empty), and possibly PiiEngineFixRoundTests, PiiHexGuidCryptoTests:101, IP-version and Solana fixtures.
  - Front-end display maps added in Task A (names.js aliases, field-labels confidence/enum/Spotlight maps, critical.js list names) need tripwire tests against the C# ids (principles §3 step 6).

## 6. Paste-ready agent brief header (agents die with the chat)

```
You are working in the ForenSight repo at /Users/priyanshu/Desktop/Forensic Tool/ForenSight, report front end under src/report-template/src/next. Read CLAUDE.md, docs/REPORT-REDESIGN-PRINCIPLES.md (all 59 rules + §5 checklist) and docs/WRITING-STANDARD.md (spell "artifact"; otherwise British; no developer references such as Gateway #, §, CLAUDE.md; easy words — "checked", not "probed"). Operator's redesign round: apply the principles to your screen directly — analyse every element and state, delete/merge/reword/make specific, then build; do not propose first. Never remove an alternate view built for readability without asking. Compile-check only (build below), NO npm test / dotnet test, do not copy template.html into Resources. Small interaction checks with real CDP clicks, drag, wheel and keys are expected.
You own ONLY these files: <list>. Other agents edit other files in the SAME working tree at the same time: do not touch their files; NEVER run git pull, stash or rebase; `git add <your paths>` (never -a), commit, `git push origin main`; if the push is rejected, stop and report. One commit per change, author Priyanshu Malik, NO Co-Authored-By/Claude trailer. One-line code comments only.
Build to your own folder: from src/report-template run `npx vite build --config vite.next.config.js --outDir /Volumes/exFAT/ForenSight-runs/wording-check/<your-dir>/dist` (output next.html). Reinject from repo root: `python3 -I tools/ui-next/reinject.py /Volumes/exFAT/ForenSight-runs/wording-check/final/<payload>.html <your-dir>/dist/next.html <your-dir>/<name>.html` for payloads win/windows, mac/mac, linuxd/linux, ip/iphone, and/android. Payloads under final/ are READ-ONLY; never pass a payload path to driver-r4/dump.py (it overwrites its argument) — import its facts() instead. Check every state with headless screenshots and real events (harness: /Volumes/exFAT/ForenSight-runs/wording-check/driver-r4/h.mjs; shot driver r3/driver/shot.mjs); fix what you would flag yourself; do not open Brave.
Report: commit hashes; a table of element → change → rule; shared-file changes you need (exact); C# changes you need (file + string); screenshot paths. Simple professional English, insight at first glance, no duplication.
```

## 7. End of the round (when the operator says everything is done)
1. Fix every stale test in §5 and add the display-map tripwires, then run the CI filter on Mac, Windows and Linux, per the cross-OS memory.
2. Run one code review and one security audit over the whole round's diff.
3. Copy `dist-next/template.html` into `src/ForenSight.Core/Resources/template.html` and commit.
