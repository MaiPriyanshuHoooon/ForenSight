# Handoff — report redesign round, part 6 (2026-11-22)

> **START HERE (new chat):** read, in order:
> 1. CLAUDE.md
> 2. `docs/REPORT-REDESIGN-PRINCIPLES.md`: the operator's 61 rules plus the §5 agent checklist. This is the spec for every screen. Add a rule there in the same session whenever the operator settles one.
> 3. `docs/WRITING-STANDARD.md`. Spell **artifact**, never "artefact"; every other word stays British.
> 4. This file. Order of work: §1 (content labels) and §2 (three decided fixes) in parallel → operator review in Brave → §7 end of round (tests, review, audit, Resources copy). The operator has **already approved** running §7 once §1 and §2 are reviewed.

## 0. Where the round stands

- **Done and operator-reviewed:** Dashboard, Evidence Map, Timeline, Correlated Findings, and every Task A screen (System Summary, User Activity, Network Activity, Media Gallery, Critical Findings, Malware Detection, Search, Scan Integrity, artifact pages).
- **Done in part 5 (2026-11-22), shown to the operator, no defects raised except §1:**
  - §1 of part 4: one-line table cells (rule 57), gallery values-only tiles merged by value set with a per-file lightbox list (rule 58), page head with description under the title and switcher in the title row (rule 59), top bar no longer overflows, card views wrap.
  - Task B, phone reports: Device Summary, Financial Activity, Call Logs, Call Network, phone archetypes (Conversation, People, Lifespans, Screen Time text), phone Dashboard, and every shared screen on phone payloads (one artifact count everywhere, plain phone correlation sentences, spyware check on Malware Detection, iPhone on Scan Integrity, Search no longer matches "encrypted backup").
  - C#: `ChromiumBrowserCollector.StateLabel` short state lines; `ScanSettings.cs:163` short settings note. Both show only after a new scan.
- HEAD at writing: see `git log`; all pushed on `main`. Latest reports: `/Volumes/exFAT/ForenSight-runs/wording-check/r10/` (all five). `template.html` is **not** in `src/ForenSight.Core/Resources/` yet — that is §7 step 3.

## 1. Content labels on every one-line artifact name (rule 60) — operator, 2026-11-22

**Symptom:** Evidence Map sub-module nodes and lists for WhatsApp show just "WhatsApp" for each row. WhatsApp Messages should show the message; WhatsApp Calls who called and whether it was incoming, outgoing or missed. Messages & Calls → Call Log shows "Phone" instead of the number and the direction. Same defect class on every module.

**Wanted:**
- Messages (SMS, WhatsApp, any chat): sender or recipient + the message text, e.g. "Jagriti: sent the tickets for Saturday". Long bodies become one **summary line** keeping only what needs telling (who, what, amount, link host, code) — not a raw cut of the first 80 characters. Full text stays in the drawer.
- Calls (Call Log, WhatsApp Calls, FaceTime): name or number + direction + duration, e.g. "Papa New · Missed incoming" / "+91 82218 58124 · Outgoing · 4m 12s".
- Every other sub-artifact: the fewest words that state what the row is (rule 44), never the app or module name alone.

**Where:** `src/report-template/src/next/screens/constellation-headline.js` — `BY_SUB` maps artifact type → headline. It has **no phone entries**, so phone rows fall back to the app name. The same headline feeds `screens/constellation-detail.js` and `views/drawer.js`, so one fix lands on the map, its lists and the drawer headline.

**How:**
1. With `facts()` from `driver-r4/dump.py` (import it, never pass a payload path), list every artifact type on all **five** payloads whose headline is empty, equals the module/app display name, or equals the artifact-type name. That list is the work list; record counts in the commit message.
2. Add `BY_SUB` entries from each type's own fields (find the real field names in the payloads: sender, body/text, direction, call type, duration, number, contact name).
3. Summary line: deterministic, no network, no model. Collapse whitespace, drop greetings/filler, URLs to their host, keep amounts/codes/numbers, stop at the first sentence end; if still long, cut at a word boundary near ~90 characters. Only this summary may end in "…" (rule 60 supersedes rule 5 for message bodies); key values (amount, number, code) must never be the part cut off. Put the helper in `constellation-headline.js`, used by every message-like type.
4. Check on both phone reports and the three laptop reports: Evidence Map node hover, the map's side list, the drawer headline, Timeline rows that reuse the headline.

**Suggested agent:** one agent owns `constellation-headline.js` (+ `constellation-detail.js` if the list needs layout room). It must not touch `views/drawer.js` beyond calling the headline.

## 2. Three decided fixes — operator, 2026-11-22

1. **Leftover extension names (operator chose the recommendation).** "Edge Copilot Bridge" shows under Chrome because a leftover Chrome Preferences entry borrowed the name from Edge's manifest of the same id. Fix in C#, `ChromiumBrowserCollector`: never resolve a name across browsers; a leftover entry with no manifest in its own profile shows its extension id as the name, with the state line "Leftover settings only, no files on disk". `dotnet build ForenSight.sln -c Release`. Front end needs no change.
2. **Medium and Low tiles open their findings (operator chose the recommendation).** Device Summary Risk Summary tiles: Critical and High open Critical Findings (as now); Medium and Low open **Search filtered to that severity**. If Search has no severity filter in its route, add one (`#/search?sev=medium`) in `screens/search.js`, landing on the results (rule 9). Files: `screens/device.js`, `screens/search.js`.
3. **One severity count: unique findings (rule 61).** Do not keep both 422 and 244. Every severity count shows the deduplicated count Critical Findings uses: phone hero meters ("High matches 422 of 2,003"), hero headline ("2 High Findings"), Priority Findings header ("422 High · 1,031 Medium"), Device Summary tiles (423 High). Take the count from the same function as `screens/critical.js` (export it if needed) so the numbers cannot drift (rule 37). Check the laptop Dashboard for the same class (lens meters are scores — leave them; any raw match count beside a severity goes). Files: `dash/verdict.js`, `dash/phone.js`, `screens/dashboard.js`, `screens/device.js`, `screens/critical.js`.

**Suggested split:** agent A = §1; agent B = §2.2 + §2.3 (front end, owns device.js, search.js, critical.js, dash/*, dashboard.js); agent C (or B after) = §2.1 C#.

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
- **Part 5 carry-overs:**
  - Device Summary timeline zooms on Ctrl+wheel only and has no double-click reset (shared chart helper in `evkit.js`); every other chart zooms on the plain wheel (rule 10). Fix the helper, check every chart that uses it.
  - Calendar and Screen Time archetypes are not reachable on either phone payload; only checked on Mac data.
  - iPhone Contact Interactions show raw bundle ids (`com.airbnb.app`); optional C# display map in the iPhone collector.
  - Body/preview/snippet text in `doc-reader`, `content`, `evidence-chain`, `conversation`, `event-timeline` still ends in "…" (kept so cards do not grow without limit); with rule 60 these should use the §1 summary helper instead of a raw cut.
  - Extension state and settings-note C# strings show only after a new scan; the sample payloads still carry the old long text.
- **Tests added by part 5 work that need writing:** `collectedTotal` (dash/counts.js), the phone correlation sentences in `modules/correlation-display.js` (PH1–PH31 subset), Search `blobOf` excluding acquisition labels, `shell/names.js` mobile module names, the phone hero headline tier choice.
- **Tests (batched at the end), known stale:**
  - `test/correlation-display.test.mjs`; the wording test now bans "artefact".
  - Correlation title/step tests: CorrelationEngineSmokeTests:36, CorrelationAccountAbuseTests:22, CorrelationP2B3Tests:514/523/532, CorrelationP2B1Tests:226, CorrelationP2B4Tests:368, CorrelationLayersTests:73.
  - Earlier field-value rewrites: AntiForensicsTorVpnTests:111-112, EncryptionCorroborationTests:45, CloudSyncCollectorTests:121, SqliteDeletedRecordsDecoderTests:612/625/626, the Linux deleted-file tests on `path_note`; new `PiiEmailGlueTests.cs`, never run.
  - Task A C#: AuthenticodeVerifierTests:74, MacAppUsageTests:261-262, SqliteDeletedRecordsDecoderTests:466-467, RamAcquisitionModuleTests:452, PdfPageRenderTests:183, SelfExecutionFootprintTests:42,46, WindowsArtifactsPhase1bTests:522, AuditFixTests:41, ActiveNetworkSweepTests:202/312/402, ContentIdentityTests:205, WalletDeepParseTests:342, ArchiveConcealmentTests:76, CancelledScanFootprintTests:10 (maybe), LiveIocAnalyzerTests:44/111, KeywordHashAnalyzerTests:424, CorrelationVerdictTests:59 (Caveat now empty), and possibly PiiEngineFixRoundTests, PiiHexGuidCryptoTests:101, IP-version and Solana fixtures.
  - Front-end display maps added in Task A (names.js aliases, field-labels confidence/enum/Spotlight maps, critical.js list names) need tripwire tests against the C# ids (principles §3 step 6).

## 6. Paste-ready agent brief header (agents die with the chat)

```
You are working in the ForenSight repo at /Users/priyanshu/Desktop/Forensic Tool/ForenSight, report front end under src/report-template/src/next. Read CLAUDE.md, docs/REPORT-REDESIGN-PRINCIPLES.md (all 61 rules + §5 checklist) and docs/WRITING-STANDARD.md (spell "artifact"; otherwise British; no developer references such as Gateway #, §, CLAUDE.md; easy words — "checked", not "probed"). Operator's redesign round: apply the principles to your screen directly — analyse every element and state, delete/merge/reword/make specific, then build; do not propose first. Never remove an alternate view built for readability without asking. Compile-check only (build below), NO npm test / dotnet test, do not copy template.html into Resources. Small interaction checks with real CDP clicks, drag, wheel and keys are expected.
You own ONLY these files: <list>. Other agents edit other files in the SAME working tree at the same time: do not touch their files; NEVER run git pull, stash or rebase; `git add <your paths>` (never -a), commit, `git push origin main`; if the push is rejected, stop and report. One commit per change, author Priyanshu Malik, NO Co-Authored-By/Claude trailer. One-line code comments only.
Build to your own folder: from src/report-template run `npx vite build --config vite.next.config.js --outDir /Volumes/exFAT/ForenSight-runs/wording-check/<your-dir>/dist` (output next.html). Reinject from repo root: `python3 -I tools/ui-next/reinject.py /Volumes/exFAT/ForenSight-runs/wording-check/final/<payload>.html <your-dir>/dist/next.html <your-dir>/<name>.html` for payloads win/windows, mac/mac, linuxd/linux, ip/iphone, and/android. Payloads under final/ are READ-ONLY; never pass a payload path to driver-r4/dump.py (it overwrites its argument) — import its facts() instead. Check every state with headless screenshots and real events (harness: /Volumes/exFAT/ForenSight-runs/wording-check/driver-r4/h.mjs; shot driver r3/driver/shot.mjs); fix what you would flag yourself; do not open Brave.
Report: commit hashes; a table of element → change → rule; shared-file changes you need (exact); C# changes you need (file + string); screenshot paths. Simple professional English, insight at first glance, no duplication.
```

## 7. End of the round — APPROVED by the operator (2026-11-22); run after §1 and §2 are reviewed
1. Fix every stale test in §5 and add the display-map tripwires, then run the CI filter on Mac, Windows and Linux, per the cross-OS memory.
2. Run one code review and one security audit over the whole round's diff.
3. Copy `dist-next/template.html` into `src/ForenSight.Core/Resources/template.html` and commit.
4. Commit and push; update `docs/WHATS-LEFT.md` (it was last refreshed 2026-08-17 and is stale).

## 8. What is left after this round (for planning the next chats)

1. **Release gate:** cross-OS CI filter on Mac, Windows laptop and Linux VM before any tag (memory: Mac-green hid 16 failures in v0.9.6); one tag build only (paid CI). New module ids need the production entitlements resealed.
2. **Forensic Relevance pass back-fill:** every row still open in `docs/MODULE-INTELLIGENCE-PASS.md` (macOS Unified Logs is the named example in CLAUDE.md) against all eight global standards (parallel scan, performance, noise, brief, correlation projection, content identity, wording, real-host verification), then ONE final elevated sweep per OS.
3. **Priority build list** (`docs/PRIORITY-BUILD.md`): X2 `--target` still reports the examiner's machine for Live/IoC; the Windows and macOS rows below it. The Encrypted-Content Sweep gateway is still awaiting the operator.
4. **Feature ledger** (`docs/WHATS-LEFT.md`, `docs/CAPABILITY-GAPS.md`): refresh the counts first (last 2026-08-17: 104 to build, 11 must-fix).
5. **Desktop GUI:** apply the same redesign principles and writing standard to the Avalonia screens (the report round did not touch them).
6. **Finishing phase** (memory "Finishing tasks"): app icon, splash screen tied to real init, cross-OS signed packaging and EDR/AV compatibility (sign, never evade), ship as ForenSight.exe/.app, THIRD-PARTY-NOTICES.txt, no Avalonia.Diagnostics in release.
