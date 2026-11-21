# Handoff — report redesign round, part 3 (2026-11-22)

> **START HERE (new chat):** read, in order:
> 1. CLAUDE.md
> 2. `docs/REPORT-REDESIGN-PRINCIPLES.md`: the operator's 56 rules plus the §5 agent checklist. This is the spec for every screen. Add a rule there in the same session whenever the operator settles one.
> 3. `docs/WRITING-STANDARD.md`. Note the spelling: **artifact**, never "artefact"; every other word stays British.
> 4. This file.

## 0. What the operator asked for next (2026-11-22)

The main complex screens are done: **Dashboard, Evidence Map, Timeline (Chapters only), Correlated Findings**. The principles file holds everything learnt from them.

**Task A — every other module and screen, laptop reports.** Walk each remaining screen and apply the principles the same way. Do not wait for the operator to point out each defect. Analyse, decide and build.
- Spawn Sonnet agents (`report-frontend`, plus `collector-dev` / `analyzer-dev` for C# wording), one area each.
- Keep file ownership disjoint so agents never edit the same file at once (§3).

**Task B — the phone reports.** Do the same for the **Android** and **iPhone** reports, covering the phone-only screens and every shared screen as it renders for a phone.

**Working rules for both:**
- Fix, don't test. Compile-check only (`cd src/report-template && npm run build:next`; `dotnet build ForenSight.sln -c Release` for C#). **No `npm test` / `dotnet test`, review or audit until the operator says everything is done.** Tests, review and audit are batched at the end (§5).
- Screenshot the states yourself and fix what you would flag before handing over (rules 17 and 43). Interactive changes are driven with real CDP clicks, wheel and keys.
- Opus orchestrates and checks screenshots. Sonnet agents code.
- Commit named paths only, one commit per change, tests separate from code. Author Priyanshu Malik, **no Co-Authored-By trailer**. Run `git pull --rebase --autostash` before every push.
- Do not copy `template.html` into `src/ForenSight.Core/Resources/` until the operator approves.
- At every hand-over, open **all three** laptop reports in Brave, and the two phone reports when phone work changed.
- Start replies that report a result with "Hey Priyanshu,".

## 1. Screens and their state

| Screen | Route / file | State |
|---|---|---|
| Dashboard | `screens/dashboard.js`, `dash/*` | Done (rounds 1–2) |
| Evidence Map | `screens/constellation*.js` | Done (this round, §2) |
| Timeline | `screens/story.js` (Chapters only) | Done |
| Correlated Findings | `screens/correlation*.js` | Done; hairlines between findings, moving chevrons on strip arrows |
| **System Summary** | `screens/machine.js`, `machine-net.js` | **To do** |
| **User Activity** | `screens/activity.js` | **To do.** Rankings by run count were done earlier; the rest of the screen still needs its pass. |
| **Network Activity** | `screens/network.js`, `machine-net.js` | **To do.** Only the two-column map cap is done. Carries descriptions and control hints ("Drag a node…") and raw labels (rule 4). |
| **Media Gallery** | `screens/gallery*.js` | **To do.** The glued-email fold is done. |
| **Critical Findings** | `screens/critical.js` | **To do.** `#/critical/<n>` landing is done. |
| **Malware Detection** | `screens/malware.js` | To do |
| **Search** | `screens/search*.js` | To do |
| **Scan Integrity** | `screens/integrity.js` | To do (module ids already replaced) |
| **Artifact pages** | `views/page.js`, `views/table.js`, `views/drawer.js`, all 24 `views/archetypes/*.js` (In Context, web-journey, persistence-board, execution-ledger, conversation, people, calendar, screen-time and the rest) | **To do: the biggest area.** For example, hit pages still show raw enum chips (`CREDIT_CARD`, `EMAIL_ADDRESS`) and long caveat text. |
| **Phone: Device Summary** | `screens/device.js` | To do (Task B) |
| **Phone: Call Logs** | `screens/calls.js` | To do (Task B) |
| **Phone: Call Network** | `screens/call-network.js` | To do (Task B) |
| **Phone: Financial Activity** | `screens/money.js` | To do (Task B) |
| Phone: shared screens | Dashboard, Evidence Map, Timeline, Correlated Findings, Gallery and artifact pages as they render for a phone | Check after the laptop changes land (Task B) |
| GUI (Avalonia) | `src/ForenSight.Gui` | Not in scope unless the operator asks |

**Suggested agent split for Task A** (disjoint files):
1. System Summary + Network Activity: `machine.js`, `machine-net.js`, `network.js`.
2. User Activity: `activity.js`.
3. Media Gallery + Critical Findings + Malware Detection: `gallery*.js`, `critical.js`, `malware.js`.
4. Search + Scan Integrity: `search*.js`, `integrity.js`.
5. Artifact pages: `views/page.js`, `table.js`, `drawer.js`, `views/archetypes/*`. Split into two agents by archetype if it is too big.
6. C# wording for anything the front end cannot fix: `collector-dev`, `src/ForenSight.Modules` only.

Task B runs after Task A lands, so phone agents build on the new shared screens: one agent for the four phone screens, one for the shared screens on phone payloads.

**Procedure per screen** (principles §3): see every state on all OSes → interrogate every element → classify (Keep / Reword / Make Specific / Add Intelligence / Merge / Move / Delete) → build → screenshot → fix. For these screens the operator wants the redesign **applied directly**, not proposed first.

## 2. State at handoff

All work is pushed on `main`, about 53 commits since `65c5228`.

### Sample reports
- Payloads (do not edit): `/Volumes/exFAT/ForenSight-runs/wording-check/final/{win/windows,mac/mac,linuxd/linux,ip/iphone,and/android}.html`
- Latest rebuilt laptop reports: `/Volumes/exFAT/ForenSight-runs/wording-check/r8/{windows,linux,mac}.html`
- Rebuild and reinject:
  ```bash
  cd src/report-template && npm run build:next && cd ../..
  W=/Volumes/exFAT/ForenSight-runs/wording-check; O=$W/r9; mkdir -p $O
  for p in win/windows mac/mac linuxd/linux ip/iphone and/android; do python3 -I tools/ui-next/reinject.py $W/final/$p.html src/report-template/dist-next/template.html $O/$(basename $p).html; done
  open -a "Brave Browser" $O/windows.html $O/linux.html $O/mac.html
  ```
- The samples were scanned by an older scanner, so C# wording changes do not show in them. Front-end fixes do.
- A Mac sweep that contains the glued-email PDFs: `/Volumes/exFAT/ForenSight-runs/2026-11-12-mac-sweep/2026-CF-1112/report.html`.

### Drivers (headless Brave over CDP)
- Generic screenshot driver: `$W/r3/driver/shot.mjs <report> <outdir> <prefix> <hash>[,<hash>] [js]`.
- The harness used this round is copied to `$W/driver-r4/` (set `R=<report dir>` for `land.mjs` / `pg.mjs`):
  - `h.mjs`: open, click, clickSel, wheel, key, shot.
  - `r8.mjs`: opens Evidence Map cards.
  - `pg.mjs`: wheel paging.
  - `land.mjs`: Open in Table landing.
  - `fade.mjs`: samples the backdrop and page dim per frame.
  - `dump.py`: decodes payload facts.
- The external SSD (`/Volumes/exFAT`) must be mounted.

### Built this round (operator reviewed most in the reports)

**Evidence Map**
- **Artifact panel:**
  - Order: the Artifact type · Module line, then a one-line explanation for jargon names (`screens/constellation-headline.js` `JARGON`), then a headline in the fewest words.
  - Headlines exist for all 128 artifact types (`headlineOf`), for example "Discord", "VeraCrypt" or a MAC address, never a module id.
  - The time shows once.
  - Correlated findings show as compact rows from `buildCards`.
  - All Fields is open, with event XML decoded into labelled rows.
  - Previous/Next sit at the bottom.
  - Open in Table lands on the row.
  - Removed: chips, the risk card, the description card, stat tiles and the Open Artifact button.
- **Map:**
  - Returning opens the fitted overview; an empty click zooms out.
  - The wheel steps through every module.
  - Card pager: 7 cards per page; the wheel pages by 7 and keeps the open list.
  - Unscored is grey; filters show exact tiers; counts are merged (rule 37, period counts too).
  - The Analysis card is glass, built from `buildCards`, real reasons (open the Dashboard reason) and real Critical items (open `#/critical/<n>`).
  - Removed: the Legend, the search-card chips and the time-card footnotes.

**Whole report**
- Side panels span the full height, and an outside click closes any card.
- One backdrop and dim across hand-overs, with no fade (`views/drawer.js`, `shell/kit.js`).
- Medium is yellow `#eee617`; High is orange-red `#ff6f1c` (UI.md updated).
- Finding refs and rule ids are hidden everywhere (`isHiddenField` in `modules/field-labels.js`).
- Module ids are replaced by names (`shell/names.js` fallback table).
- "Artifact" spelling across the front end, the C# strings, the tests and the manual.
- The network map shows at most two columns.
- Glued email variants fold into the real address (`gallery-model.js` `setEmailCanon`).

**C#**
- Explanatory field values shortened to one neutral line (`5d4648e`, 23 files).
- The email matcher cuts glued words (`a2569f3`, `PiiEngine.cs`).
- PDF extraction already uses `ContentOrderTextExtractor` (`2286285`).

## 3. Open items (not blocking)
- **Tests (batched at the end):**
  - Known stale pins: `test/correlation-display.test.mjs`.
  - C# title and step tests: CorrelationEngineSmokeTests:36, CorrelationAccountAbuseTests:22, CorrelationP2B3Tests:514/523/532, CorrelationP2B1Tests:226, CorrelationP2B4Tests:368, CorrelationLayersTests:73.
  - Field-value rewrites: AntiForensicsTorVpnTests:111-112, EncryptionCorroborationTests:45, CloudSyncCollectorTests:121, SqliteDeletedRecordsDecoderTests:612/625/626, and the Linux deleted-file tests on `path_note`.
  - New `PiiEmailGlueTests.cs`, never run.
  - The wording test now bans "artefact".
  - Task A round (2026-11-22) C# wording and PII changes, expected stale (not run): AntiForensicsTorVpnTests:111, AuthenticodeVerifierTests:74, MacAppUsageTests:261-262, SqliteDeletedRecordsDecoderTests:466-467, RamAcquisitionModuleTests:452, PdfPageRenderTests:183, SelfExecutionFootprintTests:42,46, WindowsArtifactsPhase1bTests:522, AuditFixTests:41, ActiveNetworkSweepTests:202/312/402, ContentIdentityTests:205, WalletDeepParseTests:342, ArchiveConcealmentTests:76, CancelledScanFootprintTests:10 (maybe), LiveIocAnalyzerTests:44/111, KeywordHashAnalyzerTests:424, CorrelationVerdictTests:59 (Caveat now empty), and possibly PiiEngineFixRoundTests / PiiHexGuidCryptoTests:101 / IP-version and Solana fixtures (PII shape rules in 077bda9d).
- **Delete the `ShortNames` array** in `CorrelationTable.cs` after the tests are updated.
- **Email collapse trade-off:** a real alias `john.doe@x.com` next to `doe@x.com` in one text folds into the shorter address. The operator has not decided whether to keep this.
- **Glued-email fold in tables:** the PII Hit tables learn addresses only from Keyword Hits; the Gallery learns from every module.
- **Scan Activity Log wording:** text with emphasis capitals (READ-ONLY, NOT) sits next to frozen prefixes and was left alone.
- **Triage Assessment caveat:** the `CorrelationVerdict.Caveat` constant ("A low score does not show…") is still there.
- **Archetype views:** the "Linked to a Finding" flag is kept.
- **Dashboard:** the Scan Activity, Integrity and Malware cards stretch to row height with 30–66 px of empty space at the bottom.
- **Correlation:** shared-hash and shared-session topic links are not exercised by the samples.

## 4. Paste-ready agent brief header (agents die with the chat)

```
You are working in the ForenSight repo at /Users/priyanshu/Desktop/Forensic Tool/ForenSight, report front end under src/report-template/src/next. Read CLAUDE.md, docs/REPORT-REDESIGN-PRINCIPLES.md (all 56 rules + §5 checklist) and docs/WRITING-STANDARD.md (spell "artifact"; otherwise British). Operator's redesign round: apply the principles to your screen directly — analyse every element and state, delete/merge/reword/make specific, then build. Compile-check only (`cd src/report-template && npm run build:next`), NO tests, do not copy template.html into Resources. You own ONLY these files: <list>. Another agent owns other files; do not touch them; pull before every commit. Commit only named paths, one commit per change, author Priyanshu Malik, NO Co-Authored-By/Claude trailer; `git pull --rebase --autostash` before push; push to origin main. One-line code comments only. Reinject with `python3 -I tools/ui-next/reinject.py /Volumes/exFAT/ForenSight-runs/wording-check/final/{win/windows,mac/mac,linuxd/linux,ip/iphone,and/android}.html src/report-template/dist-next/template.html <out under /Volumes/exFAT/ForenSight-runs/wording-check/<your-dir>/>`, check every state with headless screenshots and real CDP click/wheel/key events (harness: /Volumes/exFAT/ForenSight-runs/wording-check/driver-r4/h.mjs), fix what you would flag yourself, do not open Brave. Report commit hashes, a table of element → change → rule, and screenshot paths. Simple professional English, insight at first glance, no duplication.
```

## 5. End of the round (when the operator says everything is done)
1. Fix every stale test listed in §3, then run the CI filter on Mac, Windows and Linux, per the cross-OS memory.
2. Run one code review and one security audit over the whole round's diff.
3. Copy `dist-next/template.html` into `src/ForenSight.Core/Resources/template.html` and commit.
