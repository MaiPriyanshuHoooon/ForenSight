# Phone triage — handoff (updated 2026-10-30)

Branch `feature/mobile-triage`. After every finished, tested fix: commit, push the branch, fast-forward
`main` and push it (the operator is the only contributor). Commit as **Priyanshu Malik
<mallikpriyanshu03@gmail.com>**, with no Claude co-author or session trailers. Small commits, and a
regression test for every fix. Show the operator an RFU progress table with percentages from time to
time, and whenever they ask for "progress".

Phone tests: `dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~Mobile|FullyQualifiedName~ScopePhone"`
(131 at handoff, all passing).


## SESSION 2026-10-30 #2 (in progress — newest first)

- **Android Syslogs (`mobile.android.syslogs`, 2026-10-31): built, code-reviewed (all findings fixed) and VERIFIED on the Galaxy M21** (case 2026-CF-0112; counts in `docs/MOBILE-DEVICE-PROGRESS.md`). Committed and pushed (branch and `main`) after the joint iOS + Android security audit (3 iOS findings fixed: phone-planted symlinks are never followed, extraction never overwrites, stock-daemon name reuse is not dropped) and the full suite. The gate also caught a concurrency bug (Android Phone and Syslogs shared one adb server; fixed with BulkOutput on Android Phone). The operator declined the combined Android report (2026-10-31). Next: unified logs work (order item 6).
  - **Open items from this work:**
    - Windows time zones: `FindZone` needs ICU for IANA ids, and `InvariantGlobalization=true` removes it, so zones likely fail on Windows. Syslogs falls back to the phone's `date +%z`; the shared `AdbSystemCollectors.FindZone` is unchanged. Add to the cross-OS check list (needs a Windows host).
    - `facts.json` is JSON Lines, so a run with zero facts writes a 0-byte file, not `[]`. Pre-existing and by design (`ScanRunner.WriteFactsJsonAsync`); any reader expecting an array must handle it.
    - DONE: dev `entitlements.bin` re-sealed with `mobile.android.syslogs` and `mobile.ios.sysdiagnose` (operator-approved, `license reseal-entitlements-dev`), dev pin updated in `Directory.Build.targets`. The PRODUCTION entitlements.bin must be re-sealed with both ids at the release ceremony.
    - Full suite 2026-10-31: 6,271 passed, 3 failed. Fixed the anchor pin; `PiiTimestampFastPathTests` (regex timeout) and `ThumbnailStageTests.MultiFrameGif…` (7 min under load) pass alone. Both are load flakes, add them to the load-tolerant-wait list.
- **Done, pushed (branch and `main`):**
  - Open item 1, the viz hover audit (`1c2a8aa`): every name/number in every phone card has a tooltip.
    `check-phone-report.mjs` now audits it (`hover_audit_untipped_total`: 672 before, 0 after) and hovers each new tip kind. regen8 (`2026-CF-0105-regen8`): 6,847 facts, 0 JS errors.
  - Open item 3, GUI self-elevation (`4d121e5`). Root cause: hosted by the dotnet muxer (`dotnet ForenSight.Gui.dll`), `ProcessPath` is `dotnet`, so the elevated copy ran bare `dotnet` and exited. Fixed with the dll in the relaunch argv, plus a 3 s liveness check that otherwise carries on unprivileged.
    Unprivileged repro confirmed old argv dies and new argv lives; **the root half (click Allow from VS Code) was confirmed by the operator on 2026-10-30.**
- **Android session done** (Galaxy M21 / Android 12, cases 0106–0110). Details and counts are in `docs/MOBILE-DEVICE-PROGRESS.md`.
  - 4 bugs fixed: `1dfc5d2`, `048067b`, `a00c98e`, `10fc439`.
  - Android is VERIFIED for that one phone (`e2998f4`).
  - The bugreport is on the SSD under `android-bugreport-2026-10-30/`.
  - Report: `2026-CF-0110/report.html`.
- **Next:** Phase 5 plan (item 3 below).
- **Phase 5 iOS, PAUSED by the operator mid-task (UNCOMMITTED in the working tree):**
  - **Plan approved:**
    - Android bugreport (Syslogs) is ON by default beside Android Phone (operator change 2026-10-31, supersedes opt-in), and its live run waits until the operator has the phone.
    - Severity: CriticalIoc for a running-process match, High for a historic match, Medium for the unusual-path heuristic.
  - **Built and reviewed twice, each round's fixes applied:**
    - The sysdiagnose parsers, in `mobile/ios/IosSysdiagnose*.cs`, `IosTarLite.cs` and `IosUnifiedLog.cs`. `IosTarLite` stays because System.Formats.Tar throws on a PAX uid of 4294967294.
    - The STIX2 matcher (`analyzers/PhoneIndicators.cs`).
    - The noise rules: `phone-stock-binary`, keyed on `path_class`, and `phone-system-daemon`, keyed on `runs_at_stock_path`. Never key on bundle_id.
    - The `rescue_key` keep-if-scored path in `ScanRunner`.
  - **Indicators:** 19 STIX2 files in `sidecar/mobile/indicators/`, downloaded by the operator. Licences (CC-BY 2.0, MIT, CC-BY 4.0) are recorded in THIRD-PARTY-NOTICES §2.9.
  - **Data:** sysdiagnoses at `/Volumes/exFAT/forensight-phone-runs/iphone-sysdiagnose-2026-10-30/` (2 tarballs plus `extracted/`). They are still on the phone too; keep them there for the live check.
  - **regen9** (`2026-CF-0105-regen9`): 8,154 facts, 0 JS errors, 0 untipped.
    - Shutdown Delays 69, Running Processes 38, App Install History 45, Process Activity 1,134.
    - "No known indicators found (10,978 indicators from 19 files)".
  - **DONE (2026-10-31), still UNCOMMITTED:** the sysdiagnose is now its own module, `mobile.ios.sysdiagnose` ("Sysdiagnose", BulkOutput, registered right after `IosPhoneModule`).
    - **How it gets the bundle:** it reuses the `phone/crash-reports` copy the iPhone module pulled. Without one, it pulls itself with `idevicecrashreport -k -f sysdiagnose` into `phone/sysdiagnose-pull`.
    - **Evidence:** it has its own manifest, `phone/sysdiagnose-evidence-manifest.csv`.
    - **Process Activity:** keeps all rows (operator decision). Three new filter columns: `process_kind` (Third-party app / Apple app or service / No bundle id; a label only, never used to drop), `network_activity`, and `running_at_capture`. The report turns them into checkbox filters by itself (CHOICE_MAX = 12).
    - **Tests:** build clean; the Mobile|ScopePhone|Phone|Correlation|NoiseDrop|SubArtifact|Noise filter gives 1,937 passed, 1 skipped.
  - **regen10** (`2026-CF-0105-regen10`; the local ZzRegenReport is pointed there): 8,154 facts, 0 JS errors, 0 untipped.
    - Sysdiagnose rows are now under the new module.
    - "No known indicators found (10,978 indicators from 19 files)".
    - Shown to the operator.
  - **Order set by the operator (2026-10-31):**
    1. **Android "Syslogs" module.** The operator brings the Galaxy M21.
       - Shown as "Syslogs"; internal id `mobile.android.syslogs`; ON by default (ticked in the phone scope like the iOS sysdiagnose).
       - Reads `adb bugreport` plus a live `logcat -d`. The raw logcat capture moves out of AndroidPhoneModule into it.
       - Parsers: crash history (tombstones, dropbox, ANR), permission use (`dumpsys appops`), trusted ADB keys, plus logcat curation.
       - Matched by the existing STIX matcher. Files are found by name or section header, never fixed paths.
       - Develop against the saved bugreport (`android-bugreport-2026-10-30/`), then run a real scan on the phone.
    2. **Android code review** (`code-reviewer`); its fixes go back to the same dev agent. iOS is already reviewed twice.
    3. **One security audit of iOS + Android together** (details below).
    4. **Full suite, then small commits,** then push the branch, fast-forward `main` and push it.
    5. **Show the operator the Android report.**
    6. **Unified logs work:** the slow unusual-path pass, then a cross-OS tracev3 decoder (port logic from mandiant/macos-UnifiedLogs, Apache-2.0).
    7. **Then the rest:**
       - the live iPhone check;
       - d1/d2 SIM + Wi-Fi;
       - d5 Photos.sqlite GPS;
       - CHEATSHEET Part 2 extras;
       - RFU c (second Android maker).
  - **Details for the steps above:**
    1. **Security audit** (`security-auditor`) of the whole uncommitted Phase 5 diff (iOS + Android). Focus on:
       - tar extraction from an untrusted device archive (`IosTarLite`);
       - the `/usr/bin/log` argument arrays;
       - STIX parsing caps;
       - writes only into the case folder;
       - the `ScanRunner` rescue_key path.
    2. **Full suite:** `dotnet test tests/ForenSight.Tests -c Release`. `CorrelationBenchmarkTests` (1 M facts < 5 s) failed at 6.1 s under load; check it on its own.
    3. **Commit in small commits**, then push the branch, fast-forward `main` and push it:
       - parsers + module;
       - matcher;
       - noise + rescue;
       - docs/notices.
    4. **Operator action:** re-seal `src/ForenSight.Modules/Resources/entitlements.bin` with the new module id. It is already in `licensing/DevProvisioning.cs`, but `dev-provisioning.json` is off-repo, so only the operator can re-seal. Until then a licence-enforced run skips the module as "not entitled".
    5. **Live iPhone check:** one real `--device ios:<udid>` scan selecting both iPhone modules, to verify the reuse path on hardware. Keep the two sysdiagnoses on the phone.
    6. **Then the final regen,** only if the audit changes what the report shows.
  - **Later:**
    - The unified-log unusual-path pass is slow (~141 s of ~157 s).
    - The heuristic only fires on "Unusual path"; decide whether "Jailbreak component" should also be Medium.
    - A cross-OS tracev3 decoder (port logic from mandiant/macos-UnifiedLogs, Apache-2.0).
    - Android Phase 5 as its own module shown as **"Syslogs"** (operator naming, 2026-10-31: bugreport + logcat together; internal id `mobile.android.syslogs`, ON by default; the operator brings the Android phone NEXT; the saved bugreport is on the SSD), when the operator has the phone.
  - **Agent briefs:** relaunch fresh agents with the same rules:
    - Never print phone data, counts only.
    - Synthetic tests only.
    - One-line comments.
    - No commit and no regen by agents.
    - Licence rule: port logic only from MIT/Apache sources (iLEAPP/ALEAPP, Mandiant). MVT (MVT License 1.1) and EC-DIGIT sysdiagnose (EUPL-1.2) are a map of files/fields only.
    - Schema reference: the field list is in `IosSysdiagnoseParsers.cs` and the sub-artifact briefs.

## STATE AT END OF SESSION 2026-10-30 (read this first)

**Pushed (branch and `main`):** everything up to the phone visualisations (`76f18ac`) and this handoff.
- e1–e5, plus their code-review and security-audit fixes.
- The flaky KeywordHash test: the root cause was a race on the mutable static hashset caps. Those caps are now consts, and each test passes its own small cap.
- d3 iPhone Accounts, d4 Contact Interactions and Notes, plus their review fixes:
  - Interactions keep `times_utc` for every event.
  - Signed-out accounts are kept, with a `status` column.
  - The `IosParsers.Removed` static is gone.
- iPhone Wi-Fi networks (Gateway #27 Phase 4), **Built 2026-11-03**: 66 networks (2 saved, 64 removed); see RFU-PLAN.md d6.
- iPhone WhatsApp (Gateway #27 Phase 4), **Built 2026-11-03**: 344,141 messages in 418 chats into `Messages` (app = WhatsApp), 276 calls into `Call Log`; numbers and names resolved through ContactsV2 and LID.sqlite; media referenced, never opened; see RFU-PLAN.md d7. Not yet committed by the builder; 358k-row parse takes 7 to 9 s.
- Gateway #27 amendment for Photos.sqlite GPS (d5). Approved; **Built 2026-11-02** (4,980 assets, 2,578 with GPS, 75 Recently Deleted, 102 hidden; see RFU-PLAN.md d5).
- `docs/mobile/CHEATSHEET-MAPPING.md` maps the SANS FOR585 poster onto our routes (backup / sysdiagnose / adb / full-FS-only). Use it when planning Phase 5 and later phases.
- **Phone visualisations built into the real report** (`32a1551`, `d735f1b`, `76f18ac`), all approved by the operator:
  - **Modules:** Person timeline (calendar inside), Call network (Flow/Ego from one model, channel nodes), Calls, Money in/out, and phone key visuals on the Correlation page.
  - **Where they show:** the top of the sidebar, only on phone scans.
  - **Checks:**
    - Headless: `src/report-template/scripts/check-phone-report.mjs`; `COMPUTER=1` checks that a computer report stays clean.
    - `npm test`: 154 pass.
    - On regen7: 0 JS errors, and Flow and Ego are equal.

**Measured on the kept iPhone backup (regen7, final for these features):**
- 6,847 facts.
- Accounts 9 (10 removed: 1 holiday calendar with no username, 9 child service bindings).
- Contact Interactions 1,954 rows from 49,037 events.
- Notes 102.
- PII 137.
- WAL files for our DBs: 0.
- Parallel parse peak memory: about 50 MB.

**Open items:**
1. **Viz hover audit.** The operator rule is hover details on EVERY name and number. The Calls and Money line charts only have per-bar tips today. Audit every phone card against `memory/viz-interaction-standard.md` and fix the gaps. Small; do it at the start of the next session.
2. **Flaky under load.**
   - `LightThemeTests` can fail with "Headless Avalonia setup did not complete within 15s". It passes alone 3/3.
   - The last full gate (6,178 passed) failed on `FactStoreBatchInsertTests.A_live_poll_is_served_while_AddRange_is_still_writing`, `ScanRunnerModuleSkipTests.Skipping_the_running_module…` and `LiveScanTailFollowTests.The_log_follows_lines…`. That run overlapped a GUI build and launch. All three pass alone 3/3.
   - These timing tests need a load-tolerant wait. Track this; don't ignore it.
   - The phone checker gets cross-contaminated if two runs overlap, so run it sequentially.
3. **GUI self-elevation bug (macOS), reported by the operator.**
   - **What happens:** the operator launched the GUI from VS Code (the `.csproj`), clicked "Allow" on the admin prompt, and the app vanished. "Deny" opens it unprivileged.
   - **Why:** `SelfElevation.RelaunchMacOs` (`src/ForenSight.Gui/SelfElevation.cs`) starts a backgrounded root copy and returns true, so this process exits before it knows whether the child survived. The child's output goes to /dev/null since `2947193`.
   - **Likely cause:** the IDE tears down the process tree when the parent exits. That is unconfirmed.
   - **Fix:** the parent must confirm the elevated child is alive (e.g. a ready signal, or a wait-then-check-pid that writes nothing to disk) and otherwise carry on unprivileged. Add a regression test.
   - **Workaround for now:** `tools/run-gui-elevated.sh -c Release` from Terminal. Phone-only scans don't need root, so "Deny" is fine for them.
4. **Cosmetic.** A drifted Notes column suffix that is read through its fallback still says "(those fields are empty)" in the schema-gap line.
5. Housekeeping on the SSD. These are stale regen folders the operator may delete; nothing was deleted by us:
   - `2026-CF-0105-regen3-stale-20261029`
   - `regen4`, `regen5`, `regen6`

**Operator rules added this session (also in memory):**
- **One iPhone report regen per feature**, at the very end (ZzRegenReport, local and untracked). Put this in every agent brief.
- **Every viz card** gets:
  - zoom in/out/reset and full screen;
  - dragged nodes that stay where they are dropped;
  - hover details on every name/number, and click to open details;
  - filters;
  - saved names, else raw numbers;
  - plain counts ("57 night calls", never "of 711").
- **Phone modules** sit at the top of the sidebar with Dashboard, Correlation and Device.

**NEXT, in this order (operator, 2026-10-30):**
1. Viz hover audit (open item 1) and the GUI self-elevation fix (open item 3), both small.
2. **Android session.** The operator brings ONE Android phone, with Developer options and USB debugging on, a data cable, and the phone unlocked; a few known test SMS and calls are optional.
   - adb is `/opt/homebrew/bin/adb`.
   - The signed APK is `sidecar/mobile/forensight-collector.apk`.
   - Work:
     - Run the real Android scan; the Real-Host Verification Gate covers every Android artifact that is marked UNVERIFIED ON HARDWARE.
     - Fix what the scan finds.
     - Generate the Android report with the new visualisations and show it to the operator.
     - **Capture an `adb bugreport`** and keep it on the SSD for Phase 5.
   - Only that maker and version become VERIFIED.
3. **Phase 5: compromise check** (the senior's top item).
   - Scope: iOS sysdiagnose plus Android bugreport/logcat ("syslogs"). See `CHEATSHEET-MAPPING.md` Part 1.
   - Write a short Opus plan first. No new gateway: Phase 5 is already in #26/#27.
   - Ask the operator to trigger one sysdiagnose on the iPhone and keep the copy.
   - Wording: "no known indicators found", never "not compromised".
4. **Later, not before Phase 5:**
   - the Android and iPhone halves of d1 (SIM history) and d2 (known Wi-Fi). The iPhone d1/d2 was started and then STOPPED by the operator; nothing was written;
   - d5 Photos.sqlite GPS;
   - the cheap backup extras in CHEATSHEET-MAPPING Part 2: TCC.db, restore history, paired Bluetooth/Watch.

**RFU progress at handoff:**
- a 100
- b 100
- e 100
- viz-in-report 95 (hover audit left)
- d 50 (d3/d4 done; d5 built 2026-11-02; d1/d2 on hold)
- c 30 (Android session next)
- **overall ≈ 78%**

## STATE AT END OF SESSION 2026-10-29 #2 (history)

**Pushed (branch and `main`) up to `70b6b99`:** the playbooks, the review/audit fixes, the PH-11/PH-31 fixes and the
e1–e5 plan and operator decisions. The older section below is history.

**Committed locally, NOT pushed: the 7 RFU e1–e5 commits** `eb011c3 ad65b8b 0f7372a b79bb87 68e1cce c2b55db f3acbc1`
(registry, coverage, SchemaGap, evidence manifest CSV, parallel parse, template rebuild). Tests are in
`MobileRfuTests.cs`. The gate ran: 1 failure out of 2,062 in `KeywordHashAnalyzerTests.AnalyzeAsync_maps_every_finding_kind_to_its_locked_severity_and_suppresses_known_good_hashes`.
It passes alone and in 3 reruns of 1,465 under load, so it is flaky; the cause is not found (a regex timeout is suspected).
Measured on the kept backup: parse time 3069 → 2637 ms; 0 schema gaps; 8 manifest rows; fact counts identical to regen2.

**Security audit of e1–e5: done.** Fixes not yet made:
1. **BLOCKING.** `AndroidPhoneModule.cs:210-211` with `CollectorSession.cs:74-76`.
   - `ApkSha256`/`ApkBytes` are set before the pin, already-installed and `pm path` refusals.
   - The manifest row then says "installed on the phone by this scan" when the install was refused.
   - Fix: add the row only when actually installed, or word it from the outcome ("refused — not installed").
2. **Low.** `ForenSight.Core.csproj:16`: `InternalsVisibleTo ForenSight.Modules` exposes every Core internal (PurgeScratch, DropSystemNoise, mutable statics).
   - It exists only for `HashExport.Cell`.
   - Fix: make a small public `CsvCell` in Core and drop the friend assembly.
3. **Low.** Two disclosure gaps:
   - An unencrypted backup's `Manifest.db` never gets a manifest row; the row is added only in the encrypted branch, `IosBackup.cs:356`.
   - `PhoneCoverage.AndroidSandbox` (`PhoneCoverage.cs:59`) wording omits logcat and the Collector stream.

**Code review of e1–e5: STOPPED before it reported (operator, end of session). Rerun it.**

**Next, in order:**
1. Send the audit fixes plus the code-review findings to the e1–e5 dev agent. That agent is dead with this chat, so relaunch collector-dev with brief A below.
2. Test gate → code review → security re-check.
3. Regenerate the iPhone report with `ZzRegenReport.cs`: `FS_REGEN=1`, output `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105-regen3/`.
4. Show the regenerated report to the operator, then push the branch and fast-forward main.
5. Build the operator's FINAL visualisation picks (below) into `src/report-template`, once the operator has seen `final-demo.html` and approved it.
6. RFU d3–d5 from the kept backup (no phone needed). Each file has been confirmed present in the backup: Accounts3.sqlite, interactionC.db, NoteStore.sqlite.
7. **The Android phone session.** The operator has ONE Android phone.
   - That maker/version becomes VERIFIED; every other maker stays UNVERIFIED ON HARDWARE.
   - RFU c's "≥2 makers" is met later with a second (borrowed or cheap) phone.
   - Work in the session: c verification, d1/d2 Android output, and every UNVERIFIED item.
   - **Also capture an `adb bugreport` and keep it** on the SSD for Phase 5.
8. **Phase 5: compromise check.** The operator's senior says this is the most important item. Planned straight after RFU.
   - Scope: iOS sysdiagnose (shutdown.log, ps, DataUsage, profiles, crash logs; unified logs fully decoded only on a Mac host, disclosed elsewhere) and Android bugreport (logcat, dumpsys, tombstones).
   - Matching: MVT/iShutdown-style checks against an offline indicator file in `sidecar/`.
   - Wording: "no known indicators found", never "not compromised".
   - It is already in Gateways #26/#27 as Phase 5, so no new gateway — but write a short Opus plan first.
   - Ask the operator to trigger one sysdiagnose on the iPhone and keep the copy.
   - Estimate: about 1 planning session plus 2–3 sessions per OS.

**RFU progress at handoff:** a 100 · b 100 · e 85 · viz-in-report 15 · d 0 · c 30 (built, unverified) · overall ≈ 60%.

### Visualisations — operator's FINAL picks (2026-10-29)

**Demos on the SSD:**

| Location | Contents |
|---|---|
| `/Volumes/exFAT/forensight-phone-runs/viz-mockups/demos/index.html` | 25 links |
| `demos/A/` | network-flow f1–f5, person-timeline t1–t5 |
| `demos/B/` | money-1..5, night-1..4, calls-1..4, strips-1..5, corr-1..5 |
| `viz-mockups/network/idea-1-ego-network.html` | the ego network |

Each folder has a README and `scripts/`. Ignore `._*` AppleDouble files.

**The operator chose:**
1. **Person timeline.**
   - Chat view (A t3) with Messages / Calls / Both buttons.
   - The calendar grid from A t4, the calendar only.
2. **Call network flow.**
   - A f1 "by volume": left to right like the correlation graph; a dragged node resettles.
   - The channel from f3 shown at the front right of each node.
   - **Calls only.**
3. **Ego network** (network/idea-1): **calls only, no messages.**
4. **Bar charts, one card each:**
   - who talked at night;
   - calls per person;
   - longest talk time, flagging numbers not in the address book.
5. **Money in / money out:** B money-1 line chart, keeping the own-scale toggle (out is ≈1% of in).
6. **Correlation, nothing found:**
   - B corr-1 (one green line) and B corr-4 (key visuals). No paragraphs.
   - Keep the honest count: 6 phone rules checked, 6 with no data in an iPhone backup.

**Combined demo:** being built at `/Volumes/exFAT/forensight-phone-runs/viz-mockups/final/final-demo.html`.
- The build was started at the end of this session. If the file is missing or incomplete, relaunch brief B.
- Show it to the operator before touching `src/report-template`.

**Data rules for the demos:**
- Money is not per person.
- Night data is thin: 96 calls across 18 people.
- A top-level `const top` breaks the page (window.top clash); wrap scripts in an IIFE.
- Verify headless (node vm), never by driving the operator's browser.

### Paste-ready agent briefs

**Brief A — collector-dev, e1–e5 fixes.**
- Fix the three audit findings above on `feature/mobile-triage`, plus any findings from a fresh code review of `eb011c3..f3acbc1`.
- One regression test per fix, small commits, author Priyanshu Malik <mallikpriyanshu03@gmail.com>, no trailers.
- Run `--filter "FullyQualifiedName~Mobile|FullyQualifiedName~ScopePhone"`.
- Never print data from /Volumes/exFAT/forensight-phone-runs (counts only).

**Brief B — report-frontend, combined demo.**
- Build ONE standalone HTML, `/Volumes/exFAT/forensight-phone-runs/viz-mockups/final/final-demo.html`, plus a `scripts/` generator.
- It must look like the real report (template.html, UI.md Dark Glass; offline, inline everything).
- One sidebar entry per module, with the operator's 6 picks above.
- Reuse the data extraction in demos/A, demos/B and network `scripts/`.
- Data: `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105-regen2/2026-CF-0105/`. That is the operator's personal phone: never print bodies, numbers, names or URLs to the terminal (they may go in the HTML).
- Do not edit the repo.
- Verify headless and report mark counts per module.

**Brief C — code-reviewer.**
- Review `eb011c3 ad65b8b 0f7372a b79bb87 68e1cce c2b55db f3acbc1` against RFU-PLAN "e1–e5 build plan" and "Operator decisions".
- Cover: the IosParser registry and the SchemaGap ceiling (unguarded columns throw → FAILED + SCHEMA NOT RECOGNISED); `data_coverage`; the manifest CSV (files actually read only); the Parallel.For over databases (CapWorkers, deterministic order).
- Also look for a load-sensitive cause of the flaky KeywordHash test.
- No edits; findings ranked by severity with file:line.

## Previous state, 2026-10-29 #1 (history)

**Pushed to `main`:**
- quiet hours in the phone's time zone (`11eef6f`);
- the APK built, signed and pinned (`87d62aa`, `a3b3e71`);
- the CI retention and concurrency change (`0bb339a`);
- the report steps/rules readable (`b321f52`);
- the PII identifier skip (`176dbca`, `eb51984`), 722 → 128 on the iPhone scan;
- the design docs (`288f45f`, `039a04b`, `91d8129`).

The CI artifact cleanup is done: 23.09 GB → 1.34 GB, keeping only the v0.9.8 run `39227618330` (its Release was
deleted, so this is its only copy). The billing reconciliation still needs the `user` scope (`gh auth refresh -h github.com
-s user`) or the operator's usage CSV.

**Committed locally, NOT pushed** (needs the test gate, then push the branch and fast-forward main):
- `02aac5f` and `e2fb861`: phone playbooks.
- `30b3003`: the approved FINAL 8-playbook set. Read the top of `docs/mobile/PHONE-PLAYBOOKS-DESIGN.md`.
- `afd469e`, which is the review fixes:
  - the severity floor;
  - OTP messages no longer read as payments;
  - a short code no longer rated as a person;
  - exchange ids out of the wallet list;
  - the maker guard REMOVED;
  - app families now need install + used;
  - the per-rule `checked` counts.
- `2407827`: the contract doc.
- `955d69c`: the report's "nothing found" verdict banner (no blank cards; Programs/Endpoints hidden on a phone).
- `cd4b44e`: PH-6 payee widened to UPI and wallet.
- `8f6df5f`: PH-1 sign-in step.
- `55717f6`: wipe-tool family.
- `2690c7f`: PH-17.
- `0cb1e38`: Communications panes at equal height; the duplicate call table replaced by a link to the Call Log page.

**Uncommitted in the working tree, half-done work of agents that stopped:**
- `CorrelationTable.cs`, `PhoneKeys.cs`, `CorrelationPhoneTests.cs`: the playbook builder, mid-way through C5/C6/PH-11;
- `PhonePlainChecksTests.cs`, `sub-artifact-briefs.json`, `common-fields.md`, `report-data-contract.md`, `MODULE-INTELLIGENCE-PASS.md`: the plain checks agent;
- `MobilePostureTests.cs`: the posture agent.

Run `git diff` to see each. Relaunch the briefs below; tell each agent its partial work is in the tree to finish, not redo.

**Still to build** (agent briefs below):
- **A. Playbook builder, remaining:**
  - C5 PH-31: someone's code used to take over their account. Android Accounts, an account whose name is the code sender's number.
  - C6: phone items (package, counterpart) in the generic safety net, `ActEvent.HasItem`, with the hub cap. Probe the real scan; must not flood.
  - PH-11: flagged media passed on. It consumes Hash Match facts on Messages attachments (`sourceModuleId` = mobile.*, `sourceSubArtifact` = Messages, `sha256`, `record_id`), and needs a fixture if B has not landed.
  - Then run the local probe and the `Correlation|Mobile|ScopePhone` filter.
- **B. Plain checks** (analyzers, owns `analyzers/KeywordHash*`):
  1. Hash-set over Messages `attachment_sha256`.
  2. Watchlist: numbers, UPI VPAs, wallets, IMEIs, from one operator sidecar file, SHA-256-disclosed.
  3. BIP-39 seed phrase PII: High only with a valid checksum; embedded wordlist with its hash verified.
  4. Echap `stalkerware-indicators` `ioc.yaml` as an operator-supplied offline sidecar: Android package → "Known stalkerware package" signal.
- **C. Device posture** (collector):
  - Android: root-manager packages, props, `bootloader_locked`; `device_owner` from `dumpsys device_policy` (UNVERIFIED).
  - iPhone: jailbreak-app bundle ids; configuration/MDM profiles. Check the KEPT backup first for whether profiles are in it; if not, disclose "not reachable from a backup".
  - Shown in the device's integrity line.
- **D. Visualisation mockups** (report-frontend; no repo changes, real data, output to the SSD only):
  - Done: `/Volumes/exFAT/forensight-phone-runs/viz-mockups/time/` (idea-1 swimlane, recommended headline; idea-2 rhythm; idea-3 long calls) and `network/` idea-1 ego network and idea-2 who matters (its README may be missing).
  - Not done: `communications/` redesign (person-centric unified timeline; inbox split People / Businesses / OTP / Unknown; money panel from bank SMS).
  - The operator looks at the mockups and picks; only then is anything built into `src/report-template`.
- **E. After A–C:**
  - Run the full phone, correlation and report test filters plus `npm test`.
  - Code-review, then security-audit.
  - Regenerate the iPhone report from the kept scan and SHOW it to the operator before pushing.
  - Then RFU e) architecture, then d) general artifacts, then the Android verification run (ask for the phones).

**Operator decisions already made this session:**
- 8 final phone playbooks.
- The maker guard removed.
- App families need install + used (iPhone install-only becomes an unlinked signal).
- The 3 contacts named with a bare number stay as PII hits.
- The keystore lives in `keys/` in the repo, gitignored.

**Memory:** `ci-failure-patterns.md` (7 CI mistakes; walk the list before any tag).

**Agent briefs** (paste one per agent; every agent: commit as Priyanshu Malik <mallikpriyanshu03@gmail.com> via
`git -c user.name=… -c user.email=… commit`, no trailers, stage paths explicitly, do NOT push, one-line comments; the
real iPhone scan `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105/facts.json` is the operator's PERSONAL data, so print
counts only and keep local probes in `.git/info/exclude`):
- analyzer-dev, "A. Playbook builder, remaining": the A list above, reading `docs/mobile/PHONE-PLAYBOOKS-DESIGN.md` top section and
  `CorrelationTable.cs`/`CorrelationEngine.cs`; do not edit `analyzers/KeywordHash*`.
- analyzer-dev, "B. Plain checks": the B list above; may add one NotAnAct/projection line to `CorrelationTable.cs`; do not rebuild
  `template.html` (say if needed).
- collector-dev, "C. Device posture": the C list above; inside Gateways #26/#27; read-only; extract from the kept backup only into
  `/private/tmp/claude-501/` and delete it after.
- report-frontend, "D. Communications redesign mockups": the D "not done" item above, written to
  `/Volumes/exFAT/forensight-phone-runs/viz-mockups/communications/`, with a README; UI.md tokens, vendored libraries only, no network.

## Where the build stands

| Item | Status |
|---|---|
| Phase 1 (Android), Phase 2 (iPhone), review rounds 1–2 | ✅ |
| RFU plan `docs/mobile/RFU-PLAN.md` | ✅ **approved by the operator 2026-10-29** (build e then d) |
| RFU b) Android field trust: pm list -s/-3, partial streams kept, 5 s secret timeout | ✅ `f63eea2` `5909ba8` `f03ca45` |
| RFU c) **iPhone** Real-Host Verification Gate | ✅ iPhone 15 Pro, iOS 26.3.1, run 5, operator-checked. See `docs/MOBILE-DEVICE-PROGRESS.md` |
| RFU c) Android: APK build + sign + pin, then ≥2 Android makers | 🟨 APK built, signed and pinned (`a3b3e71`, SHA-256 `07c31b89…`); keystore in `keys/` (gitignored); never run on a phone yet |
| RFU e) architecture, d) general artifacts, f) demo polish | ⬜ |
| Item 26: re-seal PRODUCTION entitlements.bin with mobile.android/mobile.ios (+ mobile.android.syslogs, mobile.ios.sysdiagnose) | ⬜ release ceremony |

The iPhone scan says "VERIFIED ON HARDWARE on one iPhone 15 Pro, iOS 26.3.1 …; other models and
versions not verified" (`IosPhoneModule.VerificationNote`). **Android stays UNVERIFIED ON HARDWARE.**

## Next tasks, in order

1. ✅ **Done 2026-10-29: no gap.** The operator has never sent an iMessage, and the Swiggy SMS chat they named is in `sms.db` and in the scan. Original note: **iMessage gap.** The real `sms.db` holds 1,327 messages, all SMS. It has
   2 iMessage chats with 0 messages each, and the oldest message is dated 2026-01-11. "Messages in
   iCloud" is ON (kvtable carries CloudKit change tokens, and there are 24 `sync_deleted_messages`).
   The operator says the phone shows blue-bubble chats. They were asked for one blue-bubble chat (who
   it is with, and the date of the latest blue message).
   - If that message is missing from `sms.db`, the backup is leaving iMessages out. The scan must then
     disclose "Messages in iCloud is on: iMessages may not be in a local backup" instead of implying
     there were none.
   - The probe test `tests/ForenSight.Tests/Functional/ZzLocalProbe.cs` is local only and listed in
     `.git/info/exclude`. Run it with `FS_PROBE_BACKUP` and `FS_PROBE_PW` set; the paths are below.
   - Also worth parsing later: the `recoverable_message_part` / `deleted_messages` tables ("Recently
     Deleted"). They are empty on this phone.
2. ✅ **Done 2026-10-29** (`87d62aa`, `a3b3e71`). The keystore and its password are in `keys/` in the repo, gitignored. The only compile error was `--` in a manifest XML comment. Original steps: **Android APK.** Run `sdkmanager "platforms;android-34" "build-tools;34.0.0"`. Create a keystore at
   `~/ForenSight-keys/forensight-lab.jks` (outside the repo). Then `cd android-collector && gradle wrapper
   --gradle-version 8.7 && ./gradlew assembleRelease`, then `apksigner`. Copy the result to
   `sidecar/mobile/forensight-collector.apk` and set `CollectorSession.PinnedApkSha256` in the SAME
   commit. The Kotlin has never been compiled: expect compile errors and fix them. The 5 s soTimeout
   change in `CollectorActivity.kt` is guarded only by a source tripwire test.
3. **Correlation fixes, from the operator's report:**
   - The sidebar "Correlated findings" shows each finding's `steps` field as raw JSON. Render it as a
     readable list (step, time, item, account). This is in `src/report-template`; rebuild
     `template.html` and copy it into Core/Resources.
   - ✅ (`11eef6f`) Quiet hours were computed in UTC (`quiet_hours_note … UTC+00:00`) for a phone whose zone is
     Asia/Kolkata. Use the device's time zone.
4. **Phone playbooks.** The correlation page was empty for the iPhone: 3,571 dated acts, 0 linked
   findings, because every playbook is a computer playbook (the rules say "not evaluable: windows.* did
   not run"). The correlation gateway allows a new playbook as a table row (`CorrelationTable.cs`,
   `docs/gateways/correlation-engine.md` §3.4b), so no new gateway is needed. **Design first and show
   the operator before building.** The engine's hard rule: records link only through an identifier both
   name; time only orders records that are already linked. Candidate playbooks:
   - same counterpart across SMS, calls and WhatsApp/Instagram calls;
   - an unknown number (not in contacts) followed by bank OTP or debit SMS. This is the fraud pattern,
     and it needs care because the caller and the bank sender share no identifier;
   - (Android) a sideloaded app with SMS or accessibility permissions plus its usage.

   Also: 722 PII hits came from bank SMS. Check whether they are noise.
5. **RFU e) then d), per `docs/mobile/RFU-PLAN.md`.**
6. **Then the Android verification run** (ask the operator to bring the phones).

## The real iPhone run — facts the next session needs

- **The kept reference backup** (operator: keep it for later phases):
  `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105/phone/ios-backup/00008130-000275E6340A001C`.
  Its password is in `…/2026-CF-0105/phone/ios-temporary-backup-password.txt`. It holds 45 GB of the
  operator's personal data: never copy it off the SSD, and never print message bodies beyond what a
  check needs.
- Tools come from Homebrew on PATH: libimobiledevice 1.4.0, ideviceinstaller 1.2.0, adb 37.0.1,
  gradle 9.8.2.
- `ideviceinfo -q com.apple.mobile.backup -k WillEncrypt` prints NOTHING (exit 0) when no password was
  ever set. That means "no password".
- iOS shows a passcode prompt right after `encryption on`. Until the operator enters it, the backup
  fails with "protocol version exchange, error code -1", so the start is retried for 3 min.
- Cables: this iPhone links at 480 Mb/s on the operator's cable. A USB 3 cable through their USB-C
  adapter still linked at 480 Mb/s and also pulled the SSD down. Check with `system_profiler
  SPUSBHostDataType`.
- Timing (run 5):
  - the backup took 36 min for 45 GB (USB 2, average 21 MB/s);
  - parsing took 8 s;
  - SHA256SUMS took 11 min sequentially and is now parallel (2.6× measured);
  - the total was 47 min.
- exFAT: 128 KB clusters, so 45 GB of data takes about 76 GB on disk. There are no Unix permissions,
  and macOS writes `._*` files.
- macOS shows an "Allow accessory to connect?" prompt the first time. The iPhone must be unlocked for
  USB data (USB Restricted Mode).
- In-process tests never use PATH tools (`MobileTestIsolation`). Before that fix, discovery tests
  reached the real phone.

## Raise with the operator separately (not phone work)

- **macOS Safari history:** probably over-counts `visit_count` after `BrowsingHistoryGrouping`. Every
  visit row carries the item's total, and the grouping adds them up. The iPhone uses
  `visit_count = 1` per visit. Not measured on the Mac yet.
- **Linux SSH atime:** `CorrelationP5W2ExtraTests.Authorized_keys…` flakes under parallel load
  (relatime). This hints that the Linux SSH collector's reads can move atime.

## Licensing (operator decision, 2026-10-28)

ForenSight is proprietary. libimobiledevice (LGPL-2.1) and ideviceinstaller (GPL-2.0) are only ever
**spawned, never linked**. Packaging generates `THIRD-PARTY-NOTICES.txt` with the licences and a
source offer. Watch SixLabors.ImageSharp's Split License. Details are in Gateway #27 §8.1.
