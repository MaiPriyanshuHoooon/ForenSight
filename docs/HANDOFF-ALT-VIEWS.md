# Handoff — Report alternate views + final-sweep follow-ups

Written 2026-11-05 for the next chat. Branch: `feature/mobile-triage`. Read with `docs/HANDOFF-TRIAGE-VERDICT.md`.

## 1. What exists

- **Gateway:** `docs/gateways/report-alternate-views.md` (approved 2026-11-05: 16 views, Gallery dropped). Mockup: `docs/mockups/alt-views.html`.
- **Code:** `src/report-template/src/modules/alt-views/`. It contains:
  - `registry.js`, which holds the contract comment and `createAltSet`. It also provides `ctx.family` and the trim banner.
  - `util.js` for shared helpers, and `virtual-list.js`.
  - One file per view.
  - The wiring lives in `facts-table.js` and `main.js`.
- **Tests:** `src/report-template/test/alt-*.mjs`. They cover the registry, an XSS tripwire for every view, robustness, and per-view logic. Run them with `npm test`.
- **Commits so far:** `f271cfc` (gateway and mockup), the merges `7c39979` and `03748da`, then `f0b04d3` (chat and toggle) and `57269d8` (tests). The fix round followed: `6afe296`, `bfe2b0c`, `2f60211` and `de04078`, with more after `de04078` if the agent kept going. Check them with `git log`.
- **Operator taste rule:** see memory `alt-view-must-earn-its-place`. A second view ships only if it is a genuinely different interface from the table. The record drawer floats over the content as glass.

## 2. In flight when this chat ended

1. **Fix round, run by a report-frontend agent.**
   - Part 1 is review, audit and real data. Items B1–B9, M1–M9 and J1–J6 are listed in `docs/alt-views-fix-round.md`, together with three bugs the tests found:
     - T1: terminal-replay hides flagged commands.
     - T2: process-tree repeats processes that sit in a parent cycle.
     - T3: process-tree overflows the stack on deep trees.
   - Part 2 is operator round 2, items R1–R12, listed in §3.
   - **First step next chat:** run `git log --oneline f0b04d3..HEAD` and compare the commits against both lists. Relaunch the agent with brief A in §6 for whatever is not done.
2. **Live iPhone scan, case `2026-CF-0113`.**
   - Output is in `/Volumes/exFAT/forensight-phone-runs/2026-CF-0113` and the log is `run11-ios.log`. When this chat ended the backup was at 97%.
   - Check that the scan finished: a `report.html` exists and the log has no error.
   - It ran with the template from *before* the fix round. Regenerate its report from its own facts after the fixes land; do not rescan.

### 2a. Status at the end of the chat (supersedes §2)

**Fix rounds.** Both are DONE: B1–B9, M1–M9, J1–J6, T1–T3 and R1–R12. They landed in 7 commits after `1d65e46`.

*Registered views now:*
- chat
- recents
- person-card (Contacts only, with jump links)
- group-roster (labelled member table)
- browser-sessions
- app-shelf
- reader
- hits-in-context
- calendar-heatmap
- startup-board
- process-tree (Process Snapshot only)
- connection-map (Network Connections and C2 only)
- file-explorer
- timeline (vertical)
- terminal-replay

*Deleted:* device-shelf.js, phone-timeline.js and the Communications page.

*J5 skips:* the fields do not support Process Memory Map, TCC, Package History or Wallet Contents.

*Open call for the operator:* terminal-replay is borderline under the taste rule, so ask whether to keep it.

**Left to do, in order:**
1. **test-engineer: update the 9 failing tests.** The suite is 219 pass / 9 fail. All 9 are stale expectations, not regressions:
   - **Registry test:** imports the removed `esc`, and expects 16 views where there are now 15.
   - **Logic tests whose expected behaviour changed:**
     - app-shelf: name grouping removed.
     - browser-sessions: the executable tag now comes only from the sub-artifact.
     - process-tree: the "unusual parent" tag is gone.
     - connection-map: the Wi-Fi test is obsolete.
     - day-timeline: the layout is vertical, and the act-time key map changed.
     - calendar: colour now violet.
   - **Logic tests whose UI moved:**
     - chat: the banner is now the registry's `.alt-trim`, and the note reads "may have been trimmed".
     - reader: labels are plain-language.
   - **Imports to drop:** the device-shelf import, and the accounts person-card tests.
   - **Also update `scripts/check-phone-report.mjs`.** It still drives the removed timeline.
2. **Regenerate once and eyeball:**
   - iPhone regen16
   - the 0113 report (from its own facts)
   - the Mac report from `2026-CF-1105/facts.json`, via the preview replay
   
   Then run the real-report check in both themes, R7's jump end to end, R11 in the light theme, and the facets on laptop data. Open the reports for the operator.
3. **Verdict false positives (brief B), then the review and audit pass (brief C).**
4. Optionally delete the CSS left over in `phone-viz.css` from the removed timeline.

**iPhone scan 2026-CF-0113.** It finished in 44 min.
- **Backup took 42 of the 44 minutes,** with the phone on a **USB 2.0 link (480 Mb/s)**. Parsing took under 1 min.
- **It ran at the same time as the Mac sweep,** with both writing to the exFAT SSD, plus a report regen and agent builds. So neither timing is clean.
- **Next phone run:** use a USB 3 (10 Gb/s) USB-C data cable, run nothing else on the SSD, and aim for under 25 min. Check the `Link Speed` line in `system_profiler SPUSBHostDataType` before starting.

**Sysdiagnose: none was on the phone.** The two from 30 Oct have aged out, so the module disclosed zero facts. ForenSight cannot trigger one, so before the next scan the person at the phone presses vol+ / vol− / side for 1 s and waits about 10 min.

**Mac sweep timing** is not comparable to earlier runs, because of the contention above. Re-time it alone if needed.

## 3. Operator round 2 (R1–R12), from review of the real iPhone report

| # | Item |
|---|---|
| R1 | App shelf has no scroll. App Install History shows more rows than its own 45, because it merged siblings. Audit every view for missing scroll. |
| R2 | The drawer floats **over** the content as a glass panel sliding in from the right, and never pushes the content. It closes on Esc, close or a click outside. |
| R3 | Facet filters come from the data, for example browser, app, direction and chat type. Show one only when the field has more than one value. Verify on laptop data. |
| R4 | Browsing History view is congested. Give it space, bullets within each session, and clear day and session headers. |
| R5 | Remove the view from the Wi-Fi sub-artifacts: "connection map" there is plain text. Keep it only where it draws a real graph (Network Connections, C2). |
| R6 | Remove the device-shelf view entirely. |
| R7 | On a Contacts card, clicking the WhatsApp (or SMS) conversation count opens that chat in WhatsApp Messages → Chat view. This needs a registry navigate hook. |
| R8 | Group roster rebuilt as a labelled member list: role (creator or admin), current, left or removed with dates, header, legend and axis. Nothing unexplained. |
| R9 | Process tree is registered only where the real data has depth; the iPhone's Running Processes is flat. Use larger text and more spacing. |
| R10 | Process Activity and day-timeline become a **vertical** readable timeline. |
| R11 | Hit highlights are grey. Use the hit's severity colour if it has one, otherwise a cyan tint, readable in both themes. |
| R12 | Remove the phone report pages **Communications** and **Person timeline** (`phone-views.js` and its references). |

Apply the taste rule to the **laptop** views as well, not only the phone views.

## 4. Mac final sweep (`/Volumes/exFAT/ForenSight-runs/2026-11-05-final-sweep/2026-CF-1105`)

- **Result:** 216,920 facts, 16 modules, nothing blocked.
- **Verdict: SEIZE, score 48.** Calibration expected REVIEW 43. The operator confirmed that the Tor bridges, BleachBit, watchlist address, Electrum/Trezor wallets, qBittorrent "private-collection-2025", VeraCrypt and VPN configs are **planted test data**.
- **Verdict false positives to fix** (one analyzer fix round, after the views round, so the two don't overlap):
  1. "Program arrived and ran" (+6, strong) cites **ForenSight's own binary** (`…/bin/Release/net8.0/forensight`). The tool must never score itself.
  2. Regex and keyword hits count **system files** such as `/Library/Developer/CommandLineTools/…` and the Python framework. Hits must count only in user files.
  3. The PII "financial number in a user file" counts `~/.claude/plugins/.trash/…/README.md`, which is app junk.
  4. The "History removed" reason text contains NUL bytes rendered as `^@`. Strip control characters from cited text.
  5. One action reads "Find and seize the device(s), starting with ." because the USB serial is empty.
  6. Citations read "Cloud-Sync: Cloud-Sync" and "Downloads: Downloads" when they should name the file.
- **Calibration test, to do without deleting anything.**
  - The operator offered to remove the planted data and plant it again. Do it by **replaying** the saved facts with the planted artifacts filtered out, through the `VerdictPreviewTests` replay path. Expect LOW PRIORITY.
  - Ask the operator before touching the files themselves.
  - Then update the calibration row: Mac with planted data = SEIZE is legitimate, and Mac without it should be LOW.
- **The Mac report has no alternate views.** The binary predated the views. After the fixes, regenerate it from this `facts.json` with the preview replay (mac-lab), write the output to the SSD, and show it to the operator.
- **Timings:** the footprint carries no per-module times. Ask the operator for the `time` total and compare it with `reports/lab-timing*`.

## 5. Then

1. Regenerate once: the iPhone report (`ZzRegenReport`, `FS_REGEN=1`; the next folder is `-regen16`), the 0113 report, and the Mac report. Run `/private/…/real-check.mjs`. It is not durable, so recreate it from `src/report-template/scripts/check-all-views.mjs`, pointed at real reports with screenshots going to scratch. Open the reports for the operator.
2. Run one more review and audit pass over `f0b04d3..HEAD` once all the rounds are done, then commit.
3. Still pending from `docs/HANDOFF-TRIAGE-VERDICT.md`:
   - the Windows VM, laptop and Linux VM sweeps
   - the cross-OS test suite before tagging

## 6. Paste-ready agent briefs

**A — report-frontend, finish the views fix rounds**
> Finish the alt-views fix rounds in ForenSight (repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch feature/mobile-triage).
> - **Read first:** docs/HANDOFF-ALT-VIEWS.md §2–3, docs/alt-views-fix-round.md, the contract at the top of src/report-template/src/modules/alt-views/registry.js, docs/gateways/report-alternate-views.md and UI.md. Also memory rule: a second view only if it is a genuinely different interface.
> - **Find what is left:** run `git log --oneline f0b04d3..HEAD` and see which of B/M/J/T/R are already done. Do the rest.
> - **Field names:** verify them against real facts using python, extracting names and shapes only and never content. Phone: /Volumes/exFAT/forensight-phone-runs/2026-CF-0105-regen15/2026-CF-0105/facts.json. Windows: /Volumes/exFAT/ForenSight/cases/windows_live_test_01/facts.json. Linux: /Volumes/exFAT/ForenSight-runs/p5/vmout/FINAL-20261023T174324Z/2026-CF-0042/facts.json. Mac: /Volumes/exFAT/ForenSight-runs/2026-11-05-final-sweep/2026-CF-1105/facts.json.
> - **Keep green:** `npm test`, and keep the XSS tripwire tests passing.
> - **Rebuild:** run `npm run build`, copy dist/template.html to src/ForenSight.Core/Resources/template.html, then `dotnet build ForenSight.sln -c Release`.
> - **Verify headlessly**, on synthetic reports only. Never open or drive the operator's browser.
> - **Commit** in chunks with one-line messages, author Priyanshu Malik only, no Co-Authored-By. One-line comments.
> - **Report:** each item ID as done or skipped with its reason, plus which views stay registered on which sub-artifacts and why.

**B — analyzer-dev, verdict false positives**
> Fix the six verdict and analyzer false positives in docs/HANDOFF-ALT-VIEWS.md §4. First read docs/gateways/triage-verdict.md and docs/HANDOFF-TRIAGE-VERDICT.md.
> - **For each one:** find the root cause in src/ForenSight.Modules/analyzers (and in the correlation and verdict code) and fix it where every caller passes through.
>   - The self-exclusion must recognise ForenSight's own running binary and its output folder by identity, not by a hardcoded path.
>   - System-path exclusion for keyword and PII scoring must reuse the existing user-file / NoiseClassifier rules.
> - **Tests:** add synthetic tests.
> - **Replay:** replay /Volumes/exFAT/ForenSight-runs/2026-11-05-final-sweep/2026-CF-1105/facts.json through the VerdictPreviewTests path, writing to the SSD. Report the new score, once with the planted artifacts present and once with them filtered out. The planted artifacts are Tor/TorBrowser-Data, BleachBit, the watchlist address, Electrum/Trezor, qBittorrent, VeraCrypt, and the Mullvad/Proton VPN configs. Do not delete anything on disk.
> - **Commit:** author Priyanshu Malik only.

**C — after A and B:** code-reviewer and security-auditor, one pass each over `f0b04d3..HEAD`, read-only. Use the same focus as the first pass (rule 1 row set, honest counts, bidi, timezone, UI.md colours, XSS sinks, no network).
