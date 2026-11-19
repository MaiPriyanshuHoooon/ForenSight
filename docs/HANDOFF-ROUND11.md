# Handoff — round 11 (2026-11-19)

> **START HERE (new chat):** read CLAUDE.md, then this file. Open backlog carried from earlier rounds: `docs/HANDOFF-ROUND10.md` §2 items 3–5, which in turn carry `docs/HANDOFF-ROUND9.md` §2 items 2–9. Standing rules: HANDOFF-ROUND6 §1, HANDOFF-ROUND5 §1, and the memory index. Keep this file updated after every piece of work.

## 1. What landed this round (all committed on `main`)

| Commit | What |
|---|---|
| `16e590c` | Constellation and Story review fixes, listed below the table |
| `3314cc7` | Privacy Grants (TCC) matrix: rows scrolled up through a strip above the sticky headers. The cause was `.pt-wrap` padding, and that padding is now removed for `.mx`. The legacy alt-view drawer header was transparent and is now opaque. Every other sticky header was swept and is clean. |
| `cd0a566` | Android report, listed below the table |
| `76ee19c` | Fixes from the Linux name/key audit, which was stopped partway: a literal "null" in Activity and the doc reader, and "pid null" in the connection graph |
| `a940f3a` | Performance fixes, listed below the table |
| `c206603` | `Resources/template.html` rebuilt from the tree above (`npm run build:next`) |

**Detail for `16e590c`, the Constellation and Story review fixes:**
- A document pointerdown listener leaked on every Constellation visit.
- The single-day "Open in Story" link opened Story unscoped.
- The Constellation menu showed Gallery even when the scan had no pictures.
- A search kept running after unmount.
- Filter Search's IntersectionObserver was never disconnected.
- The phone dashboard could read "in undefined".
- `MON3` was undefined, so month labels on the histogram threw.
- The operator approved these:
  - Constellation now buckets by the target's local day, the same as Story (`localOffset`/`refTime` in story-model.js).
  - Rows dated before first use are disclosed as one line in Story and in the rail footer.
  - The overview drift sleeps after 20 s with no input (`lastIn`/`IDLE`/`asleep`/`rouse`).

**Detail for `cd0a566`, the Android report:**
- Correlation crashed with "btn is not defined".
- App Usage showed a single "Unknown" lane. Android uses `application`/`package`; there are now 28 apps.
- Activity Day opened on 2035.
- A literal "null" appeared under the heatmap, in kit.js `hourGrid`. That also fixed the laptop report.
- The Device timeline ran from 1974 to 2036; it is now clamped to 2000 through the scan end.
- The "address book" tile was relabelled "people called or texted".
- The Messages card no longer assumes WhatsApp; it ranks SMS when WhatsApp is absent.
- There is a new App usage, Media and Contacts row (`trio2`), built from existing components. The iPhone layout is unchanged.

**Detail for `a940f3a`, the performance fixes:**
- The search warm-up is no longer started at boot. It runs lazily as a single sliced concept pass (`search-concepts.js`, with a test).
- The `allFacts` flatten yields between modules.
- Gallery thumbnails load after first paint, and gallery tiles are chunked.
- `toLocal`/`displayParts` cache by 15-minute bucket, with a DST test (`zone-parts-cache.test.mjs`).
- The resize listeners in `dash/charts.js` no longer leak.
- The router uses `scrollTo` instead of `scrollIntoView`.
- The `.fur` animation pauses.
- **The before/after re-measurement never ran**, because the agent was stopped. The gains are unconfirmed. The baseline numbers and the CDP drivers are in `/private/tmp/claude-501/-Users-priyanshu-Desktop-Forensic-Tool-ForenSight/4f67d501-6ced-415e-b5e4-fc07c3a9251e/scratchpad/drv/`. That is session scratch and may be gone, so rebuild the drivers if needed.
- The baseline, measured on a loaded Mac:
  - the laptop report's main thread was busy for 25–46 s after load, and first contentful paint (FCP) came at 4.7–8.3 s;
  - the iPhone FCP was 1.4 s;
  - idle Constellation used 37% CPU;
  - Story and Correlation each had a 1.1–1.4 s long task;
  - Gallery took 590 ms to mount;
  - the Dashboard leaked about 618 nodes and 44 listeners per visit.
- Items in the ranking **not yet done or not verified**:
  - lazy per-route island decode;
  - skipping `sim.step` while panning;
  - caching the canvas rect in `regionAt`;
  - calendar-rail in-place `sel` patching with `closest()` delegation;
  - caching the time field in search.js `tOf`.

  Check the diff of `a940f3a` to see which of these the agent reached before it stopped.

**Verification state:**
- `npm test`: 306 / 306.
- Security audit of `65891f8..HEAD`: clean, nothing at Medium or above. It suggested two Low hardening items that were not done: a CSP meta tag, and an allow-list on the `thumbSrc` MIME type.
- **Full `dotnet test` was stopped at about 53 minutes, on the operator's word.** It had 5 failures, all suspected to be load-induced because the Mac was running 2 VMs, headless browsers and 3 agents, but none is confirmed. The failures:
  - `SpotlightHostileInputTests.A_hundred_thousand_deep_chain_and_many_leaves_finish_quickly`
  - `ScanRunnerModuleSkipTests.Skipping_the_running_module_keeps_its_facts_credits_it_incomplete_and_continues_the_scan`
  - `Gui.PhoneChromeTests.Phone_modules_step_renders_and_can_be_screenshotted`
  - `Gui.ScopePhoneTests.Choosing_connected_phone_lists_phones_and_gates_on_a_ready_one`
  - `Gui.ScopePhoneTests.Discovery_footprint_is_carried_into_the_scan_session`

## 2. Reports produced this round
- **Linux** is a real elevated `full-forensic-sweep --lab --no-carve` on the Ubuntu VM: 17,700 facts, Seize verdict at 62/100.
  - `/Volumes/exFAT/ForenSight-runs/vm-results/linux/verify/full-forensic-sweep-20261119T051439Z/report-latest.html` uses the current template.
  - `report.html` in the same folder is what the scan itself wrote.
  - The 3.7 GB `.lime` RAM image was not pulled; it was deleted on the VM.
- **Android, before and after**, spliced: `/Volumes/exFAT/forensight-phone-runs/android-check/{android,android110,iphone}-{before,after}.html`. Screenshots are in `shots-before/` and `shots-after/`.
- **Windows: none.** See §3, item 2.

## 3. Open items, in order
1. **Re-run the 5 failing .NET tests** on a quiet machine, then the full `dotnet test`. Run the Windows and Linux CI filter before any tag (memory: pre-tag cross-OS suite).
2. **Windows licence refused under load.** On a freshly booted Windows VM, Defender pins the CPU, and `SerialReaderWindows` (30 s timeout, `SerialReaderWindows.cs:104`) times out on `Win32_DiskDrive`. The result is `SerialUnreadable` and LICENCE REFUSED, twice. WMI alone took 22–45 s. A field laptop booted on-scene could hit the same thing.
   - Decide: either a longer timeout or a retry before failing closed.
   - This is a security change, so it needs operator sign-off. Never fall back to a weaker anchor.
   - Then re-run the Windows sweep. The VM's DHCP address moved to `172.16.247.132`; pass `WIN_VM_HOST=Priyanshu@172.16.247.132 VM_HOST=Priyanshu@172.16.247.132`.
3. **Finish the Linux and Mac name/key audit.** It was stopped partway; only the fixes in `76ee19c` landed. The brief is §4 A.
4. **Measure the performance fixes** and finish the not-done items listed in §1. The brief is §4 B.
5. **Carving can't run on the Linux VM.** Output on the same device is correctly refused, and the VM has a single disk. `verify-linux-module.sh full-forensic-sweep` therefore always fails unless `--no-carve` is passed. Either add a second virtual disk for `--output`, or make the script pass `--no-carve` for the template and disclose it.
6. **Android collector data bugs (C#, not touched):**
   - Calendar `start_utc` reads 1974 for an all-day birthday and 2036 for a deleted, untitled event; the 2036 date propagates into Activity Day and the Correlation Coverage reference time.
   - `installed_on` reads 2008-12-31 on system apps, which is the build epoch.
   - PII and Regex hits carry no `*_utc` field, so the "Top findings" Date column is blank on both phones.
7. **Filter Search module pane onto `bindPick`.** This is ROUND10 §2 item 2, still open.
8. **Regenerate the iPhone report once through `ZzRegenReport`** (`FS_REGEN=1`, next folder `-regen19`), plus the Mac report, and open them for the operator. This is ROUND10 §2 item 1(d), not done.
9. **Clean-up (ROUND10 §2 item 5):** the CLAUDE.md commands line is **done** this round. Still to do: the worktree `../ForenSight-constellation`, the branches `design/constellation-ui` and `feat/filter-single-select`, and the obsolete mockups. Remove the worktree and branches once item 1 passes.

## 4. Paste-ready agent briefs

**A — Linux and Mac name/key audit (report-frontend).**

The report source is `src/report-template` (the next UI). Run `npm run build:next`, then splice with `python3 -I tools/ui-next/reinject.py <report.html> src/report-template/dist-next/template.html <out.html>`.

- Payload: `/Volumes/exFAT/ForenSight-runs/vm-results/linux/verify/full-forensic-sweep-20261119T051439Z/report.html`, with facts.json beside it.
- Visit every sidebar screen and every module and sub-artifact page, including the archetype views.
- Look for these signs of field-name or sub-artifact-name mismatch:
  - blank cards;
  - "null", "undefined" or "NaN";
  - empty columns where facts.json has the key;
  - lanes labelled "Unknown";
  - axes running to 1970 or 2036;
  - console exceptions.
- Fix each with a minimal front-end diff, reusing the column-map pattern in `screens/device.js`. Use one-line comments. Do not redesign anything. Do not touch C#; list collector gaps separately.
- Then do the same pass on the Mac report, `/Volumes/exFAT/ForenSight-runs/2026-11-18-constellation/report-v3.html`. It needs `thumbs/` beside it, so splice into the same folder.
- Drive headless Brave in real time over CDP. Do not use virtual time.
- Keep your driver in your own folder under `/Volumes/exFAT/ForenSight-runs/linux-check/driver/`. Existing drivers are in `/Volumes/exFAT/forensight-phone-runs/android-check/driver/` (`shot.mjs <file> <outdir> <prefix> route1,route2`).
- Run `npm test`. Do not commit, and do not copy into Resources.

**B — Measure the performance fixes and finish them (perf-engineer).**

- Baseline: §1 of `docs/HANDOFF-ROUND11.md`.
- Payloads, re-spliced into the current template:
  - laptop: `/Volumes/exFAT/ForenSight-runs/2026-11-18-constellation/report-v3.html`;
  - iPhone: `/Volumes/exFAT/forensight-phone-runs/2026-CF-0105-regen18/2026-CF-0105/report-constellation.html`.
- Measure: boot main-thread busy time, FCP, idle Constellation CPU, rail actions (all-years, open year, day drag), category zoom, Story and Correlation long tasks, Gallery mount, and the dashboard leak over 5 visits. Put each before and after side by side.
- Then implement the unfinished items in §1:
  - skip `sim.step` while panning or zooming with nothing dragged;
  - cache the canvas rect in `regionAt`;
  - calendar rail: patch `sel` in place, rebuild the ruler only when the year or period changes, use `closest()` instead of `elementFromPoint`;
  - cache the time field per sub-artifact in search.js `tOf`;
  - lazy per-route island decode, only if it is a small change.
- Use one-line comments.
- Run `npm test`. Do not commit, and do not copy into Resources.
- Measure on a quiet Mac: no VMs, no other browser agents.

## 5. Lessons this round
- **Read the guard before blaming the host.** Both refusals were the product working as designed: carving refused to write to the evidence disk, and the licence failed closed on an unreadable serial. Neither was a bug to code around.
- **Agents stopped mid-edit can leave half-applied changes.** The stopped audit agent left a comment that swallowed a `p.facts.push(f);`, which silently drops facts. After stopping any editing agent, read its diff line by line before committing.
- **Check the VM's IP when SSH times out.** DHCP moved the Windows VM from `.128` to `.132`. Before trusting the new address, compare the host key against `known_hosts` with `ssh-keyscan`.
