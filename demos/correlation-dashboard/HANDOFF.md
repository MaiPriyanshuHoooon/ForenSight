# Handoff: correlation page demo (updated 2026-10-17)

**Read this first in a new chat.** It records where the Correlation page demo stands and every decision Priyanshu made. The next rounds are about visualizations. The 2026-10-14 five-variant round (`v2-*` folders) is superseded. Keep those folders for reference only.

## Where it is

- **Branch:** `demo/correlation-findings`, pushed to GitHub. It builds on `demo/correlation-viz`. **Never merge a demo branch into `main`.** When the design is final, the real version is built in `src/report-template` on a feature branch.
- **Open it:** `demos/correlation-dashboard/v3-findings/index.html` opens directly in a browser, with no build step. Fonts and logo load from `src/report-template/src`. force-graph 1.51.4 loads from jsdelivr; that is fine for a demo, but the real build must vendor it (offline rule).
- **To get a checkout in a new chat:** `git worktree add <scratch dir> demo/correlation-findings`.
- **Files in `v3-findings/`:**

| File | Holds |
|---|---|
| `index.html` | Page shell, CSS tokens (dark + Light Glass), app chrome |
| `app.js` | Fictional case data (5 findings), findings list, Flow, Graph, Storyline, tooltips, record drawer, hover focus, theme |
| `views.js` | Activity card: one-year calendar, hour-of-day heatmap, the page-wide date and account filter |
| `summary.js` | Summary cards: What changed recently, Programs, Network endpoints |
| `NOTES.md` | Early decision notes (older; this file supersedes them) |

- **Screenshot check:** `~/Library/Caches/ms-playwright/chromium_headless_shell-1228/chrome-headless-shell-mac-arm64/chrome-headless-shell --headless --window-size=1440,900 --virtual-time-budget=4000 --screenshot=<png> file://<path>`. To capture a state, inject a script into a temp copy of `index.html` (`setTimeout(()=>{ select(3); tab(true); focusStep(0,2); setRange(363,363); applyTheme('light') }, 400)`), then delete the copy.

## What the page shows now (top to bottom)

1. **App chrome:** the real navbar (100 px) and sidebar (264 px), 32 px content padding, and the sun/moon theme pill in the header.
2. **Title line:** "N suspicious findings · dates · account · change". The **change** link jumps to the filter in the Activity card.
3. **Findings list (left):**
   - **Findings are the leads**, named by intent ("Possible malware dropper", "Anonymous browsing", "Hidden encrypted data", "Account abuse", "Covering tracks").
   - **Collapsed card:** badge, name, steps in words, time span.
   - **Open card:** 3–5 short evidence lines, each with its source record, plus an amber "unusual hour" tag where it applies.
4. **Flow / Graph tabs (right):**
   - **Flow:** module → record → item chain, with small `>` chevrons flowing along the selected chain. The chevrons never draw over circles.
   - **Graph:** force-graph with each finding on its own spoke from raj.
     - Nodes stay where you drop them; "Reset layout" undoes that.
     - No coloured background areas.
     - Wheel zoom is off; use the +/− buttons.
     - Labels scale with the graph and never collide.
   - **Icons:** both use SVG icons per item type.
5. **Storyline:** one solid line per finding, in time order.
   - The selected line glows and flows.
   - Dragging across it zooms the whole page to those dates.
   - Steps at an unusual hour get a dashed ring.
6. **Activity card:**
   - **Filter controls:** From/To dates, presets (Incident week, Last 30 days, Last 90 days, Whole year) and an account filter (All / raj / svc_backup). They filter the WHOLE page.
   - **One-year calendar:** click a day, shift-click to extend. Days with finding steps are outlined; silent stretches have an amber dashed outline.
   - **Hour-of-day heatmap:** one row per day for 14 days or fewer, otherwise an average week. An amber dashed outline marks an hour unusual for this machine, judged per day.
   - **Counts:** unusual hours, plus the silent stretches in range.
7. **What changed recently:** a compact table with 7- or 30-day window tabs, category tabs with counts (amber when unusual), and columns What / Type / First seen / Finding.
8. **Programs:**
   - **Order and filter:** Most run / Rarest tabs and an "Only unsigned" toggle.
   - **Columns:** Program, Runs (bar + number), Signed, First run, Last run, Ran from.
   - **Amber marks:** "unsigned", and any folder under Downloads, Temp, Desktop or AppData\Roaming.
9. **Network endpoints:**
   - **Layout:** External / Local network / This PC, sized by connection count, with a ring for anything connected at acquisition.
   - **Source:** read from the PC's own records. ForenSight never connects anywhere.
   - **On an air-gapped PC:** only local and loopback entries appear; an external one is a finding in itself.

**Everywhere:**
- **Hover:** every mark shows details (time, severity, item, process, launched by, account, record ID, finding).
- **Click:** clicking a step opens the **record drawer**: its fields, the raw record and an "Open in Filter Search" stub.
- **Hover focus:** hovering a step fades everything else and pulses that step's item in the flow, graph and storyline.
- **Date filter:** applies to the list, flow (out-of-range steps fade to 22%), graph (out-of-range items fade), storyline and heatmap.
- **Date style:** full form `01 Oct 2026 08:57 UTC`, short form `01 Oct 08:57`, and "live" for anything captured at acquisition. Digits are tabular.

## Priyanshu's decisions (do not re-ask)

- **Base:**
  - the provenance "fancy" flow (modules → records → items, wired);
  - findings ARE the leads;
  - Flow first, Graph as a tab.
- **Removed, do not bring back:**
  - Machine posture.
  - Collection summary (deferred, may move elsewhere).
  - Coloured hull / background areas behind groups, including on selection.
  - Faded mini-chains inside the flow.
  - The "not a normal app" chips.
  - Separate cards for process tree, file journey and person lens. Their only unique fact, "Launched by", lives in the hover details; the account filter replaces the person lens.
  - Summary cards: Data horizon, Devices & networks, "Where the evidence comes from" (Sankey), collection treemap.
- **Kept on purpose:**
  - Intent names for findings. The court-safe factual names were offered and declined.
  - The heatmap.
  - What changed recently (7 and 30 days).
  - Programs (most run + unsigned).
  - Network endpoints.
- **UX rules:**
  - Minimal text, readable at first sight.
  - Nothing scrolls the page on click.
  - The date filter is NOT pinned/sticky (tried, rejected); it lives in the Activity card but applies everywhere.
  - Range can be set from the filter, the calendar or the storyline.
- **Workflow:**
  - Ask Priyanshu MCQs (AskUserQuestion) for direction.
  - Show the HTML in the browser (`open <file>`), not PNGs.
  - Commit and push every round to this branch.

## Related work on `main` (done, 2026-10-15 to 2026-10-17)

- **`e37a04b`: investigator-chosen display time zone.**
  - GUI Case setup box, or `--timezone <IANA>` on the CLI.
  - Offsets come from embedded data, never from the target. The report has a chosen-zone ↔ UTC switch; `facts.json` stays UTC.
  - Plus `case.sqlite` beside the report (default on, `--no-db` to skip) and a `SHA256SUMS.txt` output manifest.
- **`b20e4d0`, `c77ebdd`: GUI and report polish.**
  - Clicking or tabbing into the time zone box opens the full list.
  - The theme control is ONE component in the GUI, the report and this demo: a segmented pill with a sun icon (Light) and a moon icon (Dark), one outline, a thin divider, the active half washed cyan with a cyan icon. The icons look the same in both themes. Do not switch it back to text or to separate buttons.
- **Running the GUI from source:** the repo sits under `~/Desktop`, which macOS privacy protection (TCC) blocks for the elevated relaunch. The admin copy cannot read its own `runtimeconfig.json` and dies silently.
  - Run it from a copy outside the Desktop: `cp -R src/ForenSight.Gui/bin/Release/net8.0 /tmp/fs-gui && /tmp/fs-gui/ForenSight.Gui`.
  - Add `FORENSIGHT_NO_ELEVATE=1` to skip the password prompt for a visual check.
  - Packaged builds on USB or in Applications are unaffected.
- **Open bug, offered, not yet approved:** when the elevated relaunch fails for any reason, the app exits silently. Proposed fix: check the elevated copy actually started; if not, stay open unelevated with a "Couldn't restart with administrator rights" notice.
- **Unverified:** Windows/Linux real-host runs of the time zone and manifest code.

## Relaunch brief for a design agent (paste-ready)

> You are continuing the ForenSight Correlation page demo. Read `demos/correlation-dashboard/HANDOFF.md` on branch `demo/correlation-findings` in full, then `v3-findings/index.html`, `app.js`, `views.js`, `summary.js`. Work only inside `demos/correlation-dashboard/v3-findings/`. Respect every decision in the handoff. Never reintroduce removed items. Keep text minimal, keep both themes working (use the CSS tokens, never hard-coded colours; SVG colours go through `add()` which maps `var(--x)` to style), keep the page-wide date/account filter respected by anything you add, and check your work with the headless screenshot command at 1440×900 in dark and light. Apply this request: …
