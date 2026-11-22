# Report Redesign Principles

How to analyse and restructure any report screen or module so that an investigating officer anywhere in India can act on it quickly, whether or not that officer is technical. Learnt from the operator's walkthrough of the Dashboard (2026-11-20). Apply it to every module the operator names, without being told the individual changes. Wording rules live in `docs/WRITING-STANDARD.md`; this file covers what to show, where, and how it behaves.

## 1. The reader and the goal

- An investigating officer on scene. They may be technical or not, and they have no time to read.
- Every element must answer a question that helps them act: what was found, where it is, how serious it is, and what was not checked.
- Tone: like a tier-one commercial tool (Magnet OUTRIDER and AXIOM, Cellebrite). Short, specific, professional. No technical jargon, no long explanations, no describing the screen.
- The goal of a redesign is to restructure the information: eliminate, merge, move, reword, and add intelligence. It is not to restyle.

## 2. Rules

1. **Specific, not generic.** Name the program, file, address, account or device that was found. A rule or category name is engine vocabulary and never the headline.
   - Bad: "Program arrived and ran".
   - Good: "Downloaded Program Was Run — p5tool (priyanshu)".
2. **The engine keeps its rules, and the report translates them.** Backend keys and rule ids stay as they are. The front end maps them to plain, specific headings. It derives the display from stable keys (ids, linked findings, module ids), never by parsing prose. C# text is updated to the same words so the GUI and `facts.json` agree.
3. **Plain names a non-technical officer understands, grounded in tier-one tools.**
   - Vague category names fail: "Compromise", "Content of Interest", "Data Movement".
   - Names that say what happened pass: "Malware and Unauthorised Access", "File Sharing and Transfer".
4. **Delete, do not explain.** Remove:
   - caveats ("A low score is not evidence of innocence")
   - suggestions and recommended actions (unless the operator asks for them)
   - control hints ("Select a kind to show or hide it")
   - "at a glance" descriptions of what a card is
   - rule mechanics ("Analysers do not count as independent sources")
   - anything repeated elsewhere
5. **Concise and complete.** Key information is never cut off with "…". Shorten the words instead, and let the line wrap.
6. **Real module names everywhere.** Use the module display name shown in the sidebar, never an internal id (`crossplatform.browser`). This covers tooltips, the Scan Activity Log, sources, confidence, record drawers and charts. Check every new screen for it.
7. **Show the finding, not a button to the finding.** If a button only reveals key facts (wallet address, server address, encryption state), show those facts on the card itself. Keep one or two navigation buttons at most, named after the screen they open.
8. **Most important first.** Reasons come before mechanics, critical items before others, and the object before its context.
9. **Every navigation lands visibly.**
   - A link to another screen or section scrolls the exact target to the TOP of the view and highlights it for about 3 seconds (`landOn`). This applies inside panels too.
   - A panel opened from inside a panel has a Back button.
   - If a link's target does not hold the information, link to the place that does.
10. **Charts explain themselves.**
    - Axes have titles and human units (clock time, not "1.7 min").
    - Nothing draws outside the plot.
    - Zoom with the wheel, pinch or the buttons; drag (hand cursor) pans; double-click resets. A zoomed view states its range and lists what happened in it.
    - A legend click shows only that item; Shift-click combines items.
    - Hover shows one short plain line and the real module name, never a paragraph.
11. **Headline numbers are cards,** not a run-on line of text.
12. **Spacing and alignment are consistent.**
    - Sections have even gaps between them, and cards in a row have equal heights.
    - Rows line up across cards, and every item is shown (no "+1 more" when there is room).
    - Hover highlights the item under the pointer, not its whole container.
13. **Every number and every criterion opens its items.** A score, a count or a "+4" can be clicked. It opens the exact items behind it (which history, which VPN, which file). Each item links to the artifact itself and lands on it.
14. **Evidence lists are clean.**
    - Group by artifact type: the header is printed once and each item gets its own full-width row with the exact value.
    - Long values wrap inside the card.
    - Duplicates are removed before counting.
    - "Source" names the artifact type the item came from, not an unrelated module.
15. **A summary shows everything its detail has.** If a card summarises a panel's reasons, it lists every reason; it never drops some silently.
16. **Wide one-line hover cards.** Every hover card is wide enough that each row reads on one line.
17. **Fix the class.** One reported defect means sweeping every screen for the same defect.
18. **Never reveal the engine.** No rule ids (`COR-…`), HQ pack names, "rules checked / not checked", unlinked "single signals" or any coverage of what the engine tried. These are backend internals; they stay in data only.
19. **One card per item, one card per topic.** Findings linked by a shared trace (same name stem such as svchost-*, same hash, same drop folder, same download source, same remote session) are one card: the summary names the topic and each member gets an "Also:" line saying what it did. Every finding about the same file, program or account is one card, merged across rules and groups and placed in the group of its most severe finding. Two cards that differ only in a step ("downloaded" vs "opened") are duplicates. A reference to the same finding is listed once in any detail.
20. **Lead with the evidence.** The real fact is the headline of a detail ("sync-notes.txt — keyword 'dead drop' on list financial-crime-terms"), at the same text size as the rows around it. Remove supporting sections the reader does not need (Sources, Modules, Assessment Area, Points).
21. **One way to open a thing.** If clicking an item opens the artifact, there is no separate "Open Artifact" button.
22. **Explain the meaning, then the mechanics.** A correlated finding opens with one short plain summary that joins the steps into what they mean ("svchost-update.exe was set to start automatically and ran 6 times"). No heading tag, path or jargon in that line. Flows read as plain-sentence stories with the time gap on each arrow; graphs show labelled relationships ("starts", "ran as"), never unlabelled links.
23. **Collapse repeats, keep the times.** The same act many times is one row with a count and a date range; expanding it shows an aligned When / Event / Recorded In table.
24. **Simple professional English, insight at first glance.** Short sentences and common words, the way a professional tool writes; never casual, never formal-complex ("ran", not "was executed"). Every screen gives the investigator a useful insight at first glance: to the point, with no duplication.
25. **No redundant views.** A second view that repeats another screen's content (Timeline's Investigation view repeated Correlated Findings) is removed, along with buttons that only lead to it.
26. **Fixed-size, balanced cards.** A card keeps its natural size even with little data; it never stretches to fill a row. Blocks move to the shorter column so no large empty area is left. Words of the same role (verdict tiers) render at one size.
27. **Calm motion.** A highlight lasts 1 s. Landing scrolls to the top but never past the natural end of the content (no added blank space). A panel-to-panel hand-over and Back swap content in place, with no fade or slide. No clutter lines between unrelated items. Items in one list (correlated findings in a group) are separated by a neutral hairline. Arrows in a flow strip carry travelling chevrons, like the graph edges.
28. **Readable artifact detail.** Raw XML, JSON or hex never shows as the value; decode it into labelled rows.
29. **One focused graph.** A graph shows only the selected item, never everything in one graph. It keeps its physics (drag, settle), opens fitted and zoomed in, and has Zoom In, Zoom Out and Reset as icon buttons inside the graph card (top-right, with tooltips), never text links in the header.
30. **Other explanations stay, up front.** The counter-explanations are evidence for the examiner. They get their own card above the flow, before the steps, in screen and print.
31. **Rank by what happened, not by what the report holds.** "Most used" or "most run" is ranked by the real counts in the artifacts (run counts, executions). When no count exists, the basis is labelled ("seen 3 times").
32. **Stay in the screen.** In a master-detail screen, every column scrolls on its own (hidden scrollbar). Scrolling the master list moves the selection, and the detail follows.
33. **Group names are investigator areas.** Use names such as "Hash and Keyword Matches" and "Anti-Forensics and Concealment", never engine words such as "flagged".
34. **The verdict is a statement.** The Triage Assessment word (Seize, Review, Low) is the biggest text on the Dashboard, at one size for every tier. When sizes differ, raise the smaller ones; never shrink the larger.
35. **No retired or internal modules.** Retired analysers (Machine Posture) and any module the investigator cannot act on are hidden from every screen, including their mentions inside other artifacts.
36. **Module names, never module ids, anywhere.** Every field, hover, cited-by entry, search result and log line shows the sidebar display name (`crossplatform.liveioc` → its real module name), through one shared formatter.
37. **One count everywhere.** A count that appears on several screens (correlated findings on the sidebar, Dashboard and Evidence Map) comes from the same source as the page it opens.
38. **Topic cards: the summary says it once, member lines add detail.** Under a topic summary, each member gets a terse line with its own folder and acts ("svchost-helper.exe — AppData\Local\Temp · set to start · ran 3 times"), never a repeat of the summary sentence.
39. **Graphs give each member room.** In a graph with several members, each member has its own neighbourhood; shared nodes sit between them; no label hides another.
40. **One spacing rhythm.** One value each for: page head → first section, section heading → card, between sections, card padding and grid gap. These come from the UI.md tokens and are applied in shared CSS. A per-screen margin that breaks the rhythm is a defect. Check by measuring the gaps, not by eye.
41. **Balanced columns keep a clear gap.** When blocks move to balance two columns, there is a visible gap and a neutral hairline between the moved block and what is above it; the moved blocks stay together.
42. **Side panels span the full height.** A panel runs the full viewport height (top to bottom inset) on every screen, whatever its content. It has a tight head, 8 px from a section header to its content and 16 px between sections. A subtitle that repeats the rows below is removed.
43. **Verify interactions, not just compilation.** Every interactive change is tested in a headless browser with real clicks and wheel events (open, Back, Esc, scroll) on all three reports before hand-over.
44. **One headline, then the fields.** An artifact detail opens with the sub-module and module line, then the artifact's key information in the fewest words that say it: one word when one word does ("Discord", "Signal", "VeraCrypt"), a short phrase or sentence only when needed ("priyanshu visited github.com"). Never a location, a store name or a module id in its place. No Who/What/Where/When chips, no risk card, no description card, no stat tiles; the time appears once; All Fields is open. The severity pill shows only when the artifact is scored.
45. **Explain jargon in one line.** A sub-module or module name a non-technical officer would not understand (Prefetch, ShellBags, Persistence Path Evasion, Threat Signals) gets one plain line under it. Plain names get none.
46. **Unscored is grey.** An artifact or module with no score is drawn in a neutral grey, never in the Low colour. Each severity filter shows exactly its tier. Medium and High are clearly different hues.
47. **Click outside closes.** Clicking anywhere outside an open card, popover, menu or panel closes it, on every screen.
48. **Step through details.** A detail panel opened from a list has Previous and Next arrows (and arrow keys) to move through that list. The arrows sit in a fixed footer at the BOTTOM of the panel, with "3 of 14" between them; the fields scroll above it.
49. **Return to the start.** Coming back to a map or graph screen opens it at its default overview, not at the last zoom. A click on empty space zooms back out. Wheel stepping covers every module, not only the zoomed region.
50. **Open in Table lands on the row.** A link from a detail to its table opens the Table view, pages to the artifact, scrolls that row to the top under the column headers and highlights it for 1 s (`landInTable` in `views/table.js`). The same holds for any link that names one artifact.
51. **One light across panels.** Every side panel (Dashboard sheets and the artifact drawer) uses the same backdrop and the same page dim. On a hand-over or Back the backdrop is created already visible: no fade in, no fade out, no flash between dark and light.
52. **Maps stay large.** A map or graph never splits into more than two columns; it picks one or two, whichever fills the card best.
53. **No footnotes about what is not drawn.** Lines such as "1,761 artifacts have no date and are not on the chart" or "54 artifacts are dated before first use" are removed. A chart shows what it shows.
54. **Paging never loses state.** Wheel paging moves by the same step as the page buttons, does nothing at either end, and keeps whatever is open (the artifact list, the panel) rebuilt after the page changes. Back always returns to the previous level.
55. **One value, one hit, even in glued text.** A matched value (email, number, keyword) never includes neighbouring words joined by text extraction ("Kaksha1mallik…@gmail.comMobile"). It is folded into the real value, with every place kept; misreads (0O3) stay separate.
56. **Scanner text is one neutral line.** An explanatory field value written by a module (timestamp meaning, recovery note, heuristic note) is one short neutral sentence: no capitals for emphasis, no caveat paragraph, no instructions.
57. **Table rows stay one line.** Every table cell holds its value on one line at a fixed row height and ends in "…" when it is longer than the column; text never spills into or overlaps the next row, and rows never grow to fit a long value. The full value is in the hover and the record drawer. Rule 5 still governs headlines, cards and panels, not table cells (operator, 2026-11-22).
58. **Gallery tiles show the values, all of them.** A Media Gallery tile lists only the matched values, without the type label in front ("7548 9274 6939", not "Aadhaar Number 7548 9274 6939"), and lists every value it holds. Pictures that hold the same matched value set are one tile even when the images are not byte-identical, with the other pictures listed as further locations (operator, 2026-11-22).
59. **Artifact page head is one block.** Under the artifact-type title sits its one-line description; there is no separate "About This Artifact Type" card. The view switcher sits in the title row, right-aligned, never on a row of its own (operator, 2026-11-22).
60. **A row's label is its content.** Wherever one artifact is named in a single line (Evidence Map nodes and lists, drawer headline, timelines), show what it holds, never just the app or module name. A message shows its text, a call shows who and which way ("+91 98… · Missed incoming"), a contact shows the name. A long body becomes one short summary line that keeps only what needs telling (who, what, amount, link host), with the full text in the drawer. This applies to every module, not only WhatsApp (operator, 2026-11-22).
61. **One severity count: unique findings.** Every severity count (Dashboard meters, Priority Findings header, Device Summary tiles, hero headline) counts findings after duplicates are merged, the same number Critical Findings shows. Raw match totals are never shown beside or instead of it (operator, 2026-11-22).

## 3. Procedure when the operator names a module or screen

1. **See it.** Open it in the Windows, macOS and Linux reports (and the phone reports when asked). Screenshot every state: default, hover, click, panel, nested panel, zoom, filter, empty.
2. **Interrogate every element** with these questions:
   - What question does it answer for the officer?
   - Is it specific?
   - Would anyone miss it if it were deleted?
   - Is it repeated elsewhere?
   - Is it cut off?
   - Does it show an id or jargon?
   - Does every click land visibly, with a way back?
   - Is the chart readable without explanation?
3. **Classify each element:** Keep · Reword · Make Specific · Add Intelligence · Merge · Move · Delete.
4. **Name things the tier-one way,** in plain words, and propose the names.
5. **Present the redesign before building:**
   - a table (element → change → why)
   - a mockup built on a real reinjected payload
   - the open questions

   Wait for approval. The operator may correct any line.
6. **Build:**
   - The front end derives the display from keys; C# vocabulary is updated to match.
   - Add tests for every display map (a tripwire against the C# ids).
   - Reinject the three laptop payloads, screenshot every state, show the operator, then commit.

## 4. Worked example — Dashboard (2026-11-20)

| Element | Before | After | Rule |
|---|---|---|---|
| Triage Assessment card | Counts line, callout sentence, "Do not move funds" and "Review N correlated findings" buttons | Key Findings list with real objects (FileVault on /, wallet address, server address); Critical Findings button; How the Assessment Was Reached | 4, 7 |
| Not examined | One sentence cut at 60 characters and "View Scan Coverage" | Short labels, complete; "Details" opens the panel at Not Examined, highlighted | 5, 9 |
| Assessment areas | Compromise, Content of Interest, Data Movement | Malware and Unauthorised Access, Hash and Keyword Matches, File Sharing and Transfer | 3 |
| Criteria | "Program arrived and ran", "Binary or command heuristic" | "Downloaded Program Was Run", "Attack-Pattern Command or Altered Program" | 1, 3 |
| Reasons | "Anonymity tool ran, or Tor with bridges: bridge transports: obfs4, snowflake, Tor last wrote its state at …" | "Tor or Anonymity Tool Used — Bridges: obfs4, snowflake" | 1, 4 |
| Panel | Recommended Actions, Also Noted, caveat, confidence sentence with module ids | Reasons first; areas; "Moderate · Browser Data, Document Text"; Not Examined; Back on nested views | 4, 6, 8, 9 |
| Critical/Priority Findings card | A separate list on the Dashboard | Deleted; reached from the Triage Assessment card | 7 |
| Evidence Map card | Whole card highlights on hover; "+1 more"; misaligned tiles; description line | Each tile its own link with its own hover; every module shown; aligned grid; no description | 4, 12 |
| Scan Activity | Toggle legend, unreadable zoom, overflowing Running Total, unlabelled y-axis, paragraph tooltips, module ids | Solo/Shift legend, wheel zoom, clock axis, list of actions in the zoomed window, clipped plot, axis title, one-line tooltip with module name | 6, 10 |
| Counts | One line of text | Six stat cards | 11 |

Round 2:
- remove the duplicate sidebar link
- drag pans with a hand cursor
- Key Findings equal the Reasons
- "flagged file" names what matched (keyword, hash list) and what happened
- Confidence removed
- every criterion opens its items
- the engine log reworded to plain first sentences

Operator decisions on the Dashboard:
- the legal-plain area names
- the counts line removed
- facts only on Key Findings rows, with no handling tags such as "Keep powered on"
- a zoomed chart lists its actions

## 5. Checklist for every agent brief

Paste it into every report-frontend brief, alongside the WRITING-STANDARD rules:

- [ ] Specific objects shown, no generic rule names
- [ ] No caveats, suggestions, control hints or descriptions
- [ ] No "…" on key information
- [ ] Module display names only
- [ ] Every link lands at the top (never past the content end) with a 1 s highlight; nested panels have Back; panel hand-overs do not fade
- [ ] Every number/criterion opens its items; items deduped, grouped, linked to the artifact
- [ ] Wide one-line hover cards; summaries list everything their detail has
- [ ] Charts: axis titles, clip, wheel zoom, hand-drag pan, solo legend, one-line tooltips, zoomed window lists its actions
- [ ] Counts as cards; aligned, equal-height cards; item-level hover
- [ ] The same defect class fixed on every screen
- [ ] No rule ids, rule coverage or engine internals visible
- [ ] One card per item; references deduped; one way to open a thing
- [ ] Meaning-first plain summary; repeats collapsed with times; raw XML decoded
- [ ] Easy professional English; fixed-size balanced cards; no redundant views
- [ ] One focused graph with zoom buttons; other explanations above the flow; rankings by real counts; master lists scroll in place
- [ ] Verdict word full size; no retired modules or module ids; one count source; topic member lines terse
- [ ] Artifact detail: one headline (fewest words), jargon explained in one line, no chips/risk/description/stat cards, time once, All Fields open, Prev/Next
- [ ] Unscored grey; filters exact; outside click closes; maps return to overview
- [ ] Prev/Next at the panel bottom; Open in Table lands on the row; one backdrop, no fade; maps at most two columns; no "not drawn" footnotes; paging keeps state; glued values folded
- [ ] One measured spacing rhythm; side panels full height; hairlines between list items; flow arrows move; interactions tested with real clicks and wheel
