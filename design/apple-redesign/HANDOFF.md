# Handoff: Apple-design redesign mockups (report + GUI)

Branch `design/apple-redesign-mockups`, last commit `8b238f6` before this file. Everything is committed. Nothing is merged to `main`. The operator will state their next decisions in the new chat — read this first, then wait for them.

## What the operator asked for, in order
1. Redesign the four top report screens (Dashboard, Correlation, Story, Machine summary) with the apple-design skill, free of the current UI's biases. Shown as PNGs.
2. For every artifact module, the most optimal and minimalist non-table view — "full-fledged, not half-cooked".
3. Use agents: makers, a reviewer, a critic. Commit from time to time.
4. Make it interactive HTML, not just PNGs.
5. A ForenSight Blue theme alongside the black one (they loved it "at first sight").
6. Black + blue mixes (they found blue-only-in-the-sidebar counterintuitive), darker versions, other colours, and one theme chosen freely.
7. The same redesign for the desktop GUI, in the blue theme.

## Standing rules for this branch
- **The apple-design skill (`~/.claude/skills/apple-design/SKILL.md`) is the governing design system here.** Name it in every brief. (Memory `apple-design-skill-for-ui` records this branch exception: the operator said to ignore the current UI's biases.)
- Severity semantics stay fixed in every theme: four tiers, one colour each; Critical split into encryption (solid pill, lock) vs live indicator (outlined/hatched, target).
- Agents never use `open` or any GUI app; view PNGs with the Read tool. Only open Brave when the operator asks.
- Commit at each checkpoint, Priyanshu Malik as the only author, no Claude trailer.
- `artifacts/` matches a repo `.gitignore` rule — add it with `git add -f`.

## Where things are (all under `design/apple-redesign/`)
| Path | What | Built by |
|---|---|---|
| `index.html` | Launcher linking everything (regenerate: `python3 make-index.py`) | Maker A, extended by main session |
| `themes.html` | All 12 themes side by side, click to open live | main session |
| `foundation.css`, `shell.js` | "Quiet Glass" tokens/components; app shell, theme dropdown, `FS.sheet`/`FS.tip`/`FS.menu` | Maker A (+ theme switch by C and main) |
| `theme-blue.css` | ForenSight Blue | Maker C |
| `theme-midnight.css`, `theme-paper.css`, `theme-more.css` | Midnight; Case File (paper); Blue room/black cards, Black room/blue cards, Horizon, Abyss, Obsidian, Spruce, Ember, Aubergine | main session |
| `top/` | Dashboard, Correlation, Story, Machine summary + state variants; `data.js` is the single source of truth (23 findings: 2 Critical, 6 High, 15 Medium) | Maker A |
| `artifacts/01-09` | Conversation, People, Web journey, Execution ledger, Process tree, File explorer, Gallery & reader, Hits in context, Persistence board | Maker B1 |
| `artifacts/10-18`, `00-catalog` | Permission matrix, Neighbourhood graph, Lifespans, Event timeline, Console, App shelf, Evidence chain, Calendar, Spec sheet; catalog of all 209 sub-artifacts | Maker B2 |
| `ARCHETYPES.md`, `archetype-map.json` | 18 archetypes covering all 209 sub-artifacts (verified by script) | planner |
| `gui/` | Desktop app: setup, scope, modules, scan (Maker G); done, licence, licence-error, settings (main session). `GUI-NOTES.md` | Maker G + main |
| `png/` | `top-*` (black), `blue-*`, `midnight-*`, `paper-*`, `themes/*`, `art-*`, `gui-*` | various |
| `DESIGN-NOTES.md`, `artifacts/B1-NOTES.md`, `B2-NOTES.md` | Design rationale, palette tables, contrast ratios, apple-design checklists | makers |

## Tooling
- Render: `swift render.swift "<page>.html?theme=<key>" <out.png> <width> <height|0 for full page>`. Runs off-screen (window at -30000; don't revert). Theme keys: black, midnight, inkroom, bluecards, horizon, blue, abyss, obsidian, spruce, ember, aubergine, paper. GUI pages default to blue.
- `render-all.sh` re-renders the black top PNGs. `artifacts/r.sh`, `mk.sh`, `page.sh` are the makers' helpers.

## Open items (not done)
- **Review + critic of the 18 archetype screens** was started and stopped by the operator before reporting. Not run.
- **Intent check of ForenSight Blue** was stopped too — the operator liked the result as is.
- **No real-browser click-through** of anything: makers only rendered or checked for JS errors. Filters, drawers, drag and Esc are untested by hand.
- **Case File** is tuned on Dashboard, Story and Process tree only; other archetype pages may show dark wells/strokes hard-coded in `b1.css`/`b2.css`/artifact JS.
- B2 chart colours are hard-coded in `11-connection-graph.js`, `13-event-timeline.js`, `14-console.js` (don't follow themes).
- Blue/other themes drop the red "Seize" glow behind the Dashboard verdict (hero glow follows the theme). Decide whether urgency should keep a red glow.
- Spec sheet draws 3 of its 28 shapes; catalog thumbnails are icons, not live miniatures.
- Critic proposed merging Correlation into Story (3 screens); the operator asked for four, so it was kept at four with distinct jobs. Raise only if relevant.
- `Binary Integrity Heuristic` is emitted (`LiveIocAnalyzer.cs:267`) but has no entry in `sub-artifact-briefs.json` — a real gap on `main`, found by the planner.
- Nothing here is wired into `src/report-template` or the Avalonia GUI yet; these are mockups.

## Paste-ready agent briefs (agents die with the chat)
**Reviewer (archetypes):** "READ-ONLY reviewer for `design/apple-redesign/artifacts/` (18 archetypes + catalog, PNGs `png/art-*.png`, specs `ARCHETYPES.md`). The apple-design skill governs. Check spec fidelity, B1 vs B2 consistency (spacing, card anatomy, header, drawer, pills, tooltips; CSS duplicated between b1.css and b2.css that belongs in foundation.css), fixed severity semantics, data realism (fabricated phone/PII), interaction standard, PNG craft defects, catalog links resolve. Output Must/Should/Nice, ≤30 items, tagged B1/B2 + file. Never use `open`."

**Critic (archetypes):** "Image-only critic (Apple HIG reviewer crossed with an AXIOM/OUTRIDER examiner). Look at every `png/art-*.png`. Per archetype: Ship/Fix/Rethink, Keep, Kill, Change. Does each view beat a sorted table at 2am? Does it scale to 50k rows? Family resemblance across the 18? Top 7 changes. Blunt. Never use `open`."

**Maker (fixes or new screens):** "Build on `foundation.css` + `shell.js` (`FS.mount`), additive changes only, apple-design skill governs, interactive and offline (no fetch), render each page with `render.swift` and look at every PNG with Read before reporting. One-line code comments. Never use `open`."
