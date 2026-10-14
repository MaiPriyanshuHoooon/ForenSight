# ForenSight report: first screen redesign

This is the common brief for all five design directions. Read it fully before you design anything.

## 1. Product context

- **The tool.** ForenSight is an offline, on-scene forensic **triage** tool. Its users are law enforcement, defence and incident responders.
- **The output.** It produces one static HTML report. The report opens on a laptop (1366–1920 px wide), at HQ or in the field, with no network. It is also printed into case files.
- **The problem.** Today the first screen shows only counts: facts per module and a severity mix. Investigators said it does not tell them what is really suspicious.
- **The new first screen leads with *correlated leads*.** Each lead joins forensic records from different modules on a shared identity: the same file, program, account, process or address.
- **Founder's decisions so far:**
  - **Loves** the live correlation graph and the storyline timeline. Wants the graph **big and alive**, like VirusTotal Graph, where nodes move, settle and react when dragged. Today it sits small and static inside a card.
  - **Keep** the correlated summary (the lead cards).
  - **Keep** the old dashboard content as-is, in a "Collection summary" area: KPI tiles plus the facts-per-module and severity-mix charts.
  - **No MITRE ATT&CK anywhere.** That is a threat-intel framing. ForenSight's own 7 triage groups replace it (see `shared/case-data.js` → `GROUPS`).
  - **Not cluttered.** Today's demo stacks equal glass cards and feels busy. The result must be minimalist and impressive, at the level of a tier-1 enterprise product.
- **Previous demo, for reference only:** `../index.html`. Screenshot: `scratchpad/shots/v1-demo.png`. **Do not copy its layout.** Its problems:
  - the graph is too small, with tiny labels
  - too many equal-weight boxes
  - the group strip takes a whole band
  - MITRE is present

## 2. Research digest (what tier-1 tools do)

**Layout**
- **One hero.** Graph plus timeline take about 70% of the first screen. Everything else is smaller and lower in contrast.
- **Overview first, then zoom and filter, then details on demand** (Shneiderman).
- **Reveal detail progressively.**
  - One lead open at a time; the others collapse to about 48–88 px.
  - The inspector slides **over** the graph's right edge (360–400 px). It never takes a permanent column.
- **Glass only on static chrome** (top bar, graph toolbar, drawers). Content cards are solid with hairline borders.
- **Colour is spent only on:**
  - severity (4 fixed hues)
  - selection, focus and brush (cyan accent)

  Everything else is neutral. Pair every colour with an icon or text so a greyscale print still reads.
- **The time bar docks directly under the graph** (KeyLines/KronoGraph, Neo4j Bloom Slicer, Linkurious):
  - a histogram with a range brush
  - swimlanes under it
  - the brush **dims** out-of-range nodes; it never deletes them, so the layout does not jump
- **Linked views.**
  - One shared selection (a lead, node, event or time range) drives every panel.
  - Hovering cross-highlights in both directions.
  - Non-matching items dim to about 20–25%.
  - A filter-breadcrumb row shows the active filters as removable chips.
- **Sizing guide at 1440×900.** These are suggestions; your direction may deviate if it has a reason.

  | Element | Size |
  |---|---|
  | Verdict band | 56–64 px |
  | Leads column | 340–360 px |
  | Graph | ≥ 480 px tall |
  | Timeline dock | 180–220 px; collapsible to about 44 px |

- **Avoid the "command-centre tile grid":** equal-weight tiles re-create the clutter.

**The live graph (VirusTotal-style)**
- **The engine.** VirusTotal Graph is built on **force-graph**: Canvas 2D plus d3-force. Use it:
  `https://cdn.jsdelivr.net/npm/force-graph@1.51.4/dist/force-graph.min.js` (global `ForceGraph`, MIT).
  - For a collision force, add `https://cdnjs.cloudflare.com/ajax/libs/d3/7.9.0/d3.min.js`:
    `fg.d3Force('collide', d3.forceCollide(r + 6))`.
  - Optional Sankey: `https://cdn.jsdelivr.net/npm/d3-sankey@0.12.3/dist/d3-sankey.min.js` (global `d3.sankey`, needs d3 loaded first).
- **Settle, then rest.**
  - `warmupTicks(~60)`, then visible settling (`cooldownTicks(~200)`), then stop.
  - The live feel comes from **interaction**: dragging restarts the physics, neighbours follow, and the node springs back on release unless pinned. Double-click pins a node; show a pin glyph.
  - No endless jiggling.
- **Physics constants in one block.** Starting points for ≤100 icon nodes:
  - charge −150 (distanceMax 400)
  - link distance about 60–90
  - collide = r + 6
  - velocityDecay 0.4
  - Nodes sorted by stable id, so the same evidence gives the same picture.
- **Node style.**
  - The entity **type** is shown by an icon drawn as a canvas path (or a data-URI image) plus a muted tint or shape.
  - The **severity** of the lead it belongs to is shown by a ring or badge (rose for High, amber for Medium).
  - Never encode type and severity with the same colour.
  - Selection is a cyan halo.
  - Size is by importance: `clamp(6 + 3·√degree, 6, 18)`, or bigger for accounts.
- **Edges.**
  - `observed` = solid
  - `match` = **dashed** (an inference; it must never look like a direct observation)
  - `flow` = arrow, with optional **directional particles** (`linkDirectionalParticles`)
  - Edge labels (verb · source record) appear on hover, on selection, or when zoomed in. Labels stay the same size on screen (`fontSize/globalScale`).
- **Hover highlights the neighbourhood:** neighbours stay at full strength and everything else drops to about 15%.
- **Clicking a lead:**
  - calls `zoomToFit(600, 60, n => inLead)`
  - draws a translucent **hull** around that lead's nodes in `onRenderFramePre`
- **Print.** On `beforeprint`, copy the canvas into an `<img>` that shows only in print.
- **Reduced motion.** Respect `prefers-reduced-motion`: no particles, and zooms jump instead of animating.

**Visualisation strategies.** Each direction owns one; all five must still include the live graph and a storyline.

| Strategy | Answers fastest |
|---|---|
| Node-link canvas | What is connected to X? |
| Provenance flow (left-to-right directed graph or Sankey: module → record → entity → lead) | How did it get here? |
| Narrative briefing (annotated timeline + scroll steps) | What happened, when? |
| Lead × module corroboration matrix + small multiples | How strong is the evidence? |
| Actor dossier (account ego network + storyline/Marey chart + 24 h strips) | Who did what? |

Animated playback must **not** be the only way to read anything. Studies show it is slower than small multiples for analysis. Any animation needs a static equivalent.

**Court defensibility (US FRE 1006 / 107 framing)**
- Every mark resolves to record IDs.
- Dashed inferred links never look like direct observations.
- Layouts are deterministic.
- Animation ships with a static equivalent.

## 3. Hard constraints (apply to every direction)

1. **Design tokens = UI.md v2 "Dark Glass", plus the §1a "Light Glass" variant.**
   - Copy the token block **verbatim** from the `<style>` at the top of `../index.html`. It starts with `:root {` and runs through `:root[data-theme="dark"]`.
   - The page is dark-first, follows the OS (`prefers-color-scheme`), and carries a **Light / Dark toggle** that sets `data-theme` on `<html>`.
   - Store the choice in `localStorage`, wrapped in `try/catch`.
   - Do not invent new hex colours. Alpha variants of existing tokens are fine.
   - **Canvas drawing must read the colours from the CSS custom properties at runtime** (`getComputedStyle`) and redraw on theme change. Never hard-code a colour that only works in one theme.
2. **Severity has exactly four tiers**, with these colours, everywhere:

   | Tier | Variable |
   |---|---|
   | Critical | `--red` |
   | High | `--rose` |
   | Medium | `--amber` |
   | Low | `--slate` |

   Cyan (`--accent`) is for selection, focus and brush only.
3. **Fonts:** IBM Plex Sans and IBM Plex Mono from Google Fonts (`<link>`), weights 400/500/600. Mono is for paths, hashes, IPs and timestamps.
   - Scale: 12–13 / 14 / 16 / 18 / 24, with hero numbers at 32–36.
   - ALL CAPS only for 12 px micro-labels, with 0.5 px letter-spacing.
4. **Data.** Inline the **entire** `shared/case-data.js` verbatim as your first `<script>`. It defines `window.CASE`. Read everything from `window.CASE`.
   - Never invent other facts, and never add MITRE or tactic labels.
   - You may *derive* views, e.g. counts or a lead × module matrix built from `FINDINGS[].lines[].src`.
5. **Required content.** Your direction decides placement, size and emphasis, but everything below must be reachable.
   - Verdict (lead counts by tier, the posture chip, a short coverage line).
   - The **leads** (correlated summary), with numbered evidence lines, source chips, score with sub-scores, corroboration, notes, "Other explanations to rule out", and the label "Investigative lead · not an evaluative opinion".
   - The **live graph**, with an inspector for nodes and edges that shows the source record.
   - The **storyline** (time-linked).
   - The **7 triage groups** as a filter. Merging them into timeline lane labels or a compact control is allowed.
   - **Accounts.**
   - **Coverage & limits**, plus the absence statement.
   - The **Collection summary**: the old KPI tiles plus the facts-per-module and severity-mix charts, kept as-is. Collapsed or below the fold is fine.
6. **Wording (court-safe).**
   - Observation first, then source.
   - Banned words: "suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to".
   - Use "account 'raj'", not "the user".
   - Never assert links made from time proximity alone. Juxtapose instead.
7. **Linked selection.**
   - Selecting a lead highlights its nodes and events and dims the rest.
   - Hovering an evidence line pulses its node.
   - Hovering a storyline event lights its node.
   - Brushing time dims the graph.
   - Selecting a node lights its events.
8. **Responsive.** The design is for 1440×900 first, but it must not break at 1366×768. At 400 px wide it must stack into one column with no horizontal page scroll; tables and the timeline may scroll inside their own containers.
9. **Single self-contained file:** `v2-<slug>/index.html`.
   - Start with `<!doctype html>`, the charset and viewport metas, and `<title>`.
   - Include `[hidden]{display:none!important}`.
   - Load libraries **only** from the pinned URLs above (cdnjs, jsdelivr or unpkg, exact versions). Everything else is inline.
   - No `alert`/`confirm`/`prompt`, no print button, no external images.
10. **Accessibility.**
    - Visible focus.
    - Keyboard: J/K moves between leads, Esc clears.
    - `aria-pressed` on toggles.
    - `prefers-reduced-motion` respected.
11. **Write nowhere else.** Only your own `v2-<slug>/` folder. Do not touch the ForenSight repo, other variants or git.

## 4. Process

**Round 1, concept.** Write `v2-<slug>/CONCEPT.md` (≤ 500 words) and return its full text in your final message. It must contain:
- the strategy and the one question your hero answers
- an ASCII wireframe at 1440×900, with the size of each region
- what sits where and why; what is hidden or deferred
- the graph's behaviour (layout, physics, node and edge style, interactions)
- how linking works
- the motion budget
- what makes it minimalist **and** impressive
- the 3 riskiest decisions

**Do not write HTML in round 1.** The orchestrator (senior designer) reviews all five concepts and sends you feedback.

**Round 2, build.** Build `index.html`, then check it yourself with a headless screenshot, once in each theme:

```bash
HS="$HOME/Library/Caches/ms-playwright/chromium_headless_shell-1228/chrome-headless-shell-mac-arm64/chrome-headless-shell"
"$HS" --headless --disable-gpu --hide-scrollbars --blink-settings=preferredColorScheme=1 --window-size=1440,900 --virtual-time-budget=8000 --screenshot=<scratchpad>/shots/<slug>-light.png "file://<abs path>/index.html"
"$HS" --headless --disable-gpu --hide-scrollbars --blink-settings=preferredColorScheme=0 --window-size=1440,900 --virtual-time-budget=8000 --screenshot=<scratchpad>/shots/<slug>-dark.png "file://<abs path>/index.html"
# preferredColorScheme=0 → dark, =1 → light (verified). --force-dark-mode does NOT switch prefers-color-scheme.
```

- Read the PNGs with the Read tool and fix what you see. At most 3 screenshot passes.
- Also take a 1440×2400 full-page shot to check below the fold.
- Syntax-check your script: extract it and run `node --check`.
- Report what you built, every deliberate deviation from this brief, and anything not working.

**Round 3, polish.** The orchestrator screenshots every variant side by side and sends specific fixes.

## 5. Quality bar

- **Judged against:** Palantir Blueprint density, VirusTotal Graph liveliness, Linear restraint, and the i2 / AXIOM evidence vocabulary.
- **Generic looks to avoid:**
  - purple gradients
  - emoji
  - every element in a rounded glass card
  - a giant hero number with nothing to say
  - an accent bar on every card
  - centring everything
- **The first frame must look finished at rest.** No content waiting on scroll or animation to appear.
