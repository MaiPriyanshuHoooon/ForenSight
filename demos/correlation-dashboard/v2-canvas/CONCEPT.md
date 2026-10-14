# v2-canvas: Investigation Canvas

**Strategy:** node-link canvas. **Hero question:** *What is connected to X?* The graph is the page; everything else is chrome.

```
┌─verdict─band──────────────────────────────────────────────────────┐ 56
│ForenSight·2026-CF-0042  High2·Med3  Posture·High·11  17/19modules ◐│
├─canvas─1440×640─(71%)─────────────────────────────────────────────┤
│┌leads·340─────┐ [F3×][29–30Sep×]            [Groups▾][Fit][Labels]│
││Groups·all7▾  │    ╭F1╮     ╭F3──╮              ┌inspector·380──┐ │
││H·F3·invoice·11│        ◯raj                    │record·source  │ │ 640
││H·F1·Tor·····9│   ╭F2╮  ╭F4╮ ╭F5╮              │events·leads   │ │
││M·F2·F4·F5····│                                └on·click·only──┘ │
├─time─bar──────────────────────────────────────────────────────────┤
│histogram·3h·bars·+·cited·ticks·+·cyan·brush      [Source|Account]⌃│ 60
│7·swimlanes×18px·(collapses·to·44px)                               │ 144
└───────────────────────────────────────────────────────────────────┘
below fold: Accounts (2/3) | Coverage & limits (1/3) → Collection summary
```

## Placement
- **Verdict band (56 px).** Shows tier counts, the posture rating and a link to Coverage.
- **Leads rail.**
  - Floats over the canvas's left edge.
  - Solid, not glass, because the canvas behind it animates.
  - Each lead is a 64 px row: tier, code, title, score.
  - One lead expands at a time and carries all its required content.
  - Collapses to 48 px.
- **Triage groups.** A menu at the head of the rail, with counts. Empty groups are greyed and carry the absence line.
- **Inspector.** Slides over the right edge on click only.

## Graph
- **Engine.** force-graph with d3 collide. Charge −150, link distance 75, decay 0.4.
- **Determinism.** Sorted ids. `raj` is pinned at the origin, and each lead is seeded in a fixed sector.
- **Nodes.** Neutral discs with type icons. Tier is shown by a ring and an H/M letter. Labels stay 12 px at any zoom.
- **Edges.** Observed solid, match dashed, flow arrows with particles.
- **Hulls.** One faint hull per lead, labelled with the lead code. The hulls exclude `raj`, so they don't merge.
- **Interaction.**
  - Hover fades non-neighbours to 15%.
  - Dragging reheats the physics, and neighbours follow.
  - Double-click pins a node.
  - Clicking an edge opens its record.

## Linking
- **One state.** `{lead, node, range, group, hover}`, shown as removable chips. Esc clears it, and J/K step through the leads.
- **Lead.** Zooms to fit, strengthens the lead's hull, dims the rest to 20% and shades its time extent.
- **Evidence line hover.** Pulses its nodes.
- **Event hover.** Puts a halo on its nodes.
- **Node.** Lights its events.
- **Brush.** Dims out-of-range nodes and leads.

## Motion budget
- **Load.** 120 warm-up ticks, then about 1.5 s of visible settling, then stop.
- **Transitions.** Zoom 600 ms, drawer 200 ms.
- **At rest.** Only the flow particles move. Reduced motion removes them.

## Minimalist and impressive
- **Minimalist.** No tiles above the fold, and colour is used only for rose, amber and cyan.
- **Impressive.** The first frame shows the whole case: five labelled territories around account 'raj' that respond to touch.

## Riskiest decisions
1. **The overlays hide part of the canvas.** Mitigation: fit padding and a collapsible rail.
2. **No lead opens expanded.** Overview first; evidence is one click away.
3. **The hub is pinned.** This assumes the case has a hub. Without one, the layout falls back to sectors.
