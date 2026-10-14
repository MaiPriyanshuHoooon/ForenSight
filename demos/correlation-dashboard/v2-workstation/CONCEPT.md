# v2 · workstation

**Strategy.** A three-pane analyst workstation, modelled on Defender's attack story, AXIOM and Blueprint. Screen 1 fits the viewport.
- **Hero question:** "What is connected to this lead, and when did each piece happen?"
- **Screen 2 asks:** "How strong is the evidence?"

```
VERDICT 64: case-line / tiers · posture · coverage › · theme
─────────────┬──────────────────────────────────────────────
LEADS 340    │ chips [F3×][time×]       /search Fit Unpin  32
F3 open ≈420 │ GRAPH ≈1060×560        ┌INSPECTOR 380┐
F1 F2 F4 F5  │ hulls, rings, legend   │over edge    │
 80 each     │ DOCK 200→44: histogram+brush 36
keys hint    │ 7 group lanes ×20 + counts, axis 16
── screen 2: matrix / accounts+24h ⅔ | coverage ⅓ / collection
```

**Placement.**
- **Verdict band.** The verdict merges into the case header.
- **Open lead card.** It shows the sub-scores, the lead's matrix row, numbered evidence lines with source chips, notes, alternatives, and the "not an evaluative opinion" label.
- **Timeline dock.** Its lanes are the triage groups, and the lane labels filter by group. Each event sits in its primary lane, with ghost ticks in its secondary lanes. Empty lanes show 0, which states the absence.
- **Screen 2.** It holds everything else.

**Graph.**
- **Engine.** force-graph with the brief's constants. Nodes are sorted by id, and each lead seeds its own sector. It warms up, settles, then rests.
- **Nodes.** A neutral disc carries the type icon, and the shape encodes the type family. Severity is a ring; raj's ring is split per lead.
- **Labels and edges.** Labels stay at a constant 12 px. Edges are solid (seen), dashed (match) or arrowed (flow).
- **Hover.** Non-neighbours dim to 15%.
- **Drag.** Dragging reheats the layout; the node springs back unless double-click pinned.
- **Lead selection.** A hull is drawn and the view zooms to fit it.

**Linking.**
- **One selection, one filter.** Lead, node, edge, group, time and source together form one selection. Each part becomes a removable chip, and Esc pops the last one.
- **Dimming.** Everything outside the selection dims to 25%. The brush only dims; it never deletes.
- **Cross-highlighting.** Hovering an evidence line or an event pulses its node. Selecting a node lights its events. A matrix cell opens its record.

**Motion.**
- **Graph settle:** once, about 3 s.
- **Zoom:** 600 ms.
- **Inspector slide:** 180 ms.
- **Particles:** 3 s, then they stop.
- **At rest:** nothing loops.
- **Reduced motion:** none of the above.

**Matrix.**
- **Columns.** The 11 sub-artifacts from `lines[].src`, plus hatched columns for what did not run (Binary Integrity, USB-serial match).
- **Marks.** ● = the record names the entity. ○ = joined on a shared value (`EDGES.kind`).
- **Row totals.** Each row total equals `sources`: 5/4/4/1/2.

**Minimalist and impressive.**
- **Minimalist.** Three surfaces with hairline borders. Colour is spent only on severity and cyan. Screen 1 has no tiles.
- **Impressive.** A big, live graph wired to everything, and a matrix that reads like an examiner's tally sheet.

**Risks.**
1. **Lanes as groups.** Three lanes are nearly empty, and same-second events must stack.
2. **Viewport-locked first screen.** At 1366×768 the graph drops to about 430 px, and print needs its own flow.
3. **Matrix derivation.** A wrong ● is an overclaim a court will see.
