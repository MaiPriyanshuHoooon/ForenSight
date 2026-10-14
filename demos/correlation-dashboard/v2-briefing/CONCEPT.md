# v2-briefing: Narrative Briefing

**Strategy.** A case briefing shaped like a martini glass: the verdict first, then one scroll step per lead beside a pinned picture that redraws for it, then free exploration. **Hero question: what happened, and when?**

## First screen, 1440×900
```
0   ┌─top bar 48 (glass): case·exhibit·acquired ··········· [Light|Dark]─┐
48  │48│NARRATIVE 420              │40│PINNED 884×820 (sticky)        │48│
    │  Five leads on DESKTOP-7Q2K:    ┌─toolbar 36 (glass)───────────┐   │
    │  two High, three Medium.        │ live graph, overview,        │   │
    │  Account 'raj' appears in       │ 5 faint hulls           560  │   │
    │  all five. (24/32)              └──────────────────────────────┘   │
    │  tiers·posture·coverage         ┌─storyline 220────────────────┐   │
    │  index: 5 leads × 48            │ 27 Sep─·─··─·─···─··─┊acq.   │   │
    │                                 │ annotated events ≤5×28       │   │
900 └─────────────────────────────────┴──────────────────────────────┘───┘
```

## Scroll step (lead 3 of 5)
```
○○●○○○                          graph: zoomToFit(lead), hull, rest 20%
HIGH·COR-DLRUN-01·tags          node badges ①–⑤ = evidence-line numbers
①…⑤ lines + source chips        storyline: bracket 01 Oct 08:57→acq.
score·notes·explanations·label  list: this lead's events, numbered
```

**What sits where.**
- Steps are prose between hairlines, not cards; inactive steps fade to text-3.
- Steps run by first record (Tor 28 Sep→BleachBit 03 Oct), so the bracket walks left to right. The verdict index ranks leads by severity.
- Step 6, "What this scan could not see": coverage, the absence statement, and the two groups with no lead. The picture lights the 6 dashed links and E:\backup.hc.
- Below the steps:
  - Graph 1344×620, same positions, with lead pills, 7 group chips and a breadcrumb.
  - Inspector over the right edge (380).
  - Storyline dock 200, collapsible to 44.
  - Accounts; Collection summary in a closed `<details>`.
- Under 900 px nothing pins; each step shows its static frame.

**Graph.** force-graph, settles once (60/200 ticks), brief's physics, stable ids. Type icon, severity ring, cyan halo. Solid observed, dashed match, arrowed flow. Hover dims the rest to 15%; drag springs back; double-click pins.

**Linking.** One selection {lead, node, event, range}. A step crossing the 45% band sets the lead. Evidence line → node pulse + event. Event → node halo. Node click → inspector with record and ref. Brush dims, never deletes. J/K steps; Esc clears.

**Motion budget.** One settle (~1.5 s). Per step: a 600 ms zoom and 200 ms fades. Only loop: the active lead's flow particles, paused off-screen. Reduced motion: zooms jump, no particles. No scroll-jacking. One painter renders six static frames; print gives each frame and its text a page.

**Minimalist and impressive.** One column of words, one picture, colour only for severity and selection. The picture follows the reader: camera glides, hull draws, badges match the line being read. Then it opens to full width.

**Riskiest decisions.**
1. Time order puts the High invoice lead at step 3. The severity index offsets it.
2. The text column leaves graph and storyline about 58% of the screen, not 70%; the full-width graph restores it.
3. Two graph instances and a frame painter could drift; one shared painter prevents it.
