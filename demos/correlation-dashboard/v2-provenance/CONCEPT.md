# v2-provenance: Provenance Flow

**Hero question:** *How did this lead get here, and which record proves each step?* A left-to-right ledger: source module → record → entity chain → lead. Records are nodes, so every claim visibly rests on one.

## Wireframe, 1440×900 (px)

```
     ┌────────────────────────────────────────────────────────────────────────────────────────┐
   0 │ ForenSight · 2026-CF-0042 · DESKTOP-7Q2K · acq 03 Oct 10:15 UTC       [Light|Dark]     │ 44 glass
  44 │ 5 leads ●High 2 ●Med 3 ○Crit 0 ○Low 0 │ Posture HIGH 11 │ 17/19 modules ran ↓          │ 56
 100 ├─ HERO 1048 ──────────────────────────────────────────────────┬─ LEADS 344 ─────────────┤
     │ [Flow|Network] Groups▾ ‹Lead 1 ×› ‹range ×›      ▶  Fit      │ 5 leads · J/K           │ 40
     │ SOURCE 132 ribbons 80 RECORD 160 ┃ CHAIN 556        LEAD 80  │ ▌HIGH COR-DLRUN-01 · 11 │
     │ WinArt 6   ══════╗   ① Chrome Dl ┃ host→file═file→proc→ip ▐L1│ invoice_0921.exe …      │
     │ EvtLog 4   ════╗ ╚═  ② UserAssist┃        ↑ Run key       ▐  │ ① Downloaded from …     │
     │ Browser 2  ══╗ ╚═══  ① Chrome Dl ┃ host→inst ┊none┊ tor→… ▐L2│   Browser › Chrome Dl   │ flow 520
     │ Live IoC 2 ══╩═════  ① UserAssist┃ VeraCrypt→backup.hc┄┄USB▐L3│ ② ③ ④ ⑤ …               │
     │ +4 modules ×1        ① Security  ┃ raj→svc_backup→Admins  ▐L4│ score bars · 4/4 types  │ open 552
     │ ░Deleted Files 0     ① UserAssist┃ bleachbit ┊none┊ log   ▐L5│ notes · other expl.     │
     │ ░2 Lab modules: not run  raj rail┃  inspector 380 slides →   │ Investigative lead ·…   │
     ├──────────────────────────────────────────────────────────────┤ ▌HIGH COR-TOR-01 · 9    │ 52
 672 │ STORYLINE  histogram + brush 40 · 7 source lanes 126         │ ▌MED COR-CONT-01 · 6    │ dock 200 · cards 52
     │ axis 20 · [Source|Account] · collapses to 44                 │ ▌MED COR-ACCT-01 · 6    │
     │                                                              │ ▌MED COR-WIPE-01 · 5    │
 900 └──────────────────────────────────────────────────────────────┴─────────────────────────┘
  ↓  Accounts, 24 h strips (½) │ Coverage & limits + absence statement (½)
     ▸ Collection summary <details>: KPI tiles · facts per module · severity mix, as-is
```

## Placement

- **Hero + storyline dock ≈ 80% of the fold**; dock collapses to 44 px.
- **Leads rail right:** the flow ends at the claim it supports. One card open (Lead 1 by default, so frame one shows a lit path).
- **Sankey fused into the flow's left edge**, not a band: d3-sankey ribbons module → record, one unit per record, so no double counting. Grey stubs: Deleted Files (0 records in leads), 2 Lab modules (not run): the absence statement, drawn.
- **Groups ▾** control: all 7 with counts, zeros shown.
- **Inspector:** 380 px drawer over the hero's right edge: source record (`ref`, `rec`) plus citing lines.

## Flow (SVG, deterministic)

- Lanes = leads (severity → score); height ∝ record count.
- Entity x = topological depth along `EDGES`, ties by id.
- Record chip ①–⑤ (lead-card numbering) + mono source; hairlines to its `el` entities.
- Account 'raj' = one vertical rail, never copies.
- Observed solid · match dashed (+ "weak · volume label only") · flow arrowed.
- **Gaps drawn:** where a lead's note says no record links two items (installer ⇄ tor.exe, bleachbit ⇄ log clear), a break labelled "no linking record".
- Type-icon tile, severity ring, cyan selection halo.

## Network (force-graph)

Same nodes, seeded from flow coordinates, so the flow visibly relaxes into a network. charge −150 (max 400), link 70, collide r+6, decay .4, warmup 60, cooldown 200, rest. Drag restarts physics; double-click pins. Lead → `zoomToFit` + hull. "verb · record" labels on hover/zoom.

## Linking

One shared state for both modes. Lead lights its lane/nodes/events, rest 22%. Evidence line ⇄ record chip pulse both ways. Event ⇄ node. Brush dims, never moves. Breadcrumb chips in the toolbar.

## Motion budget

- Particles on the selected path only: ≤30 dots, 3 passes (~4 s), stop; ▶ or record-hover replays.
- Glow on the selected path only. Dims 180 ms, drawer 200 ms, network relax ≤3 s.
- Static equivalent: arrowheads + step numbers always. Reduced motion: no particles, instant. Print: SVG native, canvas → `<img>`.

## Minimalist and impressive

The hero is the argument; no cards inside it. Colour = severity + cyan; neutral ledger rules, mono record ids. Rivers of records into one glowing chain appear only for the selected lead.

## Riskiest decisions

1. **Fused Sankey:** +100 px of hero, but module totals less glanceable; nodes carry counts, ribbon hover reads "Windows Artifacts → Lead 3: 2 records".
2. **Leads on the right:** breaks the list-on-left habit; J/K and the verdict band keep them findable.
3. **raj rail:** honest, but eight converging edges could read as "raj did everything". Rail edges keep their kind, so "path in profile" stays dashed.
