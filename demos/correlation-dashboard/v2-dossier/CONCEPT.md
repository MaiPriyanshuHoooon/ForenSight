# v2 · Actor Dossier (`dossier`)

**Hero question: who did what?** The page opens on a case-file dossier for account 'raj', with a live ego network that pins raj at the centre and a storyline of the 6 days.

## Wireframe, 1440×900
```
0   ┌TOP·glass·44: case·exhibit·acquired·[Light|Dark]──────────────────┐
44  ├VERDICT·56: 5 leads·High 2·Med 3│Posture High·11│coverage→Limits──┤
100 ├DOSSIER·360─────────┬EGO GRAPH·1080×560─────────────────────────────┤
    │[raj][svc][Admin–]  │toolbar·glass: Ego|All·Group▾·Fit·chips×   ┌──┤
    │raj·36px·SID        │   ╭F1╮        ╭F3╮                       │IN│
    │first/last seen     │   ╰──╯ (raj) ╰──╯                        │SP│
    │24h strip·56        │  ╭F2╮   ●   ╭F4╮  petals = lead hulls    │38│
    │LEADS: 1 open,      │       ╭F5╮                               │0 │
    │others 48px         │                                          └──┤
660 ├STORYLINE·240 (→44): Storyline|Keyframes·▶Replay·histogram+brush──┤
    │raj        ━●━━━━●━●━━●━━━━━━━●●━━━━━●━━●━                      │
    │svc_backup              ╰●●●━━━━━━                              │
    │No account   ●     ●              ●     ●     (≤15 lines)       │
900 └──────────────────────────────────────────────────────────────────┘
```

## Placement
- **Dossier column:** account tabs, first and last seen, a 24-hour strip and the account's leads, one of them open. Administrator is a stub (disabled, never logged on, no lead).
- **Toolbar:** a menu of the 7 triage groups, and filter chips.
- **Below the fold:** every lead grouped by triage group, the ranked entity cards, Coverage & limits, and the Collection summary, kept as-is.

## Graph
- force-graph (charge −150, link 75, collide r+6) settles once, then rests. Dragging restarts the physics; double-clicking pins a node.
- **Petals:** each lead owns a fixed sector inside a hull tinted by its severity.
- **Encoding:** icon = type, ring = severity, cyan = selection. Match edges are dashed.
- **Pivot:** "Open dossier" in an account's 380 px inspector re-centres the graph on that account.

## Linking
One shared state drives every view, and anything outside it dims to 20%. A lead zooms to its petal, an evidence line pulses its node, and knots and nodes light each other. The brush dims nodes but never removes them.

## Storyline
Lanes: raj, svc_backup, **"No account in record"**, and up to 12 entities. Each line spans its first to last record, so svc_backup's line starts at its creation, and lines pinch together where they share a record (i2 theme lines).

## Motion budget
- One settle of 1.5 s or less, a 600 ms zoom, one pulse. Particles appear only on the selected lead.
- **Replay** is opt-in. Its static twin, **Keyframes**, shows six day frames, with the undated mount marked as such.
- Reduced motion turns animation into jumps.

## Minimalist and impressive
The page is full-bleed with hairlines, no cards and colour only for severity, with the petals and the pivot carrying the drama.

## Three riskiest decisions
1. **raj appears in all 5 leads,** so raj's ego network is the whole case and could pin everything on raj. Mitigations: events with no account get their own lane, and raj→tor.exe stays dashed.
2. **Leads sit in a 360 px column,** so an open lead has to scroll.
3. **Lanes are fixed rather than free-flowing.** They print well but lose some drama.
