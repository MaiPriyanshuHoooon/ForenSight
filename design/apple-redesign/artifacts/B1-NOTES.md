# B1 archetypes 1-9: notes

Shared: `b1.css` (components on foundation tokens), `b1.js` (page header with View | Table toggle, glass drawer with scrim/Esc/x that grows from the clicked element, fixed tooltip via `data-tip`, filter wiring, viz tools). Each `NN-slug.js` is one archetype. `mk.sh` writes the html shell, `r.sh` renders a PNG.
Every main file is interactive offline (no fetch): filters filter, Table toggle shows a filterable raw table, drawers open and close, viz tools zoom/reset/expand. Each `-state.html` variant is the same page with `window.VARIANT` preset.

## Apple-design checklist (principle that drove each decision)
| # | Archetype | Skill principle | Decision |
|---|---|---|---|
| 1 | Conversation | Grouping and mapping; Purpose | Send/receive is spatial (right accent vs left neutral); calls and group notices are centred so a thread reads as one story. Alias next to the sender name is a direct, specific label. |
| 2 | People | Simplicity not minimalism; wayfinding | Contact-card grid with a letter index (iOS Contacts model); service accounts folded, people on the machine first. |
| 3 | Web journey | Grouping; clarity through order | Sessions are the unit (30 min gap), searches get the largest type, the dossier is a sticky second pane so context never leaves. |
| 4 | Execution ledger | Clarity through contrast and spacing | One row per program; the run count is the biggest number, corroboration is filled dots (a labelled encoding); Out of place is pinned first, OS is folded. Zooming the chart drives the row strips (spatial consistency). |
| 5 | Process tree | Spatial consistency; wayfinding | Real indentation with guide lines, disclosure rotates in place, left edge carries analyzer severity only. Identical helpers fold into one row. |
| 6 | File explorer | Grouping and mapping; direct labels | Folder tree + contents + per-folder histogram; deleted items ghost (struck, 50%) with plain recoverability words; deleted counts live on the tree so you can find them. |
| 7 | Gallery and reader | Purpose; simplicity | Photos grid by day with corner badges; Notes switches to a reading layout. Tile size zoom is the only control on the grid. |
| 8 | Hits in context | Hierarchy; direct labels | The matched value is the headline, masked by default with reveal; the checksum seal explains why a Medium became High. Context highlights the match. |
| 9 | Persistence board | Grouping and mapping | Columns are the trigger (when it starts), the lifted outlined cards are "Not stock", stock is folded with a count. |

Materials (skill 12): sheets and the toolbar are glass; everything that scrolls or updates (stages, trees, cards) is a solid fill. Drawers float over the page with a scrim and push content back, never push layout. Typography (skill 15): foundation role classes, large headline text tighter, numerals tabular. Drawers originate from the clicked trigger (transform-origin set from its rect).

## Known gaps
- Tree dragging is not implemented (expand/collapse, expand-level zoom and fold only).
- Scroll-edge fade is used under the toolbar (foundation) but not inside the stage cards; stage cards have no sticky header to fade under.
- PNGs show drawers without blur (renderer), so their 97% opaque fill shows slight bleed-through.
- Other threads in Conversation, and most folders in the explorer, hold stub data.
