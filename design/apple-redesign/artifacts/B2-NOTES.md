# B2 notes: archetypes 10 to 18 and the coverage catalog

Shared code: `b2.css` (view header, flag pill, drawer motion, per-view styles), `b2.js` (`B.mount`, `B.head`, `B.table`, `B.sheet`, `B.tipOn`, `B.tools`, `B.wireTools`), `map-data.js` (copy of `archetype-map.json`, no fetch). Pages are `NN-<archetype key>.html` plus `NN-<key>-<state>.html`. Every main file reaches its state variant by interaction.

## Interaction contract (all nine views)
Hover tooltips, click opens a glass drawer (close button, Esc, click-away on an invisible scrim, no dimming, content behind recedes to 70 percent), filters and segmented controls filter, `View | Table` swaps to a working table, zoom / reset / expand work on viz cards, graph nodes stay where dropped. Variant files only pre-set state and open the drawer settled (no animation) so PNGs are stable.

## Apple-design checklist (per archetype)
Skill sections: 7 spatial consistency, 12 materials, 15 typography, 16 principles (Purpose, Simplicity, Familiarity, Craft, wayfinding, grouping and mapping, direct labels).

| View | Decision | Principle that drove it |
|---|---|---|
| All drawers | `B.sheet` sets `transform-origin` from the clicked element and scales/blurs in, reverses on close; invisible scrim, never dims | 7 anchor to source, symmetric path; 12 parallel panel without a scrim |
| All sheets | Solid 97 percent heavy material, bright top edge; the footer divider is a gradient fade, not a hairline | 12 heavier surface for bigger structure, scroll-edge fade instead of dividers |
| All headers | Size, weight, leading and tracking move as one set (34/40 -0.032em title down to 11px +0.012em caption); count sits beside the title in lighter weight | 15 hierarchy from weight plus size plus leading |
| 10 Permission matrix | Columns are named capabilities, rows are apps, system grants above per-user grants; cell shape (filled, outline, half) says state, ring colour is reserved for analyzer severity; row and column highlight on hover | 16 grouping and mapping, direct labels; severity colour only where severity exists |
| 11 Neighbourhood graph | Three rings named in the side panel, process chip is the edge origin, legend explains line style and ring colour; counts stay plain | 16 simplicity (common path first, detail on hover), mapping; 7 drawer from the node |
| 12 Lifespans | One shared time axis, quiet hours shaded, rows ordered by time spent with the total written in the row label; Day/Week/Month is the zoom | 16 clarity through order and contrast; direct specific labels ("5 min and over") |
| 13 Event timeline | Day sections with sticky headers that fade out under chrome (blur plus mask, no border); headline is a sentence; outcome is a neutral pill; category colours are not severity colours | 12 scroll-edge effect; 16 purpose (answers "what happened, in order"); 15 weight carries the headline |
| 14 Console | Monospace pane in a darker, heavier well than the cards; tokens coloured by role; decoded base64 sits directly under its line in an inset; flagged lines list on the right is wayfinding to them | 12 material weight; 16 wayfinding, familiarity (it looks like a terminal) |
| 15 App shelf | Sections ordered by investigative interest, two section columns so single-tile sections do not strand whitespace; ghosted tile for removed apps; History is a separate designed ledger | 16 show the common path first, grouping; 6 simplicity not minimalism |
| 16 Evidence chain | Role headings over the columns name every link; the broken link is dashed and the missing next step is a grey dashed box, absence is drawn, not hidden; required "investigative lead" wording kept | 16 direct labels, honest status feedback; 12 no light-on-light (node fills are quiet, rings are the only colour) |
| 17 Calendar | One tint ramp for intensity with a numeric legend; selecting a day updates the strip beneath (control near what it affects); drawer holds the by-source counts | 16 mapping and proximity; 15 tabular numerals everywhere |
| 18 Spec sheet | About-This-Mac anatomy: large hero, grouped property sections that collapse, copy button on hover; negative security states are plain text, not badges; recovery key hidden until Reveal | 16 purpose, responsibility (privacy: ask at the right moment); 15 identifier in mono, labels secondary |
| 00 Catalog | Cards say the question first, thumbnail second; the 209 list is searchable and filterable by device so absence is visible | 16 wayfinding (where am I, what is there), direct labels |

## Screens checked and fixed against the checklist
- Drawer text bled through on the first pass: kept 97 percent opacity, solid footer fade.
- Event-timeline sticky headers were a hard dark slab: now a masked, lightly blurred fade.
- App shelf was one tile per row (3,130 px tall): now two section columns (about 1,900 px).
- Heatmap squares lost their intensity colours (CSS specificity): fixed, and the grid now fits without scrolling.

## Known gaps
- `shell.js` was changed by someone else mid-task: a "Black / ForenSight Blue" toggle and an "All times UTC" note now sit in the toolbar and overlap the case text on pages that render the long note (`18-spec-sheet*`). Not mine to edit; flagging.
- Sidebar labels do not name Privacy grants, Unified logs, Activity by day, App usage; `B.mount` inserts the item under the right intent group instead. The real nav needs those labels.
- Calendar year zoom is a single step (zoom property), not continuous; Lifespans week/month use generated sample sessions beyond the pinned day.
- Spec sheet covers 3 of its 28 shapes (device, volume diagram with recovery material, component blocks: stacked bar, gauges, funnel, checklist). Verdict hero and Off-host evidence list are not drawn.
- Catalog thumbnails are iconographic SVG, not live miniatures. Catalog links point at B1 files by their current names (`07-gallery.html` for the Gallery view).
