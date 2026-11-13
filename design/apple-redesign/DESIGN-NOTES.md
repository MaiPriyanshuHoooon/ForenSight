# Quiet Glass: ForenSight report redesign, top four screens

## The idea
The report is a briefing, not a control panel. Each screen answers one question in one sentence first
(Dashboard: what should I do? Correlation: what did they do? Story: in what order? Machine summary: what is this
machine and what do I do first?), then proves it. Chrome recedes: a floating translucent sidebar, a toolbar whose
blur fades out instead of a divider, system font, one interactive tint (blue) that is never a severity colour.
Colour is spent only on meaning: four severity tiers, plus Critical split into Encryption (solid, lock) and
Live indicator (outlined or hatched, target).

## Navigation
- Top: Dashboard, Correlation, Story, Machine summary (large rows, Correlation carries its finding count).
- Below a hairline: five intent groups, collapsed by default, each showing only its worst severity dot:
  User execution and activity, User files and storage, Network and communications,
  Persistence and non-standard programs, Device and system. Open group shows artifact pages with counts.
- Footer: Scan integrity. Case number and host live in the sidebar header; scan time and examiner in the toolbar.

## Per screen, which principle drove what
- Dashboard. Purpose and clarity via hierarchy: a 76px "Seize" verdict is the single bold move; five lens meters
  explain it; "Before anything else" lists the three Critical items with a next action. Simplicity not minimalism:
  charts are one level down and each says what it encodes (legend, axis, scale note). Chart colour is single-hue
  for counts, severity colours only for severity. Variant: the "How Seize was decided" sheet (materials, floats, no push).
- Correlation. Grouping and mapping: findings grouped by what the person was doing; the five summary cards double as
  filters. Show the common path first: two rows per group, "Show N more". Variant: the drawer lists the chain of steps
  with a vertical timeline, why it matters, and benign explanations to rule out. Content behind recedes (push-back).
- Story. Overview plus detail: a whole-scan strip with a brush, then seven lanes zoomed on the busiest seven minutes
  (clusters within 8 s collapse to a numbered dot). Below, the same events as three chapters with headline sentences.
  Variant: hover tooltip on a lane dot, linked highlight on its chapter row (spatial consistency).
- Machine summary. Direct, specific labels and plain language: sections named for contents (Encryption, Live threats,
  What the person did...). A sticky rail holds machine facts, a numbered order of work (a real sequence), and a "Not
  examined" list so absence is never read as clean. Variant: FDE evidence sheet.

## Typography and materials
System font stack (SF Pro on macOS, Segoe UI Variable on Windows). Size, leading and tracking move together
(11px +0.012em up to 76px -0.045em); hierarchy from weight and size. Bigger surfaces are thicker materials:
sidebar (28px radius, heavy), sheet (30px, heavier), popover (small, opaque). Reduced-motion, reduced-transparency,
increased-contrast and print fallbacks are in foundation.css.

## Renderer notes
`swift design/apple-redesign/render.swift in.html out.png [width] [height|0=full page]`. Pages set `window.__ready`.
The renderer uses a non-persistent web data store because WKWebView cached scripts between runs. Glass sheets are
tuned to 97% opaque in foundation.css because the snapshot showed page text through them; in a live browser the
backdrop blur renders, so the real surface can go back to about 86% (`--mat-sheet`).
Fonts: system stack only, nothing to load or ship. If the product needs identical rendering across OSes, add the
Plex woff2 files from src/report-template/src/fonts as a fallback after the system stack.

## For the second maker
Build on `foundation.css` + `shell.js` (`FS.mount({page, group, item})`, `FS.icon(name)`) + `top/data.js` (`D.sev(...)`).
Page skeleton: `<div class="app"><div class="main"><div class="page"></div></div></div>`. Sheets are appended to `body`
with `body.has-sheet`. Viz cards use `.card` + `.card-head` + `.viz-tools`. Copy any `top/*.js` as a pattern.

## Round 2: four screens, four jobs (supersedes the per-screen text above where they differ)
- Dashboard: verdict, order of work, the three criticals, one chart (a day click opens Story at that day). Scan stats are a footer line.
- Correlation: why artifacts are linked. Each row shows the join chain (for example Run key, Prefetch, Amcache, same path 2 s apart); filters really filter.
- Story: time only. Active days strip with quiet gaps compressed, zoomable lanes (clusters expand on zoom, empty lanes collapse), chapters that frame the timeline, UTC with local beside it.
- Machine summary: device facts only, grouped lists with hairlines, coverage split into checked-nothing-found and not examined.
- Shared runtime lives in shell.js: FS.sheet (dialog, scrim, Esc, focus trap and return), FS.tip, FS.menu. All counts derive from top/data.js.
- Regenerate PNGs: bash render-all.sh. Regenerate the launcher: python3 make-index.py.

## ForenSight Blue theme (second theme, alongside Quiet Glass black)

Switch: toolbar "Black | ForenSight Blue" (persisted in localStorage `fs-theme`, overridden by `?theme=blue|black`). `theme-blue.css` is loaded by `shell.js`, scoped to `[data-theme="blue"]`; layout, type, radii and motion are untouched. Renders: `png/blue-top-*.png`, `png/blue-art-*.png`.

Apple reasoning: Apple's dark mode never uses pure black chrome with neon accents. It layers desaturated, slightly tinted surfaces, keeps one interactive tint (systemBlue family, lifted in lightness for dark), and keeps system red/orange/yellow/green fully semantic. So the blue is carried by the canvas, the glass and the ambient gradients (ForenSight cyan to blue, low alpha), the one interactive tint is a single blue, and severity moves to Apple's dark system colours (a cleaner red than the old pink-leaning one). No saturated cyan on controls.

| Token | Black | ForenSight Blue |
|---|---|---|
| --canvas / --canvas-raised | #07090d / #0d1118 | #050a15 / #0a1325 |
| --label-1 / 2 / 3 | 246,248,252 .94 / 226,232,244 .68 / 214,222,238 .62 | 240,246,255 .95 / 204,220,247 .72 / 190,210,242 .72 |
| fills, hairlines | white alpha | blue-white alpha (150,195,255) |
| --tint / --tint-strong | #6ea8ff / #8dbbff | #3d9bff / #78b9ff |
| --sev-low / medium / high / critical | #5fd3a6 / #f3c24f / #ff8c4a / #ff4d5e | #30d158 / #ffd60a / #ff9f0a / #ff453a (Apple dark system) |
| materials (chrome, sheet, pop) | neutral greys | navy 9,18,36 / 13,24,46 / 20,34,62 |
| ambient pools | royal blue, violet, faint teal | systemBlue 10,132,255, indigo, cyan 64,200,224 |
| hero glow (--hero-glow) | red (Seize) | blue; Critical identity stays on the pills and bars |
| logo mark | #8dbbff, #4a7bff, #5b5bf0 | #64d2ff, #0a84ff, #5e5ce6 |

Contrast (WCAG), composited on the real surface: canvas / card / worst point of the brightest ambient pool (card over glow).
- Blue label-1: 16.4 / 15.2 / 10.5. label-2: 7.6 / 7.3 / 5.5. label-3: 6.9 / 6.6 / 5.0. On the drawer sheet: 14.7 / 7.1 / 6.5.
- Black label-1: 16.5 / 15.2 / 11.9. label-2: 7.7 / 7.3 / 6.2. label-3: 6.0 / 5.8 / 5.0.
- Blue on canvas: tint-strong 9.6, low 9.8, medium 14.0, high 9.6, critical 5.8 (5.35 on card).
- Four severities stay separable: green, yellow, orange, red; FDE solid vs IOC outlined/hatched keeps the same red.

Hooks added for theming (additive): `--card-bg` (foundation .card), `--hero-glow` and `--hero-base` (top.css .hero).

## Midnight and Case File themes
- **Midnight** (`theme-midnight.css`): black and blue mixed. Content stays on true neutral black so evidence reads colour-neutral; the blue lives only in the heaviest material (navy sidebar and drawers), the tint, and one ambient light source top-left. Skill §12: material weight encodes hierarchy.
- **Case File** (`theme-paper.css`): warm-paper light theme with a fountain-pen ink tint (#2450c8). The report as an evidence document: readable in daylight on-scene, prints as itself. Severity uses Apple's accessible light variants (#248a3d, #a86a00, #c93400, #d70015) so they stay legible as text on paper.
- The toolbar switch now offers Black, Midnight, Blue and Case File; `?theme=` accepts black, midnight, blue and paper.
