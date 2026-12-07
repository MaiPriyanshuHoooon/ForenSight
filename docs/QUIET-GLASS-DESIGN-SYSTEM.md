# Quiet Glass — a portable design system

> **Hand this file to a new project.** It is the complete front-end theme used by ForenSight's
> report UI, written so another developer (or another Claude) can reproduce the exact look in a
> fresh codebase with no access to the original. It is framework-agnostic: plain CSS custom
> properties and component recipes. Works in a static HTML page, React, Vue, Svelte, Avalonia-webview
> — anything that renders HTML/CSS.

The look is called **Quiet Glass**: dark-first, calm, dense-but-legible, Apple-grade typography and
motion, translucent "glass" chrome over a soft ambient glow. One interactive accent colour, a fixed
four-tier status palette, one typeface for everything, neutral hairline edges (never coloured
borders), and tokens-first discipline so a whole re-skin is a handful of variable overrides.

---

## 0. The ten rules (read first — they are what make it feel like this, not just look like it)

1. **Tokens first, components second.** Every colour, size, radius, blur, duration is a CSS variable
   on `:root`. Components only ever reference variables. A new theme overrides variables, never rules.
2. **One interactive tint.** A single accent (`--tint`) marks everything interactive/selected. It is
   **never** used to signal status or severity. Blue by default.
3. **Four status tiers, fixed, forever.** Low / Medium / High / Critical — green / yellow / orange /
   red. Same colours in pills, dots, bars, legends. Never invent a fifth. Status colour is the *only*
   other colour language besides the tint.
4. **One typeface for text AND numbers.** System font stack (SF Pro on macOS, bundled Inter on
   Windows/Linux). No monospace anywhere — align digits with `font-variant-numeric: tabular-nums`.
5. **Blur is for static chrome only.** `backdrop-filter` goes on the sidebar, toolbar, floating
   sheets, tooltips, menus — surfaces that don't change during use. Anything that live-updates uses a
   solid-ish fill, never glass (blur on a repainting surface is jank).
6. **Neutral hairline edges, fill for state.** Separators and card edges are a 1px translucent-white
   hairline. State (hover, selected, pressed) is shown by a *fill* change, never a coloured border or
   an outline ring. The only ring in the system is the focus ring.
7. **Size, leading and tracking move together.** Bigger type = tighter tracking and proportionally
   tighter leading. The scale below already encodes this — use the role classes, don't hand-pick px.
8. **Motion is critically damped.** One easing curve (`--ease`, a decelerate), ~0.12s for taps,
   ~0.28s for most, ~0.42s for a sheet. No bounce, no spin, no artificial delays. Interruptible.
9. **Depth by shadow + one bright top edge**, not by heavy borders. A card has a soft drop shadow and
   a 1px inner hairline; a lifted surface (sheet, menu) adds a brighter inner top edge
   (`--edge-light`) so it reads as light catching a physical material.
10. **Respect the user's system.** Honour `prefers-reduced-motion`, `prefers-reduced-transparency`
    (drop the blur, use a solid fill), `prefers-contrast: more`, and ship a flattened `@media print`.

---

## 1. Tokens — paste this `:root` block as-is (default dark "Quiet Glass")

```css
:root {
  color-scheme: dark;

  /* canvas + text — label ramp is Apple's primary/secondary/tertiary/quaternary */
  --canvas: #07090d;            /* page base */
  --canvas-raised: #0d1118;     /* inset wells, table headers */
  --label-1: rgba(246, 248, 252, .94);  /* primary text */
  --label-2: rgba(226, 232, 244, .68);  /* secondary */
  --label-3: rgba(214, 222, 238, .62);  /* tertiary: captions, units */
  --label-4: rgba(214, 222, 238, .32);  /* quaternary: disabled, grid text */
  --fill-1: rgba(255, 255, 255, .075);  /* hover / selected fill */
  --fill-2: rgba(255, 255, 255, .045);  /* resting control fill */
  --fill-3: rgba(255, 255, 255, .025);  /* flat card surface */
  --hairline: rgba(255, 255, 255, .085);     /* 1px separators + card edges */
  --hairline-strong: rgba(255, 255, 255, .16);
  --edge-light: rgba(255, 255, 255, .22);     /* bright top edge of a lifted material */

  /* the single interactive tint (NEVER used for status/severity) */
  --tint: #6ea8ff;
  --tint-strong: #8dbbff;
  --tint-fill: rgba(110, 168, 255, .16);
  --tint-ring: rgba(110, 168, 255, .55);
  --tint-fill-weak: rgba(110, 168, 255, .07);
  --tint-edge: rgba(110, 168, 255, .32);
  --data: #8da4cc;                            /* neutral chart bars/lines */
  --data-soft: rgba(141, 164, 204, .35);

  /* status / severity — four tiers only, identical everywhere */
  --sev-low: #5fd3a6;
  --sev-medium: #e8d94b;
  --sev-high: #ff7a3d;
  --sev-critical: #ff4d5e;
  --sev-low-fill: rgba(95, 211, 166, .15);
  --sev-medium-fill: rgba(232, 217, 75, .15);
  --sev-high-fill: rgba(255, 122, 61, .16);
  --sev-critical-fill: rgba(255, 77, 94, .18);

  /* optional categorical hues (for charts needing distinct series; none clash with a status tier) */
  --cat-1: #6ea8ff; --cat-2: #a78bfa; --cat-3: #3cc4d8; --cat-4: #f07fb0; --cat-5: #c2b6ff; --cat-6: #8da4cc;

  /* type — one family for text and values */
  --font: -apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "Inter", sans-serif;

  /* type scale: size / leading / tracking move together (large = tighter) */
  --fs-caption: 11px;  --lh-caption: 14px;  --tr-caption: .012em;
  --fs-footnote: 12px; --lh-footnote: 16px; --tr-footnote: .004em;
  --fs-subhead: 13px;  --lh-subhead: 18px;  --tr-subhead: -.006em;
  --fs-body: 15px;     --lh-body: 21px;     --tr-body: -.011em;
  --fs-callout: 16px;  --lh-callout: 22px;  --tr-callout: -.016em;
  --fs-headline: 17px; --lh-headline: 22px; --tr-headline: -.021em;
  --fs-title3: 20px;   --lh-title3: 26px;   --tr-title3: -.024em;
  --fs-title2: 26px;   --lh-title2: 32px;   --tr-title2: -.028em;
  --fs-title1: 34px;   --lh-title1: 40px;   --tr-title1: -.032em;
  --fs-display: 76px;  --lh-display: 76px;  --tr-display: -.045em;

  /* spacing — 4px base */
  --s1: 4px; --s2: 8px; --s3: 12px; --s4: 16px; --s5: 20px; --s6: 24px;
  --s8: 32px; --s10: 40px; --s12: 48px; --s16: 64px;

  /* radii — bigger surface, bigger radius (keep concentric) */
  --r-pill: 999px; --r-pop: 14px; --r-chip: 8px; --r-control: 10px;
  --r-row: 14px; --r-card: 22px; --r-sheet: 30px; --r-sidebar: 28px;

  /* materials — heavier = structure, lighter = interactive; blur grows with surface size */
  --mat-chrome: rgba(15, 18, 26, .78);    --mat-chrome-blur: blur(40px) saturate(170%);  /* sidebar */
  --mat-toolbar: rgba(7, 9, 13, .58);                                                     /* top bar */
  --mat-sheet: rgba(24, 28, 38, .97);     --mat-sheet-blur: blur(56px) saturate(180%);   /* drawer */
  --mat-pop: rgba(34, 39, 52, .92);       --mat-pop-blur: blur(24px) saturate(170%);     /* menus/tips */
  --shadow-card: 0 1px 0 rgba(255,255,255,.04) inset, 0 12px 32px -16px rgba(0,0,0,.6);
  --shadow-sheet: 0 1px 0 var(--edge-light) inset, 0 40px 90px -24px rgba(0,0,0,.75), 0 12px 28px -12px rgba(0,0,0,.5);
  --shadow-pop: 0 1px 0 rgba(255,255,255,.12) inset, 0 18px 40px -12px rgba(0,0,0,.7);

  /* motion — critically damped, response ~0.35s */
  --ease: cubic-bezier(.32, .72, 0, 1);
  --t-fast: 120ms; --t-base: 280ms; --t-sheet: 420ms;

  /* layout */
  --sidebar-w: 296px; --sidebar-inset: 12px; --page-pad: 44px; --toolbar-h: 68px;
}
```

### Base reset (small but load-bearing)
```css
* { box-sizing: border-box; }
html, body { background: var(--canvas); }
body {
  margin: 0; min-height: 100vh; position: relative; overflow-x: hidden;
  font: 400 var(--fs-body)/var(--lh-body) var(--font); letter-spacing: var(--tr-body);
  color: var(--label-1); -webkit-font-smoothing: antialiased; font-optical-sizing: auto;
}
/* ambient light behind the glass — static, two soft pools, NO animation */
body::before {
  content: ""; position: fixed; inset: 0; pointer-events: none; z-index: 0;
  background:
    radial-gradient(900px 640px at 18% -8%, rgba(70,120,255,.20), transparent 70%),
    radial-gradient(800px 700px at 100% 108%, rgba(120,90,255,.13), transparent 70%),
    radial-gradient(600px 420px at 70% 20%, rgba(60,200,220,.05), transparent 70%);
}
a { color: inherit; text-decoration: none; }
button { font: inherit; letter-spacing: inherit; color: inherit; background: none; border: 0; padding: 0; cursor: pointer; }
svg { display: block; }
.num { font-variant-numeric: tabular-nums; }
:focus-visible { outline: 2px solid var(--tint-ring); outline-offset: 2px; border-radius: var(--r-chip); }
```

---

## 2. Typography — use the role classes, never raw px

```css
.t-caption  { font: var(--fs-caption)/var(--lh-caption) var(--font);   letter-spacing: var(--tr-caption); }
.t-footnote { font: var(--fs-footnote)/var(--lh-footnote) var(--font); letter-spacing: var(--tr-footnote); }
.t-subhead  { font: var(--fs-subhead)/var(--lh-subhead) var(--font);   letter-spacing: var(--tr-subhead); }
.t-body     { font: var(--fs-body)/var(--lh-body) var(--font);         letter-spacing: var(--tr-body); }
.t-callout  { font: var(--fs-callout)/var(--lh-callout) var(--font);   letter-spacing: var(--tr-callout); }
.t-headline { font: 600 var(--fs-headline)/var(--lh-headline) var(--font); letter-spacing: var(--tr-headline); }
.t-title3   { font: 600 var(--fs-title3)/var(--lh-title3) var(--font);  letter-spacing: var(--tr-title3); }
.t-title2   { font: 650 var(--fs-title2)/var(--lh-title2) var(--font);  letter-spacing: var(--tr-title2); }
.t-title1   { font: 700 var(--fs-title1)/var(--lh-title1) var(--font);  letter-spacing: var(--tr-title1); }
.t-display  { font: 720 var(--fs-display)/var(--lh-display) var(--font); letter-spacing: var(--tr-display); }
.c-2 { color: var(--label-2); } .c-3 { color: var(--label-3); }
h1,h2,h3,.t-title1,.t-title2,.t-title3 { text-wrap: balance; }
p { text-wrap: pretty; }
```
Weights in use: 400 body, 500/560 labels and nav, 600–650 headings, 700–720 display. Keep to those.

---

## 3. Components — the recipes

Each is a small, flat class. Copy what you need. They all read only from the tokens above.

### Card (the base surface)
```css
.card {
  position: relative; border-radius: var(--r-card); padding: var(--s6); min-width: 0;
  background: var(--card-bg, linear-gradient(180deg, rgba(255,255,255,.05), rgba(255,255,255,.028)));
  box-shadow: var(--shadow-card), 0 0 0 1px var(--hairline) inset;
}
.card.flat { background: var(--fill-3); }
.card > :last-child { margin-bottom: 0; }   /* kill trailing margin inside a card */
```

### Buttons
```css
.btn {
  display: inline-flex; align-items: center; justify-content: center; gap: 7px;
  height: 34px; padding: 0 var(--s4); border-radius: var(--r-pill);
  background: var(--fill-1); box-shadow: 0 0 0 1px var(--hairline-strong) inset;
  font: 560 var(--fs-subhead) var(--font); white-space: nowrap;
  transition: transform var(--t-fast) var(--ease), background var(--t-fast) var(--ease);
}
.btn:hover { background: rgba(255,255,255,.11); } .btn:active { transform: scale(.97); }
.btn.primary { background: var(--tint); color: #06101f; box-shadow: 0 1px 0 rgba(255,255,255,.5) inset, 0 8px 18px -8px rgba(110,168,255,.8); }
.btn.primary:hover { background: var(--tint-strong); }
.btn.ghost { background: transparent; box-shadow: none; color: var(--tint-strong); padding: 0 var(--s2); }
.btn.round { width: 34px; padding: 0; }
```

### Segmented control / chip (pick-one toggles, filters)
```css
.seg { display: inline-flex; padding: 3px; gap: 2px; border-radius: var(--r-control); background: var(--fill-2); box-shadow: 0 0 0 1px var(--hairline) inset; }
.seg button { height: 28px; padding: 0 var(--s3); border-radius: 8px; font: 500 var(--fs-subhead) var(--font); color: var(--label-2); display: inline-flex; align-items: center; gap: 6px; transition: background var(--t-fast) var(--ease), color var(--t-fast) var(--ease); }
.seg button:hover { color: var(--label-1); }
.seg button[aria-pressed="true"] { background: rgba(255,255,255,.14); color: var(--label-1); box-shadow: 0 1px 0 rgba(255,255,255,.12) inset, 0 2px 6px rgba(0,0,0,.35); }
.chip { display: inline-flex; align-items: center; gap: 6px; height: 28px; padding: 0 var(--s3); border-radius: var(--r-pop); background: var(--fill-2); box-shadow: 0 0 0 1px var(--hairline) inset; color: var(--label-2); font: 500 var(--fs-subhead) var(--font); }
.chip[aria-pressed="true"] { background: var(--tint-fill); color: var(--tint-strong); box-shadow: 0 0 0 1px var(--hairline-strong) inset; }
```
> State = fill change + `aria-pressed`. Never a coloured border. Icons inside controls: 14–15px, `stroke-width` 1.7–1.8.

### Status / severity pill (the fixed four tiers)
```css
.sev { display: inline-flex; align-items: center; gap: 6px; height: 22px; padding: 0 9px 0 8px; border-radius: var(--r-control); font: 600 var(--fs-footnote) var(--font); letter-spacing: .005em; white-space: nowrap; }
.sev::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.sev.low      { color: var(--sev-low);      background: var(--sev-low-fill); }
.sev.medium   { color: var(--sev-medium);   background: var(--sev-medium-fill); }
.sev.high     { color: var(--sev-high);     background: var(--sev-high-fill); }
.sev.critical { color: var(--sev-critical); background: var(--sev-critical-fill); }
.sevdot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; display: inline-block; }
```
> Two statuses can share one colour but differ in *shape* (e.g. a solid pill vs. an outlined pill, or
> a dot vs. a rotated square) when you must distinguish sub-classes without adding a hue.

### Row / list
```css
.row { display: flex; align-items: center; gap: var(--s4); padding: var(--s3) var(--s4); border-radius: var(--r-row); transition: background var(--t-fast) var(--ease); }
.row + .row { margin-top: 2px; }
.row:hover { background: var(--fill-2); }
.row.selected { background: var(--tint-fill); box-shadow: 0 0 0 1px var(--hairline-strong) inset; }
.row .grow { flex: 1; min-width: 0; }
.row .title { font-weight: 560; line-height: 20px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.row .meta { color: var(--label-3); font-size: var(--fs-subhead); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
```

### Table
```css
.table { width: 100%; border-collapse: collapse; font-size: var(--fs-subhead); }
.table th { text-align: left; font-weight: 500; color: var(--label-3); font-size: var(--fs-footnote); padding: var(--s2) var(--s4); border-bottom: 1px solid var(--hairline); }
.table td { padding: var(--s3) var(--s4); border-bottom: 1px solid var(--hairline); }
.table tr:last-child td { border-bottom: 0; }
```

### Stat tile, meter, bar
```css
.stat .v { font: 650 var(--fs-title2)/var(--lh-title2) var(--font); letter-spacing: var(--tr-title2); font-variant-numeric: tabular-nums; }
.stat .l { color: var(--label-3); font-size: var(--fs-subhead); margin-top: 2px; }
.meter { height: 6px; border-radius: 3px; background: var(--fill-1); overflow: hidden; }
.meter > i { display: block; height: 100%; background: var(--data); }
.bar-row { display: grid; grid-template-columns: 148px 1fr 64px; align-items: center; gap: var(--s4); height: 30px; font-size: var(--fs-subhead); }
.bar-row .track { height: 10px; border-radius: var(--r-chip); background: var(--fill-2); overflow: hidden; }
.bar-row .track > i { display: block; height: 100%; background: linear-gradient(90deg, var(--data-soft), var(--data)); }
```

### Floating glass surfaces (sidebar, drawer, tooltip, menu) — blur lives HERE
```css
.sidebar {
  position: fixed; z-index: 20; top: var(--sidebar-inset); bottom: var(--sidebar-inset); left: var(--sidebar-inset); width: var(--sidebar-w);
  border-radius: var(--r-sidebar); background: var(--mat-chrome); backdrop-filter: var(--mat-chrome-blur); -webkit-backdrop-filter: var(--mat-chrome-blur);
  box-shadow: 0 1px 0 var(--edge-light) inset, 0 0 0 1px var(--hairline), 0 30px 60px -30px rgba(0,0,0,.7);
  display: flex; flex-direction: column; overflow: hidden;
}
.sheet {  /* detail drawer: floats inset over content, never pushes layout */
  position: fixed; z-index: 40; top: var(--sidebar-inset); right: var(--sidebar-inset); bottom: var(--sidebar-inset); width: 520px;
  border-radius: var(--r-sheet); background: var(--mat-sheet); backdrop-filter: var(--mat-sheet-blur); -webkit-backdrop-filter: var(--mat-sheet-blur);
  box-shadow: var(--shadow-sheet), 0 0 0 1px var(--hairline) inset; display: flex; flex-direction: column; overflow: hidden;
}
.sheet.pre { opacity: 0; transform: translateX(28px) scale(.985); }    /* entering state */
.sheet.anim { transition: opacity var(--t-sheet) var(--ease), transform var(--t-sheet) var(--ease); }
.scrim { position: fixed; inset: 0; z-index: 35; background: rgba(4,6,10,.46); opacity: 0; transition: opacity var(--t-sheet) var(--ease); }
.scrim.in { opacity: 1; }
.tip, .menu { background: var(--mat-pop); backdrop-filter: var(--mat-pop-blur); -webkit-backdrop-filter: var(--mat-pop-blur); box-shadow: var(--shadow-pop), 0 0 0 1px var(--hairline-strong) inset; border-radius: var(--r-pop); }
body.has-sheet .page { opacity: .7; transition: opacity var(--t-sheet) var(--ease); }  /* content recedes, no scrim push */
```
The content area sits right of the sidebar: `.main { margin-left: calc(var(--sidebar-w) + var(--sidebar-inset) * 2); }`.
Toolbar is sticky with a blur that *fades out under a mask* instead of a hard divider (scroll-edge effect):
```css
.toolbar { position: sticky; top: 0; z-index: 15; height: var(--toolbar-h); padding: 0 var(--page-pad); display: flex; align-items: center; gap: var(--s4); }
.toolbar::before { content: ""; position: absolute; inset: 0 0 -18px 0; z-index: -1; background: var(--mat-toolbar); backdrop-filter: blur(22px) saturate(160%); -webkit-backdrop-filter: blur(22px) saturate(160%); -webkit-mask-image: linear-gradient(#000 62%, transparent); mask-image: linear-gradient(#000 62%, transparent); }
```

### Vertical timeline (step-by-step)
```css
.steps { position: relative; margin: 0; padding: 0; list-style: none; }
.steps li { position: relative; padding: 0 0 var(--s5) var(--s8); }
.steps li::before { content: ""; position: absolute; left: 9px; top: 22px; bottom: 0; width: 2px; background: var(--hairline-strong); }
.steps li:last-child::before { display: none; }
.steps .node { position: absolute; left: 0; top: 3px; width: 20px; height: 20px; border-radius: 50%; display: grid; place-items: center; background: var(--canvas-raised); box-shadow: 0 0 0 2px currentColor inset; }
.steps .node::after { content: ""; width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
```

---

## 4. Motion

- One curve, `--ease` (a decelerate `cubic-bezier(.32,.72,0,1)`). Three durations: `--t-fast` 120ms
  (taps, hovers), `--t-base` 280ms (most), `--t-sheet` 420ms (drawers/large surfaces).
- Press feedback: `transform: scale(.97–.92)` on `:active`. Hover: a fill step up. Nothing spins.
- A landing highlight (brief flash of `--tint-fill` on a just-navigated-to element) is allowed:
  ```css
  .landed { animation: landed 1s ease-out; }
  @keyframes landed { 0%,50% { background-color: var(--tint-fill); } }
  ```
- No artificial delays and no fake progress. Indeterminate things stay genuinely indeterminate.

---

## 5. Accessibility & print (ship all four — they are part of the design, not an afterthought)

```css
@media (prefers-reduced-transparency: reduce) {
  .sidebar, .sheet, .tip, .menu, .toolbar::before { backdrop-filter: none; -webkit-backdrop-filter: none; }
  .sidebar { background: #12151c; } .sheet { background: #1a1f29; } .tip, .menu { background: #232834; } .toolbar::before { background: var(--canvas); }
}
@media (prefers-contrast: more) { :root { --label-2: rgba(240,244,252,.86); --label-3: rgba(230,236,248,.7); --hairline: rgba(255,255,255,.28); } }
@media (prefers-reduced-motion: reduce) { * { transition-duration: 1ms !important; animation-duration: 1ms !important; } }
@media print {
  :root { --canvas:#fff; --label-1:#111; --label-2:#333; --label-3:#666; --label-4:#999; --hairline:#d6d9df; --fill-2:#f3f4f6; --fill-1:#eceef2; --fill-3:#fff; --mat-sheet:#fff; }
  body, html { background:#fff; color:#111; } body::before { display:none; }
  .sidebar, .toolbar, .sheet, .search { display:none !important; }
  .main { margin-left:0; } .card { background:#fff; box-shadow:0 0 0 1px var(--hairline) inset; break-inside:avoid; }
  * { backdrop-filter:none !important; -webkit-backdrop-filter:none !important; }   /* flatten all glass for print */
}
.sr { position:absolute; width:1px; height:1px; overflow:hidden; clip:rect(0 0 0 0); white-space:nowrap; }  /* visually-hidden, screen-reader only */
```
Also: offline-first — no CDN, no web fonts; the system font stack means zero font download. Bundle
Inter locally if you need the Windows/Linux half to match exactly.

---

## 6. Theming — a full re-skin is a token override on `data-theme`

The foundation (layout, type, radii, motion, all component rules) never changes. A theme is **only**
a block of variable overrides scoped to a `data-theme` value on the root element:

```css
[data-theme="paper"] { color-scheme: light; --canvas: #f2efe8; --tint: #2450c8; /* …overrides… */ }
```
```js
document.documentElement.dataset.theme = "paper";   // switch at runtime; "" or remove = default dark
```

Themes that go light must also provide accessible (darker) severity hues and swap the glow/`body::before`
for layered paper surfaces (shadows, not glow). Keep `--card-bg` as an override hook so cards can carry
a theme-specific surface without touching `.card`.

### The eleven shipped palettes (identity in one line each)

| `data-theme` | Mode | Canvas | Tint | Character |
|---|---|---|---|---|
| *(default)* | dark | `#07090d` near-black | `#6ea8ff` sky blue | **Quiet Glass** — neutral black, calm, the reference |
| `blue` | dark | `#050a15` deep navy | `#3d9bff` | Cyan-to-blue identity, Apple system-blue family |
| `paper` | **light** | `#f2efe8` warm paper | `#2450c8` ink | "Case File" — reads in daylight, prints as itself; layered paper, no glow |
| `inkroom` | dark | deep blue-black | systemBlue | Strong blue ambient pools |
| `bluecards` | dark | near-black | blue | Faint single top glow, blue-tinted cards |
| `horizon` | dark | navy | blue | Bright blue gradient banner across the top |
| `abyss` | dark | very dark | blue | Minimal, very low glow |
| `obsidian` | dark | neutral black | grey-blue | No ambient glow at all, pure structure |
| `spruce` | dark | black | `#2fb3a3` teal | Green-teal ambient and accent |
| `ember` | dark | black | `#d9773a` amber | Warm orange ambient and accent |
| `aubergine` | dark | black | `#5e5ce6` violet | Indigo-to-magenta ambient and accent |

> To build a twelfth: copy the default `:root` tokens into a `[data-theme="x"]{…}` block and change
> only `--canvas`, `--canvas-raised`, the `--label-*`/`--fill-*`/`--hairline-*` ramp, `--tint*`,
> `--data*`, the `--sev-*` set, the `--mat-*` materials, `--shadow-*`, and the `body::before` glow.
> Everything else inherits. Keep the four severity tiers legible on the new canvas — that is the one
> hard constraint.

---

## 7. Quick-start checklist for the new project

1. Paste the `:root` block (§1) and the base reset. Add the role classes (§2).
2. Set the font stack; bundle Inter locally if targeting Windows/Linux.
3. Build with the component recipes (§3) — reference tokens only, never hard-coded colours.
4. Wire state with `aria-pressed` / `.selected` (fill change), the focus ring, and `--ease` transitions.
5. Add the four media queries (§5). Verify in light/dark, reduced-motion, and print.
6. (Optional) add `data-theme` palettes (§6). Default dark needs no attribute.

That's the whole system. If something isn't covered by a token, it probably shouldn't vary — add a
token before you add a one-off value.
