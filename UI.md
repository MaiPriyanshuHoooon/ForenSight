# ForenSight — Design System & UI Generation Spec (v2.9 — Dark Glass + Light Glass + Constellation)

> **Purpose:** Single source of truth for the visual design of both surfaces — the **Avalonia desktop GUI** and the **HTML report**. Paste this into any Claude editor before it builds a screen. It removes guessing: every color, blur value, and interaction is fixed here.
>
> **v2.5.1 addendum (2026-07-17, same-day follow-up review on the built v2.5 report):** (1) **component-strip cards now stretch to equal height** — v2.5's packing-grid fix (`items-start`) left a visible hole under the short stat/chips cards next to the taller chart card; switched to the flex default `items-stretch` so every card's own glass background fills the full row height, no per-card height math needed since every strip card is already `flex flex-col` (§8); (2) **content-pane top padding restored to HALF the original** — v2.5 removed it entirely; `pt-3 lg:pt-4` added back (half of the original `p-6`/`lg:p-8`), side/bottom padding unchanged (§4); (3) **sidebar section separators** — a thin `border-border-rest` rule now sits between the Dashboard / Modules / Scan Integrity sections (`sectionDivider()` in sidebar.js), and the old per-row `mb-2`/`mt-2` margins were dropped in favor of the divider's own tighter `my-1`, netting a slightly smaller gap between sections than v2.5 had; (4) **brand dialed back**: 48px → 42px; (5) **tagline no longer scales with the brand** — "Digital evidence triage" now matches the sidebar's top-level entry size (15px) instead of being a fixed proportion of the brand (§4).
>
> **v2.5 changelog (2026-07-17, user review round 5 on the built v2.4 report — DevTools-level element references from the user):** (1) **content-pane top padding removed** — `main#content-pane` kept `p-6 lg:p-8` on every edge; the top edge is now flush (side/bottom padding unchanged) so a view's heading sits directly under the topbar instead of floating in dead space (§4); (2) **topbar brand roughly doubled** — "ForenSight" 24px → 48px, the "Digital evidence triage" tagline scaled by the same factor (12px → 24px) to keep the pair's proportions; `#topbar` switched from a fixed `height: 72px` to `min-height: 96px` (plus the bar's own vertical padding) so it grows to fit the larger brand instead of clipping it, keeping the v2.3 full-bleed square-corner treatment (§4); (3) **sub-module content header inverted and enlarged** — the sub-artifact title (e.g. "Browsing History") now leads at 30px (above the §2 24px page-title size, since it's the thing the user actually navigated to), with the parent module name ("Browser Artifacts") dropped to a small 12px line underneath instead of sitting above as the more prominent line; sidebar untouched (§4 Level 3); (4) **sidebar type scale bumped** — top-level rows (Dashboard/Modules/Scan Integrity) and parent-module rows 13px → 15px, sub-module rows 12px → 13px; 13px is the new sidebar-interactive floor, still above §2's absolute 12px minimum, and the parent/child hierarchy and v2.4 single-wash selection styling are both preserved (§2/§4); (5) **column-resize handles made visible** — `.col-resize-handle` (resizable-table.js) was a fully functional but invisible 8px hit-area; a thin centered `::after` line now marks the actual column boundary at rest, brightening to `--accent-cyan` and 2px on hover/drag, still `.no-print` (§4); (6) **component-strip packing grid** — a sub-module's component strip (stat tiles, value chips, mini-chart) switched from a fixed `grid-cols-2 lg:grid-cols-4` (which forced the chips card to always span the full row, mostly empty, with the mini-chart forced into its own separate full-width block below) to `flex flex-wrap`: stat tiles get a narrow flexible basis so several pack onto one row, the chips card and chart card get a wide flexible basis so each either shares a row with whatever fits or wraps to its own full row once the row is already full — OpenCTI-style density, generic across every sub-module, print unaffected (§8).
>
> **v2.4 changelog (2026-07-17, user review round 4 on the built v2.3 report — new second module, crossplatform.browser "Browser Artifacts", exercised the report against real multi-module data for the first time):** (1) **view heading flush to top** — the router now resets the content pane's scroll position on every view change; a stranded scroll offset from the previous view was rendering as dead space above the new view's heading, sometimes pushing it below the fold entirely (§4); (2) **sidebar selection is ONE wash, never nested** — a selected parent module previously got its row's own highlight AND a second, slightly-darker copy on the link inside it (two boxes, two left-accent bars); a parent module's active state now uses the exact same single treatment a selected sub-module or top-level entry gets (§4/§5); (3) **sidebar typography**: Dashboard/Modules/Scan Integrity and parent-module rows confirmed at one shared size, sub-module rows one step down at the §2 floor for interactive text (12px) — consolidated into shared constants so the two can't drift apart again; (4) **chevron moved to the row's right edge** on Modules and every parent-module row, with the fact-count badge sitting left of it in a consistent column (§4); (5) **whole-row click on parent modules** — clicking anywhere on a parent-module row navigates to its module dashboard AND expands its children; clicking again while already active/expanded collapses them (a plain toggle, since a same-hash click fires no `hashchange`). The chevron stays a separate, independently keyboard-operable `<button>` sibling to the row's `<a>` — no nested interactive elements, preserving the v2.2 accessibility fix (§4); (6) **component strip shows named values, not just a count** — a sub-module's "distinct field" stat pair (e.g. "2 distinct" / "Top: Brave") is replaced by the actual value chips with real counts (e.g. "Brave 5,357 · Chrome 50"), data-driven off whatever low-cardinality field the real facts have (§4 Level 3); (7) **NEW: a filter bar above every sub-module table** — categorical chips for the component strip's field (clicking a strip chip from item 6 IS the same filter, both share state), a second categorical field when the facts cheaply have one, and a native `<input type="date">` From/To pair on the primary timestamp column when the view has one; all client-side, resets when the view is navigated away from, filtered count always visible ("Showing X of Y") (§4 Level 3, NEW); (8) **long values (URLs) truncate to one line with an ellipsis**; clicking a row expands an inline detail area with every field shown full-length, wrapped, and selectable — the underlying value/export is never altered, only the on-screen presentation (§4 Level 3, NEW); (9) **no mid-word wrapping** — column headers and short values (`Profile 1`, `chrome`) never break inside a word; long free text still truncates per item 8, never wraps mid-token on screen; (10) **NEW: draggable column resize handles** on every data table, vanilla pointer events, minimum column width enforced. Print keeps its own contract regardless of all of the above — every table renders full-width, untruncated (values wrap instead of ellipsizing), with the filter bar, resize handles, and the now-redundant expand-detail rows all hidden (§7).
>
> **v2 changelog:** Replaces the flat teal/amber theme with a dark glassmorphic theme (cyan/blue), refined from a draft spec. Changes made during review: (1) fixed the CDN/font-loading issues so the app stays genuinely air-gapped, (2) added a print/export fallback for the report so evidence-document exports stay professional, (3) restricted live backdrop-blur to static chrome only, for scan performance, (4) split severity into four tiers instead of three, separating ordinary "High" from "Critical".
>
> **v2.1 changelog (2026-07-16, user design review of the first built report/GUI):** (1) layout is now a **top-app-bar shell** — brand bar across the top, sidebar + content partitioned below it, on both surfaces (§4); (2) navigation is **view-switching master-detail** — Dashboard / one view per sub-module / Scan Integrity, never one long scroll of stacked sub-module data (§4); (3) fonts switched **Inter → IBM Plex Sans** and **JetBrains Mono → IBM Plex Mono**, whole type scale enlarged (§2); (4) hover/selection **glow intensified** — bigger radius, stronger blue (§5); (5) charts gain a **⋮ structure-switcher menu** incl. sunburst (§8); (6) disclosure/footprint/integrity prose moved out of the main flow into a dedicated **Scan Integrity** view (§4); (7) sidebar collapse control is **icon-only**, never a text "Collapse" button (§4).
>
> **v2.3 changelog (2026-07-17, user review round 3 on the built v2.2 report):** (1) top-bar brand is **stacked** — big "ForenSight" (§2 page-title size) with the tagline in small text directly under it; top bar is **full-bleed with square corners**, no rounded corners / corner gaps (§4); (2) "Print/Export" replaced by an **Export dropdown** — PDF (print pipeline), CSV (facts), JSON (raw payload), all client-side Blob downloads, zero network (§4); (3) sidebar reordered: **Dashboard on top with a small inline collapse-icon button on its own row** (the standalone collapse button is deleted), then **Modules** (clicking it opens a Modules overview view; expanding it shows parent modules → sub-modules), then **Scan Integrity immediately after Modules** as a normal nav entry — never pinned to the sidebar bottom (§4); (4) new **Modules overview view**: module tiles first, then each module's summary charts stacked below in the same visual structure as the Dashboard and per-module dashboards (§4); (5) **every widget/card carries the §5 glow**; (6) **every chart gets the ⋮ structure switcher** and **categorical series are multi-color** — segments/slices/rings cycle the §8 series palette so each category is distinguishable (all-blue sunbursts were a real v2.2 defect) (§8); (7) module display name shortened to "OS Artifacts" (data change in the collector registration, not a UI token).
>
> **v2.2 changelog (2026-07-16, user review round 2 — reference screenshots: OpenCTI dashboard + user's prior "LEA Forensic Triage" build):** (1) the report's design language becomes an **OpenCTI-style widget grid** — dense multi-column card grid, each widget headed by a small UPPERCASE muted label, thin horizontal bars / donuts-with-legends / big-number stat tiles / ranked lists (§8); (2) navigation gains a **middle level**: clicking a **parent module** opens that module's own **dashboard view** (widget grid aggregating all its sub-artifacts), clicking a **sub-module** opens its data view (§4); (3) sub-module views open with **data components** (stat tiles + a mini-chart relevant to that data) before the table — never a bare table dump (§4); (4) typography confirmed: IBM Plex Sans is OpenCTI's own UI font (keep), sizes benchmarked to the LEA build's scale = the §2 v2.1 scale (keep).

---

## 0. App Identity
- **Name:** ForenSight — Digital Forensics on site triage tool
- **Overall tone:** serious, data-dense, professional. The glass/glow is polish on a no-nonsense tool, not a consumer aesthetic.
- **Air-gapped constraint (applies to every rule below):** no CDN links, no Google Fonts `<link>`, no external script/font/icon requests of any kind, anywhere, in the shipped product. Everything — fonts, charting library, icons — is bundled/vendored locally. This is non-negotiable given the tool runs on a USB with no internet on-scene.

---

## 1. Color Tokens (LOCKED)

### Backgrounds
| Token | Value | Use |
|---|---|---|
| `--bg-base` | `#0f172a` | Page background (gradient stop 1 & 3) |
| `--bg-surface` | `#1e293b` | Solid surfaces, gradient stop 2 |
| `--bg-tertiary` | `#334155` | Pills, chips, inset wells |
| `--page-gradient` | `linear-gradient(135deg, #0f172a, #1e293b, #0f172a)` | App/page background |
| `--grid-overlay` | `radial-gradient(circle at 1px 1px, rgba(255,255,255,0.03) 1px, transparent 0)` at 60px tile | Faint dotted texture over the page background |

### Glass surfaces
| Token | Value | Use |
|---|---|---|
| `--glass-bg` | `rgba(30,41,59,0.5)` | Card/panel background |
| `--glass-blur` | `blur(10px)` | `backdrop-filter` value — **static chrome only, see §6** |
| `--glass-border` | `rgba(100,116,139,0.2)` | Card border at rest |

### Borders (non-glass)
| Token | Value | Use |
|---|---|---|
| `--border-rest` | `rgba(100,116,139,0.15)` | Default hairline |
| `--border-hover-glow` | `rgba(59,130,246,0.65)` | Hover state, see §5 |

### Brand + severity
| Token | Value | Use |
|---|---|---|
| `--accent-cyan` | `#06b6d4` | Primary accent — active nav, links, focus rings, chart primary series |
| `--glow-blue` | `#3b82f6` | Hover-glow core color |
| `--glow-blue-light` | `#60a5fa` | Glow gradient partner / lighter step |
| `--glow-blue-lighter` | `#93c5fd` | Lightest glow step |
| `--secondary-violet` | `#a78bfa` | Secondary gradient partner, chart series |
| `--success-emerald` | `#10b981` | Clean / verified / no findings |
| `--warning-amber` | `#f59e0b` | Chart series colour only (the series order in §8). Never a severity colour. |
| `--low-slate` | `#64748b` at 40% fill | Chart series colour only (§8). Unscored artifacts use the neutral label grey, never a severity colour. |

**Severity tokens (live values, 2026-11-21).** The report reads `--sev-*` and `--sev-*-fill` from the active theme. Medium and High differ by at least 33° of hue so they never read as the same colour, and High stays a clear step away from Critical.

| Tier | Token | Blue and More themes | Default dark | Paper (print) | Hue (blue) |
|---|---|---|---|---|---|
| Low | `--sev-low` | `#30d158` | `#5fd3a6` | `#248a3d` | 135° |
| Medium | `--sev-medium` | `#eee617` | `#e8d94b` | `#857500` | 58° |
| High | `--sev-high` | `#ff6f1c` | `#ff7a3d` | `#cc4600` | 22° |
| Critical | `--sev-critical` | `#ff453a` | `#ff4d5e` | `#d70015` | 3° |

Fills: `--sev-low-fill` 15%, `--sev-medium-fill` 14%, `--sev-high-fill` 16% and `--sev-critical-fill` 19% of the tier colour on dark themes; 11% to 14% on Paper. Critical keeps its two classes (encryption, live indicator) on the one tier. Unscored artifacts are drawn in `--label-3` grey, so green means a real Low score only.

### Text
| Token | Value |
|---|---|
| `--text-primary` | `#f8fafc` |
| `--text-secondary` | `#cbd5e1` |
| `--text-muted` | `#64748b` |

**Severity color rule (unchanged principle):** severity maps to the same color everywhere — badges, rings, chart segments, table flags. Never recolor per component. Four tiers now: Low (green) → Medium (yellow) → High (orange) → Critical (red). Unscored is neutral grey.

### 1a. Light variant — "Light Glass" (v2.6, 2026-10-11)

Dark Glass remains the identity, and it is now one of two variants. Both surfaces follow the **OS light/dark setting** by default, until the operator picks one. Each surface has a two-way Light / Dark toggle, which highlights whichever theme is showing.
- **Report:** the choice persists in the viewer's browser `localStorage`.
- **GUI:** the choice is session-only and written nowhere on disk (zero footprint), so every launch starts on System.

Light Glass keeps every rule in §3 and §5: the same blur values, radii, hover timing and glow geometry. Only the token *values* change. Each light value is the same hue as its dark counterpart, darkened for contrast on a light surface. Most of these values already shipped as the §7 print palette. The four severity tiers keep the same hue family in both variants, so a severity still reads as one fixed meaning everywhere.

| Token | Dark | Light |
|---|---|---|
| `--bg-base` | `#0f172a` | `#f1f5f9` |
| `--bg-surface` | `#1e293b` | `#ffffff` |
| `--bg-tertiary` | `#334155` | `#e2e8f0` |
| `--glass-bg` | `rgba(30,41,59,0.5)` | `rgba(255,255,255,0.6)` |
| `--glass-border` | `rgba(100,116,139,0.2)` | `rgba(100,116,139,0.25)` |
| `--border-rest` | `rgba(100,116,139,0.15)` | `rgba(100,116,139,0.2)` |
| `--border-hover-glow` | `rgba(59,130,246,0.65)` | `rgba(29,78,216,0.5)` |
| `--accent-cyan` | `#06b6d4` | `#0e7490` |
| `--glow-blue` | `#3b82f6` | `#1d4ed8` |
| `--glow-blue-light` | `#60a5fa` | `#2563eb` |
| `--glow-blue-lighter` | `#93c5fd` | `#3b82f6` |
| `--secondary-violet` | `#a78bfa` | `#6d28d9` |
| `--success-emerald` | `#10b981` | `#047857` |
| `--warning-amber` | `#f59e0b` | `#b45309` |
| `--high-rose` | `#f43f5e` | `#be123c` |
| `--critical-red` | `#ef4444` | `#b91c1c` |
| `--low-slate` | `#64748b` | `#475569` |
| `--text-primary` | `#f8fafc` | `#0f172a` |
| `--text-secondary` | `#cbd5e1` | `#334155` |
| `--text-muted` | `#64748b` | `#475569` |

Page chrome in light: the gradient becomes `#f1f5f9 → #ffffff → #f1f5f9`, and the dotted grid becomes `rgba(15,23,42,0.04)`. Glows keep their geometry at roughly 60% of the dark-mode alpha, because a full-strength blue bloom on white reads as a smudge. Print (§7) is unchanged and always light, whichever variant is on screen.

---

## 2. Typography (v2.8 — one family: SF Pro on macOS, Inter elsewhere)

- **One typeface family for everything, text and values alike (operator rule, 2026-11-13).** Hashes, file paths, IPs, timestamps, counts, code and console output use the same family as the UI text. There is **no monospace face** anywhere in the report or the GUI: IBM Plex Sans, IBM Plex Mono, SF Mono and every `monospace` fallback are retired.
- **Font stack (CSS `--font`):** `-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "Inter", sans-serif`. On macOS that resolves to **SF Pro**, which is the system font and is **not bundled** (Apple's licence permits it on Apple platforms only). On Windows and Linux it resolves to **Inter** — **self-hosted**, SIL OFL-1.1, bundled as inlined `.woff2` (400/500/600/700, latin subset; Avalonia: embedded `FontFamily` resource). Inter sits **before** any Segoe/`system-ui` fallback so Windows and Linux never fall to Segoe UI. Verify the font actually renders in Inter, not a system fallback (`document.fonts.check('16px Inter')`) — a declared-but-never-loaded font was a real bug in a prior build. Canvas, SVG and chart code read the same stack from `src/report-template/src/modules/font.js` (`FONT_STACK`); keep it equal to `--font`.
- **Values and alignment:** where digits must line up (tables, counts, hashes, timestamps, `.mono`/`code`/`pre`/`kbd` cells) set `font-variant-numeric: tabular-nums` on the same family instead of switching to a monospace face. Long hashes and paths keep their wrapping / ellipsis rules (`overflow-wrap:anywhere`, `text-overflow:ellipsis`). Licence text for Inter lives in `THIRD-PARTY-NOTICES.md` §2.8.
- **Weights:** 400 regular, 500 medium, 600 semibold, 700 bold (600–700 reserved for hero/metric numbers, titles and the top-bar brand).
- **Scale (v2.1 — enlarged; the v2 scale read too small on real reports):** page title 24px · section heading 18px · card heading 16px · body 14–15px · label/caption 12–13px. Hero metric numbers 32–36px/600. Data-table cells 14px (value cells 13px, tabular figures). Nothing interactive below 12px.
- **Case:** sentence case for headings/labels/buttons. ALL CAPS only for 12px metric micro-labels with `letter-spacing: 0.5px`.

---

## 3. Glassmorphic Surface System

**Page:**
```css
background: var(--page-gradient);
background-image: var(--grid-overlay);
background-size: 60px 60px; /* grid tile, in addition to the base gradient */
```

**Standard glass card:**
```css
background: var(--glass-bg);
backdrop-filter: var(--glass-blur);
-webkit-backdrop-filter: var(--glass-blur);
border: 1px solid var(--glass-border);
border-radius: 0.75rem; /* 12px */
```

**Where blur is and isn't used — see §6 (Avalonia feasibility) for the performance rationale.** Static containers (sidebar, top header, modal backdrops, dashboard summary cards that don't update mid-scan) get full `backdrop-filter`. Any surface that live-updates during an active scan (log stream panel, running counters, progress panel) uses `--glass-bg` as a **solid-ish fill without backdrop-filter** — visually similar, no continuous re-blur cost.

---

## 4. App Shell & Navigation (v2.1 — top bar + view-switching master-detail)

**Shell layout (both surfaces):**
- A **top app bar** spans the full width, **full-bleed with square corners** — no border-radius, no gap between the bar and the viewport edges (v2.3). Left = **stacked brand**: "ForenSight" at **42px/600** (v2.5.1 — dialed back from v2.5's 48px; still an exception to the §2 24px page-title scale, reserved for the topbar brand only) with "Digital Forensics on site triage tool" directly **under** it at **15px** (v2.5.1 — matches the sidebar's top-level entry size, §4 sidebar, rather than scaling proportionally with the brand as v2.5 had it). Right = scan metadata summary (host, scan time) and page-level actions. Glass treatment per §3 (static chrome — blur allowed). `min-height: ~96px` (v2.5 — grows to fit the brand rather than a fixed height).
- **Report page action (v2.3): an "Export" dropdown button** (replaces "Print/Export"): **PDF** (invokes the §7 print pipeline), **CSV** (facts tables), **JSON** (the raw scan payload). All generated client-side (Blob + download link) — zero network, and sensitive-masked values export masked in CSV (the JSON payload is the verbatim evidence record and stays verbatim).
- **Below the top bar**, the page partitions into **left sidebar (nav) + right content pane**. The sidebar never carries the brand and never spans past the top bar — it starts under it.

**Sidebar structure (v2.3, chevron/highlight corrected v2.4):**
- Entries, in order: **Dashboard** (always first, with a small **inline collapse-icon button on the Dashboard row's right edge** — there is NO separate standalone collapse button anywhere) → **Modules** (a real nav entry: clicking it opens the Modules overview view; its expand chevron reveals parent modules → sub-artifact children as the accordion tree) → **Scan Integrity** (immediately after Modules as a normal nav entry — never pinned/floated to the sidebar's bottom edge).
- **Expand/collapse chevron sits at the row's RIGHT edge** (v2.4) on Modules and every parent-module row — never the left — with the fact-count badge to its left, both in a consistent column so the sidebar aligns cleanly.
- Clicking a parent module navigates to its module dashboard AND expands its children; clicking the same row again while it's already the active view collapses them (v2.4 — a plain toggle). The chevron itself is always an independent pure toggle, never fighting the row's own click. Top-level entries (Dashboard/Modules/Scan Integrity) and parent-module rows share one text size — **15px** (v2.5, bumped from 13px); sub-module rows step down to **13px** (v2.5, bumped from 12px) — the new sidebar-interactive floor, still above §2's absolute 12px minimum.
- The **active parent stays visually distinct even when collapsed** — ONE subtle background tint + left accent on the row, the exact same treatment an active child or top-level entry gets (v2.4: previously the row AND the link inside it each carried their own copy of this, reading as a nested pill-in-a-pill — corrected to a single wash everywhere). The **active child** gets the identical cyan (`--accent-cyan`) left-border accent + background tint.
- Sidebar is **collapsible to an icon-only rail** via the Dashboard-row icon button only.

**Navigation model — view switching, not scroll anchors (v2.2: three view levels; v2.3 adds the Modules overview):**
- The content pane renders **exactly one view at a time**. Clicking a sidebar entry swaps the view; it does not scroll a long page.
- **Level 1 — Global Dashboard** (sidebar: "Dashboard"): scan-wide KPIs + overview charts as an OpenCTI-style widget grid (§8) — the ultimate summary of the most important artifacts, every chart carrying the ⋮ switcher.
- **Level 1b — Modules overview** (sidebar: "Modules", v2.3): opens with a grid of module tiles (name + fact count + sub-artifact count, clickable through to each module dashboard); scrolling down, each module's summary charts render stacked below the tiles, inside this one view, using the same widget-grid structure as the Dashboard and the per-module dashboards. (Module *summary charts* here — never sub-module raw data tables.)
- **Level 2 — Module Dashboard** (clicking a **parent module**, e.g. "OS Artifacts"): expands the accordion AND navigates to that module's own dashboard — a §8 widget grid aggregating **all of its sub-artifacts**: a stat tile per sub-artifact (name + big count, clickable through to the sub-module view), facts-per-sub-artifact bars, classification/breakdown donuts, and data-driven top-N list widgets derived from the module's actual facts.
- **Level 3 — Sub-module view** (clicking a **child**): ONLY that sub-artifact's data. Content header (v2.5): the sub-artifact title leads at **30px** (above the §2 page-title size), with the parent module name in small 12px text directly underneath — inverted from earlier rounds, which put the small parent line above the title. Opens with a **component strip** — 2–4 stat tiles and/or one mini-chart relevant to that specific data (e.g. connection-state donut for Network Connections, per-user login counts for Logged-On Users, top-sources bar for Installed Applications), laid out as a **packing flex-wrap row** (v2.5 — cards share a row when there's room, a card spans full width only once the row is already full, OpenCTI-style density) — followed by the full data table. Never a bare table dump, never another sub-module's data.
- **Never stack every sub-module's data on one scrolling page** — that was the v2 report's core failure. Each sub-module's data ends with that sub-module.
- Views are deep-linkable (`#hash` in the report) so an evidence reference can point at a specific module or sub-module.
- **Scan Integrity view** owns all meta-prose: honest-disclosure statement, footprint log table/charts, integrity statement, elevation notes. None of this prose appears inline in dashboard or sub-module views.

---

## 5. Signature Hover-Glow Interaction (identity effect — applies to buttons, sidebar items, stat/module cards)

```css
/* Rest state */
border: 1px solid var(--border-rest);
box-shadow: none;
transform: translateY(0);
transition: all 0.35s cubic-bezier(0.4, 0, 0.2, 1);

/* Hover state (v2.1 — intensified per user review) */
border-color: var(--border-hover-glow);
box-shadow: 0 0 32px rgba(59,130,246,0.60), 0 0 56px rgba(59,130,246,0.35);
transform: translateY(-2px);
```
- Any icon inside scales to `1.1x` on hover with its own glow: `filter: drop-shadow(0 0 8px rgba(59,130,246,0.7))`.
- Applied consistently — not a one-off button treatment. Rest of the app inherits this exact timing/easing curve for any hover transition.
- **v2.1 ambient glow at rest:** key surfaces (primary action buttons, the active sidebar item, selected cards, KPI stat cards) carry a subtle resting glow — `box-shadow: 0 0 18px rgba(6,182,212,0.20)` — so the Dark Glass identity is visible before any hover. Ordinary cards stay glow-free at rest.
- **v2.1 note:** the v2 draft deliberately trimmed the glow (20px/32px) toward "premium-tight"; user review found it too faint. 32px/56px at higher opacity is the locked value now — bigger area, stronger blue. Do not trim it back down.
- **Active/selected ≠ hovering.** A selected sidebar item uses the cyan accent treatment from §4, not the blue hover-glow — so the user can tell "currently open" apart from "currently hovering" at a glance.

---

## 6. Avalonia Feasibility Notes (confirmed against current Avalonia docs)

Everything in this spec is implementable natively in Avalonia — no workaround needed:

- **Page gradient:** `LinearGradientBrush`, direct equivalent of the CSS gradient.
- **Dotted grid overlay:** no built-in one-liner — implement as a small custom control overriding `Render()` to tile dots, or a tiled `DrawingBrush`. Minor custom work, not a blocker.
- **Glass blur:** Avalonia's `BlurEffect` (`<Border.Effect><BlurEffect Radius="10"/></Border.Effect>`) genuinely reproduces `backdrop-filter`. **Apply only to static chrome per §3** — it re-renders every frame, so keep it off the live scan view's log stream/counters to protect scan performance.
- **Hover glow:** Avalonia's `Border.BoxShadow` property takes CSS-like syntax directly — `BoxShadow="0 0 20 5 #4060A0FF"` — and supports comma-separated multiple shadows for the layered glow, animated via `BoxShadowsTransition` in a `Style` selector on `:pointerover`. This maps almost 1:1 to the CSS spec above; no custom effect needed.
- **Rounded corners, translucent fills:** native `CornerRadius` + `Background` with alpha channel — no gap with CSS here.

Net result: this theme is fully portable to Avalonia as specified, with the one performance caveat already folded into §3.

---

## 7. Report-Specific: Print/Export Fallback

The static HTML report may be printed or screenshotted into a case file or evidence filing — `backdrop-filter` doesn't render in most print contexts anyway, and a glowing/blurred UI can look unintentionally informal in a printed exhibit. Add a print stylesheet that flattens the theme without changing the on-screen experience:

```css
@media print {
  body { background: var(--bg-base) !important; background-image: none !important; }
  .glass-card { background: var(--bg-surface) !important; backdrop-filter: none !important; border: 1px solid var(--border-rest) !important; box-shadow: none !important; }
  * { box-shadow: none !important; }
}
```

**v2.1 — print completeness rule:** on screen the report shows one view at a time (§4), but a printed evidence document must contain **everything**: print renders Dashboard, then every sub-module's data in sidebar order, then Scan Integrity, sequentially — regardless of which view was on screen. View-switching must never hide data from the printed exhibit.

---

## 8. Data Visualization

- **Charting library:** bundle Chart.js (or equivalent) as a **local vendored `.js` file** embedded into the single-file report build (per the master prompt's Vite + `vite-plugin-singlefile` pipeline) — never a CDN `<script src>`. In Avalonia, use a native charting library (LiveCharts2 or ScottPlot) rather than embedding a web view.
- **Threat-score ring/gauge, category breakdown chart, stat cards** — all rendered inside the glass-card container from §3.
- Chart series color order: `--accent-cyan` → `--secondary-violet` → `--warning-amber` → `--success-emerald` → `--low-slate`. Severity-specific charts always use the fixed severity mapping from §1, not this general order.
- Smooth enter/transition animations on chart load; hover tooltips styled as a small glass panel matching §3.

**v2.7 — App Usage category colors (LOCKED, 2026-11-13).** The Screen Time view colors every bar and app tile by app category. Six fixed tokens, none sharing a hue with the four severity tiers, identical in every chart, tile and legend:

| Category | Dark / blue themes | Paper (light) | Token |
|---|---|---|---|
| Productivity | `#6ea8ff` | `#2f64cf` | `--cat-prod` |
| Developer | `#a78bfa` | `#7a52d6` | `--cat-dev` |
| Browsers | `#3cc4d8` | `#0c8fa6` | `--cat-brow` |
| Social | `#f07fb0` | `#c93f80` | `--cat-soc` |
| Entertainment | `#c2b6ff` | `#9684dc` | `--cat-ent` |
| Other | `#8da4cc` | `#5b6b86` | `--cat-oth` |

Defined in `src/report-template/src/next/styles/foundation.css` (dark base) and `theme-paper.css`. Story reuses the same tokens for its act kinds (download, trash, install, USB, first use) and draws dated findings in their severity color. Never add a seventh category color or recolor one per component.

**v2.2 — OpenCTI-style widget grid (the report's dashboard design language; reference: OpenCTI dashboard):**
- Dashboard views (global + per-module) are a **dense multi-column grid** of widget cards (3–4 columns on desktop, CSS grid, cards of varying spans), not a few large sparse cards.
- Every widget card is headed by a **small UPPERCASE muted label** (12px, `letter-spacing: 0.5px`, `--text-muted`) naming the widget — e.g. "FACTS PER SUB-ARTIFACT", "CONNECTION STATES" — with the widget's chart/content below.
- Widget vocabulary (pick per data shape): **stat tile** (big 28–32px number + label, optional accent color), **thin horizontal bar list** (compact bars with value labels at bar end), **donut with legend** (legend below or beside, dot + label + count), **ranked list** (rows of label + count, top-N), **timeline/line**, **table widget** (small, few rows).
- Cards keep the §3 glass treatment and §1 palette (this is OpenCTI's *layout language* on ForenSight's Dark Glass theme — do not copy OpenCTI's colors).
- Widgets are data-driven from the actual facts — never invent placeholder metrics.
- **v2.3 — every widget/card carries the §5 glow treatment** (ambient rest glow + hover glow), not just "key surfaces".
- **v2.3 — categorical color rule:** any chart whose series/segments represent *categories* (sub-artifacts, protocols, sources, rings of a sunburst, treemap cells, donut slices, bar-list rows) assigns each category a **distinct color**, cycling the §8 series order (`--accent-cyan` → `--secondary-violet` → `--warning-amber` → `--success-emerald` → `--low-slate`, then lightened/darkened steps of the same). A monochrome all-blue sunburst was a real v2.2 defect. Severity charts are the exception — they always keep the fixed §1 severity mapping.

**v2.1 — chart structure switcher (⋮ menu); v2.3: applies to EVERY chart:**
- **Every chart card in the app** carries a **⋮ (kebab) menu button** in its top-right corner — no chart ships without one. Opening it lists the alternative structures for the *same* data; picking one re-renders the chart in place. The active structure is check-marked. Menu panel = small glass card per §3.
- Default pairings (extend sensibly for new charts — categorical breakdowns get bar ↔ sunburst/doughnut ↔ treemap; time-based get scatter ↔ stepped line):
  - **Facts per sub-artifact:** horizontal bar (default) ↔ **sunburst** (module → sub-artifact rings; implement as a nested multi-ring doughnut in Chart.js — no new dependency) ↔ treemap (vendored `chartjs-chart-treemap` plugin, bundled offline like everything else).
  - **Footprint by kind:** doughnut (default) ↔ polar area ↔ bar.
  - **Footprint timeline:** scatter (default) ↔ cumulative stepped line.
  - **Severity mix** (dashboard; meaningful once analyzers land): stacked bar (default) ↔ doughnut.
  - **Component-strip mini-charts (sub-module views):** doughnut (default) ↔ bar ↔ treemap.
- The switcher changes structure only — never the data, never the color assignment (each category keeps its color across structures; severity charts keep the fixed §1 mapping in every structure).
- The user's chosen structure per chart is remembered for the session (in-memory only — no localStorage writes). The one storage write the report makes is the §1a theme choice, and only when the viewer clicks the toggle.
- **Print renders every chart in its default structure** — deterministic evidence output regardless of on-screen toggles.

**v2.9 — Constellation view (operator-approved amendment, 2026-11-18; report only, not the GUI).** An interactive graph of the whole scan. It sits in the sidebar directly after Dashboard (`#/constellation`). **The Dashboard stays the landing page.** A small "Explore in Constellation" card on the Dashboard links into it. Rules that apply to this view only:

- **Theme tokens only.** No hex literals in the view's code. Every colour resolves from the active theme's tokens (`--canvas`, `--tint*`, `--hero-glow`, `--label-*`, `--fill-*`, `--hairline*`, `--cat-*`, `--sev-*`), and a test fails on a hard-coded colour.
  - All themes are supported, including Case File (light).
  - Each theme keeps its identity. Blue has a navy canvas with a blue/cyan aurora. Horizon has a neutral black canvas with its blue band falling from the top.
- **Aurora background.** One soft, wide, multi-hue glow, Gemini-style, rising from the bottom (Horizon's comes from the top).
  - It is painted once per size and theme into a cached canvas, never per frame.
  - The view hides `body::before` so the two backgrounds don't compete.
- **Glow lines are allowed here:** links, beams and finding connections may use soft additive glow on dark themes and tinted bands on light themes. This is the one exception to the restraint in §5. The no-coloured-border rule still holds for panels, cards and selection: neutral hairline edges, and fill for state.
- **Nodes.** Each module and sub-artifact is a glass rounded badge carrying its icon (`shell/icons.js`, mapped by module id and sub-artifact archetype).
  - Severity shows only as a small dot in the fixed §1 severity colours. Never add a fifth tier.
  - Module name and fact count are visible from first paint.
- **Semantic zoom.** The levels are: categories with module names → a category with its sub-artifacts enlarged and named → the module scene (orb, fan of curved links, sub-artifact cards) → fact rows.
  - Breadcrumbs make every level one click away, the brand returns to the overview, and Esc steps back one level.
- **Motion.**
  - The graph runs a d3-force layout. Every node is draggable, and neighbours give way by spring.
  - A slow idle drift is allowed, at a reduced tick rate.
  - The render loop idles when nothing moves.
  - Target: frame p95 of 20 ms or less, idle and dragging.
  - Under `prefers-reduced-motion` there is no sim ticking or drift, but dragging still works.
- **Calendar rail (left).** The machine's life from first use to today (`screens/first-use.js`; the OS install date when present) fills the full rail height, with one button per year sized by its days.
  - Clicking a year opens and selects its calendar: 12 months of Monday-first day grids.
  - A day, a month, a dragged box or a shift-click extension sets the period.
  - Zero-activity cells are near-invisible, and active cells use a `--tint` heat scale on a log scale with a visible minimum.
  - Nothing before first use is drawn.
- **Search.** One search box, in a glass popover. When the box is empty it offers suggestion chips: categories, top sub-artifacts, severity, and plain intents. Typeahead covers module names, sub-artifact names and briefs, each with a one-line plain-language description.
- **Severity filter.** One filter applies at every level, and the selection persists across levels.
- **Theme switch** uses the report's existing `select.theme-pick` control, never a second picker style.
- **Print (amends §7).** The Constellation is interactive-only and is excluded from print. The printed report carries one line: "Interactive Constellation view available in the HTML report." Print never omits data, because every fact the view shows is also in its sub-artifact table.

---

## 9. Desktop GUI — Workflow Screens

**v2.1:** the GUI adopts the §4 shell — top app bar with brand + host-OS badge, sidebar (wizard steps + Licensing) and content pane partitioned **below** it. Same screens, same wizard flow, restyled to this system:
1. **Template selector / case setup** — glass cards, hover-glow on selection.
2. **OS + scope selection** — detected OS as a locked cyan-accented badge; drive/volume checklist with cyan checkmarks; "select all" master toggle.
3. **Module selection** — toggle switches (on = cyan) per module, filtered by OS + license tier.
4. **Live scan view** — indeterminate progress bar in cyan, live phase-status string, live counters, log stream panel below (solid fill, no blur — see §3 performance note).
5. **Licensing tab** — status pill (active = emerald / expired = high-rose), feature tier, expiry, device fingerprint (tabular figures), activation input.
6. **Result handoff** — primary cyan "Open report" button with the signature hover-glow.

---

## 10. Hard "Never Do" List

- ❌ No CDN links, Google Fonts imports, or any network request of any kind in the shipped product — everything local.
- ❌ No declaring a font family in CSS/XAML without actually loading it — verify rendering, don't assume fallback is fine.
- ❌ No backdrop-filter on any surface that updates during an active scan (log stream, live counters) — solid fill only there.
- ❌ No mixing severity colors — Low/Medium/High/Critical map to fixed colors everywhere, never reused for anything else.
- ❌ No skipping the print/export fallback on the report — the glass theme must degrade cleanly for evidence documents.
- ❌ No random one-off hover treatments — every interactive element uses the exact §5 timing/easing/glow spec.
- ❌ No stacking multiple sub-modules' data on one scrolling page — one view per sub-module, always (§4).
- ❌ No print output that omits data hidden by the on-screen view switch — print renders every view (§7).
- ❌ No text-labeled "Collapse" button — the sidebar collapse control is icon-only (§4).
- ❌ No disclosure/footprint/integrity prose inline in data views — all of it lives in the Scan Integrity view (§4).

---

## 11. How to Prompt an Editor
1. Paste this spec (or keep it in the project) before asking for any screen.
2. Name the exact screen + components from §9/§4/§5.
3. Give real data (actual counts, real-looking hashes/paths/log lines) — never placeholder lorem ipsum.
4. Review output against §10 before accepting it.

