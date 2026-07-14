# ForenSight — Design System & UI Generation Spec (v2 — Dark Glass)

> **Purpose:** Single source of truth for the visual design of both surfaces — the **Avalonia desktop GUI** and the **HTML report**. Paste this into any Claude editor before it builds a screen. It removes guessing: every color, blur value, and interaction is fixed here.
>
> **v2 changelog:** Replaces the flat teal/amber theme with a dark glassmorphic theme (cyan/blue), refined from a draft spec. Changes made during review: (1) fixed the CDN/font-loading issues so the app stays genuinely air-gapped, (2) added a print/export fallback for the report so evidence-document exports stay professional, (3) restricted live backdrop-blur to static chrome only, for scan performance, (4) split severity into four tiers instead of three, separating ordinary "High" from "Critical/CSAM".

---

## 0. App Identity
- **Name:** ForenSight — Digital evidence triage platform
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
| `--warning-amber` | `#f59e0b` | Medium severity |
| `--high-rose` | `#f43f5e` | High severity |
| `--critical-red` | `#ef4444` | **Critical/CSAM tier only** — reserved for the single most severe flag category, visually distinct from ordinary High |
| `--low-slate` | `#64748b` at 40% fill | Low / informational severity |

### Text
| Token | Value |
|---|---|
| `--text-primary` | `#f8fafc` |
| `--text-secondary` | `#cbd5e1` |
| `--text-muted` | `#64748b` |

**Severity color rule (unchanged principle):** severity maps to the same color everywhere — badges, rings, chart segments, table flags. Never recolor per component. Four tiers now: Low (slate) → Medium (amber) → High (rose) → Critical/CSAM (red).

---

## 2. Typography

- **UI font:** Inter — **self-hosted**. Bundle the `.woff2` files as embedded resources and declare `@font-face` with a local path (CSS) / embedded `FontFamily` resource (Avalonia). Verify the font actually renders in Inter, not a system fallback — this was a real bug in the prior build (font declared but never loaded).
- **Monospace font:** JetBrains Mono — self-hosted the same way. Used for hashes, file paths, IPs, and log/console output.
- **Weights:** 400 regular, 500 medium, 600 semibold (600 reserved for hero/metric numbers only — a deliberate exception for this data-dense theme).
- **Scale:** page title 20px · section heading 16px · card heading 14px · body 13–14px · label/caption 11–12px. Hero metric numbers 28–32px/600.
- **Case:** sentence case for headings/labels/buttons. ALL CAPS only for 11px metric micro-labels with `letter-spacing: 0.5px`.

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

## 4. Navigation Structure

- **Left sidebar**, not top tabs — matches the parent-module → child-sub-artifact structure directly.
- Parent modules are **collapsible accordion groups**. Clicking a parent expands/collapses its children inline (no navigation away).
- The **active parent stays visually distinct even when collapsed** (subtle background tint + left accent), so the investigator always knows which section they're in.
- The **active child** gets a cyan (`--accent-cyan`) left-border accent + subtle background tint.
- Sidebar is **collapsible to an icon-only rail** for smaller screens / more canvas space.

---

## 5. Signature Hover-Glow Interaction (identity effect — applies to buttons, sidebar items, stat/module cards)

```css
/* Rest state */
border: 1px solid var(--border-rest);
box-shadow: none;
transform: translateY(0);
transition: all 0.35s cubic-bezier(0.4, 0, 0.2, 1);

/* Hover state */
border-color: var(--border-hover-glow);
box-shadow: 0 0 20px rgba(59,130,246,0.45), 0 0 32px rgba(59,130,246,0.25);
transform: translateY(-2px);
```
- Any icon inside scales to `1.1x` on hover with its own glow: `filter: drop-shadow(0 0 6px rgba(59,130,246,0.6))`.
- Applied consistently — not a one-off button treatment. Rest of the app inherits this exact timing/easing curve for any hover transition.
- **Refinement from the original draft:** blur/spread trimmed slightly (20px/32px vs. 25px/40px) so the effect reads as "premium security software" rather than "neon sign" at a glance — same identity, marginally tighter. Adjust back up if you want it more dramatic; this is a starting point, not a hard limit.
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

---

## 8. Data Visualization

- **Charting library:** bundle Chart.js (or equivalent) as a **local vendored `.js` file** embedded into the single-file report build (per the master prompt's Vite + `vite-plugin-singlefile` pipeline) — never a CDN `<script src>`. In Avalonia, use a native charting library (LiveCharts2 or ScottPlot) rather than embedding a web view.
- **Threat-score ring/gauge, category breakdown chart, stat cards** — all rendered inside the glass-card container from §3.
- Chart series color order: `--accent-cyan` → `--secondary-violet` → `--warning-amber` → `--success-emerald` → `--low-slate`. Severity-specific charts always use the fixed severity mapping from §1, not this general order.
- Smooth enter/transition animations on chart load; hover tooltips styled as a small glass panel matching §3.

---

## 9. Desktop GUI — Workflow Screens (unchanged structure, new theme)

Same screens as before, restyled to this system:
1. **Template selector / case setup** — glass cards, hover-glow on selection.
2. **OS + scope selection** — detected OS as a locked cyan-accented badge; drive/volume checklist with cyan checkmarks; "select all" master toggle.
3. **Module selection** — toggle switches (on = cyan) per module, filtered by OS + license tier.
4. **Live scan view** — indeterminate progress bar in cyan, live phase-status string, live counters, log stream panel below (solid fill, no blur — see §3 performance note).
5. **Licensing tab** — status pill (active = emerald / expired = high-rose), feature tier, expiry, device fingerprint (monospace), activation input.
6. **Result handoff** — primary cyan "Open report" button with the signature hover-glow.

---

## 10. Hard "Never Do" List

- ❌ No CDN links, Google Fonts imports, or any network request of any kind in the shipped product — everything local.
- ❌ No declaring a font family in CSS/XAML without actually loading it — verify rendering, don't assume fallback is fine.
- ❌ No backdrop-filter on any surface that updates during an active scan (log stream, live counters) — solid fill only there.
- ❌ No mixing severity colors — Low/Medium/High/Critical map to fixed colors everywhere, never reused for anything else.
- ❌ No skipping the print/export fallback on the report — the glass theme must degrade cleanly for evidence documents.
- ❌ No random one-off hover treatments — every interactive element uses the exact §5 timing/easing/glow spec.

---

## 11. How to Prompt an Editor
1. Paste this spec (or keep it in the project) before asking for any screen.
2. Name the exact screen + components from §9/§4/§5.
3. Give real data (actual counts, real-looking hashes/paths/log lines) — never placeholder lorem ipsum.
4. Review output against §10 before accepting it.
