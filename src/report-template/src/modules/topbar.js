import { isPhoneReport } from "./phone.js";
import { el, fmtDateTimeUtc, fmtInstantZone, hasDisplayZone } from "./dom.js";
// Inlined as a base64 data: URI by the singlefile build — the report must open from a USB stick
// with no network and no sibling files, so an <img src="logo.png"> would be a broken image on the
// evidence copy. main.js imports the SAME module specifier for the browser-tab icon, so the bundle
// carries exactly one copy of it.
import logoUrl from "../assets/forensight-mark.png";
import { toggleMenu, closeMenu } from "./menu.js";
import { exportCsv, exportJson } from "./export.js";
import { effectiveTheme, setThemePref, onThemeChange } from "./theme.js";
import { print, estimateCompletePageCount } from "./print-modes.js";

/** Export dropdown (UI.md §4 v2.3 — replaces the "Print/Export" button): PDF
 * (existing print pipeline), CSV (facts, sensitive-masked), JSON (verbatim
 * raw payload). Glass panel, same floating-menu mechanics as the chart ⋮
 * menus (menu.js) — keyboard-operable (button + role="menu"/"menuitem",
 * Escape/outside-click to close, focus returns to the trigger). */
function exportDropdown({ loadPayload, factCount, scanMetadata, flushAllViews }) {
  const menuId = "export-menu";
  const btn = el(
    "button",
    {
      type: "button",
      class: "hover-glow ambient-glow no-print flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[12px] font-medium text-accent-cyan border border-accent-cyan/40",
      "aria-haspopup": "menu",
      "aria-expanded": "false",
      "aria-controls": menuId,
      onClick: () => toggleMenu(root, btn, panel),
    },
    [el("span", {}, "Export"), el("span", { "aria-hidden": "true" }, "▾")]
  );

  function item(label, onActivate, sublabel) {
    return el(
      "button",
      {
        type: "button",
        role: "menuitem",
        class: sublabel ? "kebab-item kebab-item-stacked" : "kebab-item",
        onClick: () => {
          closeMenu();
          btn.focus();
          onActivate();
        },
      },
      sublabel
        ? [el("span", { class: "block" }, label), el("span", { class: "block text-[11px] text-text-muted" }, sublabel)]
        : label
    );
  }

  const printCtx = { flushAllViews, scanMetadata };
  // The page estimate is shown BEFORE the operator commits, not discovered at the printer. A full
  // sweep runs to four figures of pages, which is exactly why this is not the default.
  const completePages = estimateCompletePageCount(factCount);

  const panel = el("div", { id: menuId, class: "kebab-panel", role: "menu", "aria-label": "Export report", hidden: true }, [
    el("div", { class: "kebab-section-label" }, "Print / PDF"),
    item("Summary exhibit", () => print("summary", printCtx), "Totals, charts and all High/Critical findings"),
    item("This view only", () => print("current", printCtx), "What is on screen, with its filter stated"),
    item("Complete record", () => print("complete", printCtx), `Every row — roughly ${completePages.toLocaleString()} pages`),
    el("div", { class: "kebab-section-label" }, "Data"),
    // Async: facts now live in one gzip island per module, decoded on demand. An export is a
    // click, so it can afford to await them; the Dashboard could not, which is the whole point.
    item("CSV (facts, masked)", async () => exportCsv((await loadPayload()).Facts, scanMetadata)),
    item("JSON (raw payload)", async () => exportJson(await loadPayload(), scanMetadata)),
  ]);

  const root = el("div", { class: "kebab no-print" }, [btn, panel]);
  return root;
}

const SVG_NS = "http://www.w3.org/2000/svg";
// Stroke icons (sun / moon), built with createElementNS so no innerHTML is ever used.
const THEME_ICONS = {
  light: ["M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M12 2v2", "M12 20v2", "M4.9 4.9l1.4 1.4", "M17.7 17.7l1.4 1.4", "M2 12h2", "M20 12h2", "M4.9 19.1l1.4-1.4", "M17.7 6.3l1.4-1.4"],
  dark: ["M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"],
};

function themeIcon(name) {
  const svg = document.createElementNS(SVG_NS, "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: "16", height: "16", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) svg.setAttribute(k, v);
  for (const d of THEME_ICONS[name]) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    svg.appendChild(path);
  }
  return svg;
}

/** UI.md §1a two-way theme control: a Light | Dark segmented pill of sun / moon icons, persisted by theme.js. */
function themeToggle() {
  const buttons = new Map();
  const sync = () => {
    const pref = effectiveTheme();
    for (const [name, b] of buttons) {
      b.setAttribute("aria-pressed", String(name === pref));
    }
  };
  for (const [name, label] of [["light", "Light"], ["dark", "Dark"]]) {
    const b = el("button", {
      type: "button",
      title: `${label} theme`,
      "aria-label": `${label} theme`,
      class: "theme-btn no-print flex items-center justify-center w-8 h-8 text-text-secondary",
      onClick: () => {
        setThemePref(name);
      },
    }, themeIcon(name));
    buttons.set(name, b);
  }
  const group = el("div", { class: "theme-pill no-print flex items-center", role: "group", "aria-label": "Colour theme" }, [...buttons.values()]);
  sync();
  onThemeChange(sync);
  return group;
}

/** Top app bar (UI.md §4 v2.3): full-bleed, square corners (no border-radius,
 * no gap to the viewport edge). Left = stacked brand — "ForenSight" at
 * page-title size with the tagline directly under it, not beside it. Right =
 * scan metadata summary + the Export dropdown. Static chrome — glass/blur
 * allowed per §3, but no hover-glow lift on the bar itself (that's reserved
 * for cards/widgets per §5, not chrome). */
export function renderTopbar(container, { scanMetadata, loadPayload, factCount, flushAllViews }) {
  const meta = scanMetadata ?? {};

  // v2.5.1: brand dialed back from v2.5's 48px to 42px, and the tagline no
  // longer scales with the brand — it now matches the sidebar's top-level
  // entry size (15px, sidebar.js's NAV_ROW_TEXT) instead of being a fixed
  // proportion of the brand. The bar itself still has no fixed height
  // (#topbar in style.css uses min-height) so it grows to fit.
  const bar = el("header", { id: "topbar", class: "glass-card flex items-center justify-between gap-4 px-4 lg:px-6 py-3" }, [
    el("div", { class: "flex items-center gap-4 min-w-0" }, [
      // Full-bleed square mark, corner-clipped to the same radius the glass cards use. Kept out of
      // `no-print`: a printed exhibit should carry the tool's mark on its first page.
      el("img", {
        src: logoUrl,
        alt: "",
        "aria-hidden": "true",
        class: "w-[76px] h-[76px] rounded-2xl shrink-0 object-cover",
      }),
      el("div", { class: "flex flex-col justify-center gap-1 min-w-0" }, [
        el("span", { class: "text-[42px] font-semibold text-accent-cyan tracking-tight leading-none" }, "ForenSight"),
        el("span", { class: "text-[15px] text-text-secondary truncate leading-none" }, "Digital Forensics on site triage tool"),
      ]),
    ]),
    el("div", { id: "topbar-actions", class: "flex items-center gap-4 shrink-0" }, [
      el("div", { class: "hidden md:flex items-center gap-5 text-[12px]" }, [
        ...(meta.CaseNumber ? [el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Case"), el("span", { class: "mono text-text-primary" }, meta.CaseNumber)])] : []),
        isPhoneReport(meta)
          ? el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Device"), el("span", { class: "mono text-text-primary" }, meta.EvidenceSource.Model ?? meta.EvidenceSource.Identifier ?? "—")])
          : el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Host"), el("span", { class: "mono text-text-primary" }, meta.HostOs ?? "—")]),
        el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Scan"), el("span", { class: "mono text-text-primary" }, hasDisplayZone() ? fmtInstantZone(meta.ScanStartUtc) : fmtDateTimeUtc(meta.ScanStartUtc))]),
      ]),
      themeToggle(),
      exportDropdown({ loadPayload, factCount, scanMetadata: meta, flushAllViews }),
    ]),
  ]);

  container.appendChild(bar);
}
