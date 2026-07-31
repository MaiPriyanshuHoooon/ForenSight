import { el, fmtDateTimeUtc } from "./dom.js";
import { toggleMenu, closeMenu } from "./menu.js";
import { exportPdf, exportCsv, exportJson } from "./export.js";

/** Export dropdown (UI.md §4 v2.3 — replaces the "Print/Export" button): PDF
 * (existing print pipeline), CSV (facts, sensitive-masked), JSON (verbatim
 * raw payload). Glass panel, same floating-menu mechanics as the chart ⋮
 * menus (menu.js) — keyboard-operable (button + role="menu"/"menuitem",
 * Escape/outside-click to close, focus returns to the trigger). */
function exportDropdown({ payload, facts, scanMetadata }) {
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

  function item(label, onActivate) {
    return el(
      "button",
      {
        type: "button",
        role: "menuitem",
        class: "kebab-item",
        onClick: () => {
          closeMenu();
          btn.focus();
          onActivate();
        },
      },
      label
    );
  }

  const panel = el("div", { id: menuId, class: "kebab-panel", role: "menu", "aria-label": "Export report", hidden: true }, [
    item("PDF (print)", exportPdf),
    item("CSV (facts, masked)", () => exportCsv(facts, scanMetadata)),
    item("JSON (raw payload)", () => exportJson(payload, scanMetadata)),
  ]);

  const root = el("div", { class: "kebab no-print" }, [btn, panel]);
  return root;
}

/** Top app bar (UI.md §4 v2.3): full-bleed, square corners (no border-radius,
 * no gap to the viewport edge). Left = stacked brand — "ForenSight" at
 * page-title size with the tagline directly under it, not beside it. Right =
 * scan metadata summary + the Export dropdown. Static chrome — glass/blur
 * allowed per §3, but no hover-glow lift on the bar itself (that's reserved
 * for cards/widgets per §5, not chrome). */
export function renderTopbar(container, { scanMetadata, payload, facts }) {
  const meta = scanMetadata ?? {};

  // v2.5.1: brand dialed back from v2.5's 48px to 42px, and the tagline no
  // longer scales with the brand — it now matches the sidebar's top-level
  // entry size (15px, sidebar.js's NAV_ROW_TEXT) instead of being a fixed
  // proportion of the brand. The bar itself still has no fixed height
  // (#topbar in style.css uses min-height) so it grows to fit.
  const bar = el("header", { id: "topbar", class: "glass-card flex items-center justify-between gap-4 px-4 lg:px-6 py-3" }, [
    el("div", { class: "flex flex-col justify-center gap-1 min-w-0" }, [
      el("span", { class: "text-[42px] font-semibold text-accent-cyan tracking-tight leading-none" }, "ForenSight"),
      el("span", { class: "text-[15px] text-text-secondary truncate leading-none" }, "Digital evidence triage"),
    ]),
    el("div", { id: "topbar-actions", class: "flex items-center gap-4 shrink-0" }, [
      el("div", { class: "hidden md:flex items-center gap-5 text-[12px]" }, [
        ...(meta.CaseNumber ? [el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Case"), el("span", { class: "mono text-text-primary" }, meta.CaseNumber)])] : []),
        el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Host"), el("span", { class: "mono text-text-primary" }, meta.HostOs ?? "—")]),
        el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Scan"), el("span", { class: "mono text-text-primary" }, fmtDateTimeUtc(meta.ScanStartUtc))]),
      ]),
      exportDropdown({ payload, facts, scanMetadata: meta }),
    ]),
  ]);

  container.appendChild(bar);
}
