import { el } from "./dom.js";
import { toggleMenu, closeMenu } from "./menu.js";
import { withPrintPalette } from "./theme.js";

/**
 * A glass chart card with a ⋮ (kebab) structure-switcher menu (UI.md §8
 * v2.1). Renders two canvases per card: a "screen" canvas that re-renders
 * whenever the user picks a different structure, and a "print" canvas
 * rendered once, up front, with the structure list's first (default) entry —
 * CSS (style.css's dual-canvas print rule) shows only one at a time, so the
 * printed exhibit always contains the deterministic default structure
 * regardless of what was toggled on screen (UI.md §7 print-completeness).
 *
 * The active structure is kept in a plain closure variable — in-memory only,
 * no localStorage/cookie, so the report stays side-effect-free (UI.md §8).
 *
 * @param {object} opts
 * @param {string|((structureId: string) => string)} opts.title - a plain string, or a function of
 *   the active structure id when the heading itself needs to change with the structure (e.g. "Facts
 *   collected per sub-artifact" vs "...per module") — most callers pass a plain string.
 * @param {{id: string, label: string}[]} opts.structures - first entry is the default/print structure.
 * @param {(structureId: string, canvas: HTMLCanvasElement) => (import("chart.js").Chart|null)} opts.render
 * @param {number} [opts.heightPx]
 */
export function chartCard({ title, structures, render, heightPx = 240 }) {
  const titleFor = (structureId) => (typeof title === "function" ? title(structureId) : title);
  const defaultId = structures[0].id;
  const staticTitle = titleFor(defaultId); // used for aria labels/menu id — those don't need to track the active structure
  let screenChart = null;

  const screenCanvas = el("canvas", { class: "chart-screen-only" });
  const printCanvas = el("canvas", { class: "chart-print-only" });
  const canvasWrap = el("div", { class: "relative", style: `height:${heightPx}px` }, [screenCanvas, printCanvas]);

  function draw(structureId) {
    if (screenChart) {
      screenChart.destroy();
      screenChart = null;
    }
    screenChart = render(structureId, screenCanvas) ?? null;
  }

  const menuButtons = new Map();
  function setActive(structureId) {
    for (const [id, itemBtn] of menuButtons) {
      const checked = id === structureId;
      itemBtn.setAttribute("aria-checked", String(checked));
      itemBtn.querySelector(".kebab-item-check").textContent = checked ? "✓" : "";
    }
  }

  const menuId = `kebab-menu-${staticTitle.replace(/[^a-z0-9]+/gi, "-").toLowerCase()}-${Math.random().toString(36).slice(2, 7)}`;
  const btn = el(
    "button",
    {
      type: "button",
      class: "kebab-btn no-print",
      "aria-haspopup": "menu",
      "aria-expanded": "false",
      "aria-controls": menuId,
      "aria-label": `Change ${staticTitle} chart structure`,
      onClick: () => toggleMenu(root, btn, panel),
    },
    "⋮"
  );

  const panel = el("div", { id: menuId, class: "kebab-panel", role: "menu", "aria-label": `${staticTitle} chart structures`, hidden: true });
  // Two spans, not one reactive heading: the print canvas is PINNED to
  // `defaultId` (mount(), below) regardless of what's active on screen, so a
  // single reactive heading would go out of sync with the print canvas the
  // moment the user switches structure on screen and then prints — the
  // printed exhibit would show module-level data under a "per sub-artifact"
  // label. Reusing the SAME `.chart-screen-only`/`.chart-print-only` pair the
  // dual-canvas print strategy above already defines keeps the heading and
  // its canvas locked together in both places, one CSS rule doing both jobs.
  const screenHeadingText = el("span", { class: "chart-screen-only" }, titleFor(defaultId));
  const printHeadingText = el("span", { class: "chart-print-only" }, staticTitle);
  const heading = el("h3", { class: "text-[12px] uppercase tracking-[0.5px] font-medium text-text-muted" }, [screenHeadingText, printHeadingText]);
  structures.forEach((s) => {
    const item = el(
      "button",
      {
        type: "button",
        role: "menuitemradio",
        "aria-checked": s.id === defaultId ? "true" : "false",
        class: "kebab-item",
        onClick: () => {
          closeMenu();
          btn.focus();
          setActive(s.id);
          draw(s.id);
          screenHeadingText.textContent = titleFor(s.id); // no-op when title is a plain string
          // Accessible name should track the visible heading, not stay stuck
          // announcing the default structure once a different one is active.
          btn.setAttribute("aria-label", `Change ${titleFor(s.id)} chart structure`);
          panel.setAttribute("aria-label", `${titleFor(s.id)} chart structures`);
        },
      },
      [el("span", { class: "kebab-item-check", "aria-hidden": "true" }, s.id === defaultId ? "✓" : ""), el("span", {}, s.label)]
    );
    menuButtons.set(s.id, item);
    panel.appendChild(item);
  });

  const root = el("div", { class: "kebab" }, [btn, panel]);

  // UI.md §8 v2.2 — widget cards are headed by a small UPPERCASE muted label
  // (12px, 0.5px tracking), not the earlier 16px sentence-case card heading.
  // v2.3: every chart card also carries the §5 glow, not just key surfaces.
  const card = el("div", { class: "glass-card hover-glow ambient-glow p-4 flex flex-col" }, [
    el("div", { class: "flex items-center justify-between mb-3" }, [heading, structures.length > 1 ? root : null]),
    canvasWrap,
  ]);

  return {
    el: card,
    /** Draw both canvases: print always with the default structure, screen
     * with whichever is active (initially also the default). Call once the
     * card is attached to the DOM (canvas needs real layout size). */
    mount() {
      // v2.5: the print canvas is the one that ends up on paper, so it is drawn
      // with the print palette. A canvas keeps whatever colors it was painted
      // with, so the @media print token remap cannot reach it.
      withPrintPalette(() => render(defaultId, printCanvas));
      draw(defaultId);
    },
  };
}

/** Renders a plain "nothing collected" message in place of a chart card body
 * when a dataset is empty — Web Interface Guidelines: handle empty states,
 * don't render a broken/blank axis. */
export function emptyChartCard(title, message) {
  return el("div", { class: "glass-card hover-glow ambient-glow p-4 flex flex-col" }, [
    el("h3", { class: "text-[12px] uppercase tracking-[0.5px] font-medium text-text-muted mb-3" }, title),
    el("div", { class: "flex items-center justify-center text-[12px] text-text-muted", style: "height:160px" }, message),
  ]);
}
