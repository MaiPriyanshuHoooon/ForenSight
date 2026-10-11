import { el } from "./dom.js";
import { toggleMenu, closeMenu } from "./menu.js";
import { withPrintPalette, onThemeChange } from "./theme.js";
import { onViewLifecycle } from "./view-lifecycle.js";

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
/** Print canvases whose chart has not been drawn yet. See `mount()` for why they are deferred, and
 * `drawPrintCharts()` for who drains this. A Set of closures, mirroring facts-table.js's own
 * `printFlushers` registry — same problem, same shape, drained from the same central handler. */
const pendingPrintDraws = new Set();

/** Draw every print canvas that is still pending. Called from main.js's `beforeprint`, AFTER
 * `lazyViews.flushAll()` — a view built inside that handler registers its cards here as it is
 * built, so draining must come second or those cards print blank. (This is the same ordering rule
 * `expandTablesForPrint` already documents: a listener added while an event is dispatching never
 * fires for that dispatch, so this cannot be a per-card `beforeprint` listener.) */
export function drawPrintCharts() {
  for (const draw of pendingPrintDraws) draw();
  pendingPrintDraws.clear();
}

export function chartCard({ title, structures, render, heightPx = 240 }) {
  const titleFor = (structureId) => (typeof title === "function" ? title(structureId) : title);
  const defaultId = structures[0].id;
  const staticTitle = titleFor(defaultId); // used for aria labels/menu id — those don't need to track the active structure
  let screenChart = null;
  /** The structure the ⋮ menu last picked. Remembered across view exits so leaving a view and
   * coming back redraws what the operator chose, not the default. */
  let activeStructureId = defaultId;
  let visibilityObserver = null;

  const screenCanvas = el("canvas", { class: "chart-screen-only" });
  const printCanvas = el("canvas", { class: "chart-print-only" });
  const canvasWrap = el("div", { class: "relative", style: `height:${heightPx}px` }, [screenCanvas, printCanvas]);

  function draw(structureId) {
    activeStructureId = structureId;
    releaseScreenChart();
    screenChart = render(structureId, screenCanvas) ?? null;
  }

  /** Gives the screen chart's memory back. Chart.js's `destroy()` drops the instance, its parsed
   * datasets and the per-chart ResizeObserver — but it leaves the <canvas> at whatever device-pixel
   * size it was last painted at, and THAT is the allocation that matters: a 1200x680 backing store
   * is ~3 MB of ArrayBuffer, times several cards per view, times every view visited in a session.
   * Zeroing the canvas is what actually releases it, and it is why a heap snapshot of a
   * long-browsed report was dominated by array buffers. */
  function releaseScreenChart() {
    if (!screenChart) return;
    screenChart.destroy();
    screenChart = null;
    screenCanvas.width = 0;
    screenCanvas.height = 0;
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

  let printDrawn = false;
  /** v2.5: the print canvas is the one that ends up on paper, so it is drawn with the print palette.
   * A canvas keeps whatever colors it was painted with, so the @media print token remap cannot reach
   * it. Pinned to the DEFAULT structure regardless of what the kebab menu has since selected on
   * screen. Idempotent: printing twice must not build the chart twice. */
  function drawPrintOnce() {
    if (printDrawn) return;
    printDrawn = true;
    withPrintPalette(() => render(defaultId, printCanvas));
  }

  /** Arms the screen draw for the CURRENT visit. Charts still wait to be scrolled into view — a
   * modules-overview stacks every module's charts, and drawing the ones below the fold on arrival
   * is the same main-thread stall as drawing them all eagerly ever was. The observer is owned by
   * the visit, not by the card, so it is disconnected again on exit rather than left watching a
   * hidden node forever (hundreds of live IntersectionObserver targets made every layout change
   * cost O(all cards ever built), which is the gradual slowdown). */
  function armScreenDraw() {
    if (screenChart || visibilityObserver) return;
    if (typeof IntersectionObserver !== "function") {
      draw(activeStructureId); // very old engine, or a test stub: draw now — degraded, never broken
      return;
    }
    visibilityObserver = new IntersectionObserver((entries) => {
      if (!entries.some((e) => e.isIntersecting)) return;
      visibilityObserver.disconnect();
      visibilityObserver = null;
      draw(activeStructureId);
    });
    visibilityObserver.observe(canvasWrap);
  }

  function disarmScreenDraw() {
    visibilityObserver?.disconnect();
    visibilityObserver = null;
    releaseScreenChart();
  }

  return {
    el: card,
    /** Arm the card's drawing. Call once it is attached to the DOM.
     *
     * Neither canvas is drawn here. The screen chart is drawn when its view is on screen AND the
     * card has been scrolled to; it is destroyed again when the view is navigated away from. The
     * print chart waits for `beforeprint` (it is `display:none` on screen, so drawing it eagerly
     * was work for paper nobody had asked for) and is registered unconditionally, because printing
     * must not depend on a view ever having been opened (UI.md §7). */
    mount() {
      onViewLifecycle(canvasWrap, { enter: armScreenDraw, exit: disarmScreenDraw });
      // Canvas pixels bake in their colours, so a theme flip redraws any chart currently on screen.
      onThemeChange(() => {
        if (screenChart) draw(activeStructureId);
      });
      pendingPrintDraws.add(drawPrintOnce);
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
