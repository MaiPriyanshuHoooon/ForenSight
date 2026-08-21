// Draggable sidebar-width resize — same pointer-event idiom as resizable-table.js's column handle
// (grab a right-edge handle, track pointermove/pointerup on `document`, clamp, no library). Unlike
// a table column, the sidebar's width already lives in CSS (#sidebar's `width` rule, style.css),
// so dragging just writes a `--sidebar-width` custom property rather than an inline `width` — an
// inline `width` would out-rank `.sidebar-collapsed`'s own width rule and break the collapse
// button; a custom property the collapsed rule never references does not.

const MIN_WIDTH = 200;
const MAX_WIDTH = 480;
const ARROW_STEP = 16;

function clamp(px) {
  return Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, Math.min(px, window.innerWidth - 320)));
}

/** Adds a keyboard- and pointer-operable resize handle to `sidebar`'s (`#sidebar`) right edge.
 * Disabled while `.sidebar-collapsed` — the icon rail has no room to resize, and the handle is
 * also hidden by CSS in that state so it drops out of the tab order for free. */
export function makeSidebarResizable(sidebar) {
  const handle = document.createElement("div");
  handle.className = "sidebar-resize-handle no-print";
  handle.setAttribute("role", "separator");
  handle.setAttribute("aria-orientation", "vertical");
  handle.setAttribute("aria-label", "Resize sidebar");
  handle.setAttribute("aria-valuemin", String(MIN_WIDTH));
  handle.setAttribute("aria-valuemax", String(MAX_WIDTH));
  handle.tabIndex = 0;

  const isCollapsed = () => sidebar.classList.contains("sidebar-collapsed");
  const setWidth = (px) => sidebar.style.setProperty("--sidebar-width", `${clamp(px)}px`);
  const reportValue = () => handle.setAttribute("aria-valuenow", String(Math.round(sidebar.getBoundingClientRect().width)));

  let startX = 0;
  let startWidth = 0;
  const onMove = (e) => setWidth(startWidth + (e.clientX - startX));
  const onUp = () => {
    sidebar.classList.remove("sidebar-resizing");
    document.removeEventListener("pointermove", onMove);
    document.removeEventListener("pointerup", onUp);
    reportValue();
  };
  handle.addEventListener("pointerdown", (e) => {
    if (isCollapsed()) return;
    e.preventDefault();
    startX = e.clientX;
    startWidth = sidebar.getBoundingClientRect().width;
    sidebar.classList.add("sidebar-resizing"); // suspend the collapse transition while dragging
    document.addEventListener("pointermove", onMove);
    document.addEventListener("pointerup", onUp);
  });

  // Double-click resets to the CSS default (style.css's `var(--sidebar-width, 264px)` fallback).
  handle.addEventListener("dblclick", () => {
    if (isCollapsed()) return;
    sidebar.style.removeProperty("--sidebar-width");
    reportValue();
  });

  // Arrow-key resize (ARIA separator pattern), same clamp as the drag path.
  handle.addEventListener("keydown", (e) => {
    if (isCollapsed() || (e.key !== "ArrowLeft" && e.key !== "ArrowRight")) return;
    e.preventDefault();
    setWidth(sidebar.getBoundingClientRect().width + (e.key === "ArrowRight" ? ARROW_STEP : -ARROW_STEP));
    reportValue();
  });

  sidebar.appendChild(handle);
  reportValue();
}
