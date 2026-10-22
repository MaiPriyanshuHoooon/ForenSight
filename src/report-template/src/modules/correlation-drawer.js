import { el, clear, fmtInstant, isInstant } from "./dom.js";
import { severityBadge, severityTier } from "./theme.js";
import { openFilterSearch } from "./filter-search.js";
import { hideTip, openOverlay, closeOverlay, overlayOpen, expandButton, clip } from "./correlation-ui.js";

// The record drawer, shared by the Correlation and Machine Summary pages: one panel on the right (static chrome, so it keeps
// the glass blur), closed by Esc or a press outside it; a press on something that opens another record switches it instead.

let drawer = null;
let findingNavigator = null;

/** Correlation registers how to show a finding, so a record opened elsewhere can link to the finding that cites it. */
export function setFindingNavigator(fn) { findingNavigator = fn; }

function ensure() {
  if (drawer) return drawer;
  drawer = el("aside", { class: "cor-drawer no-print", "aria-label": "Record details", hidden: "hidden" });
  document.body.appendChild(drawer);
  document.addEventListener("pointerdown", (e) => {
    if (drawer.hidden || drawer.contains(e.target)) return;
    if (e.target.closest?.('.cor-evl, .cor-flow [role="button"], [data-opens-step], dialog.cor-overlay:not(.cor-overlay-max)')) return;
    closeDrawer();
  }, true);
  // Esc closes the drawer before any full-screen view behind it
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !drawer.hidden && !overlayOpen()) { closeDrawer(); e.preventDefault(); } });
  return drawer;
}

export const closeDrawer = () => { if (drawer) drawer.hidden = true; };
/** Docks the drawer inside a modal dialog (top layer) while it is open; null puts it back on the page. */
export function dockDrawer(host) { (host ?? document.body).appendChild(ensure()); }

/** Fills and shows the drawer; `badge` and `ref` sit beside the close button. */
export function openDrawer(badge, ref, children) {
  hideTip();
  const d = ensure();
  clear(d);
  const close = el("button", { type: "button", class: "cor-x cor-glow", "aria-label": "Close", onClick: closeDrawer }, "✕");
  d.append(el("div", { class: "flex items-center justify-between gap-2" }, [el("div", { class: "flex items-center gap-2 min-w-0" }, [badge, ref ? el("code", { class: "text-[12px] text-text-muted truncate" }, ref) : null]), close]), ...children);
  d.hidden = false;
  close.focus();
}

/** A drawer section with an expand button in its top-right corner that opens the same content in the overlay. */
export const section = (title, overlayTitle, make) => el("div", { class: "cor-dsec cor-glow" }, [
  el("div", { class: "flex items-center justify-between gap-2 mb-1.5" }, [el("p", { class: "cor-dlab !m-0" }, title), expandButton(`Open ${title.toLowerCase()} in a large view`, () => openOverlay(overlayTitle, make(true)))]),
  make(false),
]);

export const filterButton = (term, label = "Open in Filter Search ›") => el("button", { type: "button", class: "cor-open cor-glow", onClick: () => { closeDrawer(); closeOverlay(); openFilterSearch(term); } }, label);

export const recordText = (c, full) => Object.entries(c.Fields ?? {}).filter(([k, v]) => v != null && (full || k !== "raw_xml")).map(([k, v]) => `${k}: ${!full && String(v).length > 400 ? `${String(v).slice(0, 400)}…` : v}`).join("\n");

/** Any collected fact: its key fields, the full record, the findings that cite it, and a Filter Search hand-off. */
export function openRecord(fact, { title, term, moduleName = (id) => id, findingById } = {}) {
  const F = fact.Fields ?? {};
  const grid = el("div", { class: "cor-dgrid" });
  for (const [k, v] of Object.entries(F)) {
    if (v == null || v === "" || k === "raw_xml" || k === "finding_refs" || String(v).length > 160) continue;
    grid.appendChild(el("span", {}, k.replace(/_/g, " ")));
    grid.appendChild(el("code", {}, isInstant(v) ? fmtInstant(v) : String(v)));
  }
  const cites = String(F.finding_refs ?? "").split(",").filter(Boolean).map((r) => findingById?.get(r)).filter(Boolean);
  openDrawer(fact.Classification === "ThreatAnomaly" ? severityBadge(severityTier(fact)) : el("span", { class: "cor-group" }, "Record"), `${moduleName(fact.ModuleId)} › ${fact.SubArtifact}`, [
    el("h3", { class: "text-[17px] font-semibold text-text-primary mt-3 break-all" }, title ?? fact.SubArtifact),
    grid,
    cites.length ? el("div", { class: "cor-dsec" }, [el("p", { class: "cor-dlab !mt-0" }, "Cited by"), ...cites.map((f) => el("button", { type: "button", class: "cor-open cor-glow !mt-1 mr-2", onClick: () => { closeDrawer(); findingNavigator?.(f.id); } }, `${clip(f.title, 60)} ›`))]) : null,
    section("Record", `${fact.SubArtifact} — ${title ?? ""}`, (full) => el("pre", {}, recordText(fact, full))),
    term ? el("div", { class: "mt-3" }, filterButton(term)) : null,
  ]);
}

let maxDlg = null, restore = null;
/** Moves `node` into a near full-screen dialog (with the drawer docked inside) and back on close, so its state survives. */
export function expandInDialog(node, title, onLayout, onClose) {
  if (!maxDlg) {
    maxDlg = el("dialog", { class: "cor-overlay cor-overlay-max", "aria-labelledby": "cor-max-title" });
    document.body.appendChild(maxDlg);
    addEventListener("beforeprint", closeExpanded); // print the page, not the modal
  }
  const back = document.activeElement, parent = node.parentNode, next = node.nextSibling;
  hideTip();
  clear(maxDlg);
  const close = el("button", { type: "button", class: "cor-x cor-glow", "aria-label": "Close full-screen view", onClick: () => maxDlg.close() }, "✕");
  maxDlg.append(el("div", { class: "flex items-center justify-between gap-3 mb-3 shrink-0" }, [el("h2", { id: "cor-max-title", class: "text-[18px] font-semibold text-text-primary truncate" }, title), close]), node);
  dockDrawer(maxDlg);
  // run once, synchronously from closeExpanded (the close event is async, too late for beforeprint) or from the close event
  restore = () => { restore = null; parent.insertBefore(node, next); dockDrawer(null); hideTip(); onClose?.(); back?.focus?.(); };
  maxDlg.onclose = () => restore?.();
  maxDlg.showModal();
  onLayout?.();
  setTimeout(() => onLayout?.(), 150); // refit once the dialog has its final size
  close.focus();
}
export const closeExpanded = () => { if (maxDlg?.open) maxDlg.close(); restore?.(); };

let pendingFinding = null;
/** Shows a finding on the Correlation page, building that page first if it has not been opened yet. */
export function goToFinding(id) {
  if (findingNavigator) return findingNavigator(id);
  pendingFinding = id;
  location.hash = "#correlation";
}
export const takePendingFinding = () => { const id = pendingFinding; pendingFinding = null; return id; };
