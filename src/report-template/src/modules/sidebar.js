import { el, slug } from "./dom.js";
import { makeSidebarResizable } from "./sidebar-resize.js";

/** UI.md §4 v2.3 — sidebar below the top app bar, in normal document flow
 * (no more "pinned to bottom" section): Dashboard (first, with the sidebar's
 * only collapse control inline on its own row) → Modules (a real nav entry:
 * clicking the label opens the Modules overview view, its own chevron
 * expands/collapses the whole parent-module → sub-artifact tree beneath it)
 * → Scan Integrity (immediately after Modules, a plain nav link, no longer
 * floated to the sidebar's bottom edge). Purely data-driven off the resolved
 * module list — no hardcoded module names. Each nav target is a plain
 * `<a href="#id">` so browser back/forward and #hash deep links work for
 * free; the router (router.js) owns actually showing/hiding views and calls
 * back into `setActiveView` here to keep nav styling in sync.
 *
 * Clicking a parent module NAVIGATES to that module's own dashboard (Level
 * 2), not just toggles the accordion — the expand/collapse chevron is a
 * separate, independently keyboard-operable control (a `<button>` beside the
 * `<a>`, not nested inside it) so the two actions stay distinct. Accordion
 * groups auto-expand whenever their parent OR any of their children becomes
 * the active view (setActiveView, below).
 *
 * v2.4 (user review round 4): (1) the chevron for the Modules entry and
 * every parent-module row now sits at the row's RIGHT edge, not the left —
 * `.nav-row-link` carries the row's own padding so the row div stays
 * layout-only and the chevron is just its last flex child, giving every row
 * the same right-aligned chevron column; (2) the anchor for a parent module
 * (and Modules) is now the row's near-full-width primary control — clicking
 * it navigates AND expands the children, clicking it again while already the
 * active view collapses them (a plain toggle, since a same-hash click fires
 * no `hashchange` for the router to react to); (3) top-level rows and
 * parent-module rows share one `NAV_ROW_TEXT` class string so they can never
 * drift out of sync in size again; (4) fixed a latent bug where the parent/
 * Modules `<a>` itself (not just its label children) carried the `nav-label`
 * class — that hid the ENTIRE link, not just its text, once the sidebar
 * collapsed to the icon rail, silently breaking navigation in that state. */

// Top-level rows (Dashboard, Modules, Scan Integrity) and parent-module rows
// share one text treatment (UI.md §4 v2.4 — "same LARGER size"); sub-module
// rows step down one size from that. v2.5: bumped a step up across the board
// (13px -> 15px parents, 12px -> 13px children) — the v2.4 sizes read too
// small in the built report; 13px is the new floor for sidebar interactive
// text, still comfortably above UI.md §2's absolute 12px minimum.
const NAV_ROW_TEXT = "text-[15px] font-medium text-text-primary";
const NAV_CHILD_TEXT = "text-[13px] text-text-secondary hover:text-text-primary";

// v2.5.1 item 3: a thin rule between the Dashboard / Modules / Scan Integrity
// sections — `nav`'s own `space-y-1` still supplies a small gap around it, so
// the divider's own margin stays minimal (my-1) rather than stacking on top
// of the section rows' old mb-2/mt-2 (removed at both call sites below, for
// a slightly tighter net gap than the v2.5 spacing).
function sectionDivider() {
  return el("hr", { class: "border-t border-border-rest mx-3 my-1" });
}

/** Sums to the COLLECTED count (`completeCount`) when `rawIndex` has this exact (module, sub) pair,
 * falling back to the exhibit count otherwise — a document-split-reshaped sub-artifact (whose name
 * changed from the one stats were keyed on, e.g. "Document Extraction") has no match in `rawIndex`
 * and just shows the exhibit truth, same as before this existed. Never fabricates a number it can't
 * look up. */
function collectedCount(rawIndex, viewIndex, moduleId, sub) {
  const exhibit = viewIndex.get(moduleId)?.get(sub)?.count ?? 0;
  const collected = rawIndex?.get(moduleId)?.get(sub)?.completeCount;
  return collected ?? exhibit;
}

/** `viewIndex` is module -> sub-artifact -> `{count, …}`, the precomputed breakdown from the shell
 * island (docs/report-data-contract.md). The sidebar only ever needed names and counts, so it is
 * built before a single facts island is decoded. `rawIndex` is the same shape pre-document-split,
 * carrying `completeCount` (CLAUDE.md dashboard fix) — badges lead with what was COLLECTED, not just
 * what this exhibit carries, exactly like the Dashboard's headline tile. */
export function renderSidebar(container, { modules, viewIndex, rawIndex, phone = false, phoneViews = [], insightViews = [] }) {
  container.classList.add("flex", "flex-col", "overflow-hidden");

  const nav = el("nav", { class: "flex-1 overflow-y-auto py-3 space-y-1 min-h-0", "aria-label": "Report sections" });

  // Generic expand/collapse for both the per-module accordions and the
  // top-level Modules tree — measures real content height so the
  // max-height transition (style.css's .child-list) animates smoothly.
  // Pre-existing bug, surfaced while wiring the v2.4 whole-row click (item
  // 5): the Modules tree WRAPS each module's own child list — a nested
  // accordion-in-an-accordion. Opening a module for the first time fires
  // this twice in the same tick (the module's own child list, then the
  // outer Modules tree via setActiveView below), and the outer call's
  // `target.scrollHeight` depends on the inner list's CURRENT rendered
  // height — which, one JS tick (or even one animation frame) into a 300ms
  // CSS transition, is still close to its pre-transition height, nowhere
  // near its target. There's no cheap way to synchronously know a
  // still-animating descendant's eventual height, so `unbounded` opts a
  // container that WRAPS other animated accordions out of exact-height
  // measurement — it opens to `max-height: none` instead. That sacrifices
  // the slide animation on that one rarely-toggled outer control (a
  // max-height transition can't interpolate to/from `none`, so it snaps)
  // in exchange for never mis-measuring and clipping a module's children.
  // Leaf sections (a module's own sub-artifact list) have no further nested
  // dynamic accordions, so their scrollHeight is always accurate as-is.
  function toggleSection(chevronBtn, target, forceOpen, unbounded) {
    const collapsedNow = target.style.maxHeight === "0px";
    const nextOpen = forceOpen !== undefined ? forceOpen : collapsedNow;
    target.style.maxHeight = nextOpen ? (unbounded ? "none" : `${target.scrollHeight}px`) : "0px";
    chevronBtn.classList.toggle("rotate-90", nextOpen);
    chevronBtn.setAttribute("aria-expanded", String(nextOpen));
  }

  // --- Dashboard row: link + the sidebar's one collapse-icon button -------
  const dashboardLink = el(
    "a",
    {
      href: "#dashboard",
      class: `nav-flat-link flex items-center gap-2 flex-1 min-w-0 px-3 py-2 rounded-lg transition-colors duration-200 ${NAV_ROW_TEXT}`,
      dataset: { role: "view-link", view: "dashboard" },
    },
    [el("span", { class: "nav-label" }, "Dashboard")]
  );
  // Icon-only rail collapse (UI.md §4 — NEVER a text "Collapse" button, and
  // v2.3: NO standalone button anywhere; this inline one is the only one).
  const collapseBtn = el(
    "button",
    {
      class: "hover-glow no-print sidebar-collapse-btn shrink-0 flex items-center justify-center w-7 h-7 rounded-lg text-text-muted",
      type: "button",
      "aria-label": "Collapse sidebar",
      "aria-pressed": "false",
      onClick: (e) => {
        const collapsed = container.classList.toggle("sidebar-collapsed");
        e.currentTarget.setAttribute("aria-pressed", String(collapsed));
        e.currentTarget.setAttribute("aria-label", collapsed ? "Expand sidebar" : "Collapse sidebar");
        e.currentTarget.textContent = collapsed ? "»" : "«";
      },
    },
    "«"
  );
  const dashboardRow = el("div", { class: "nav-dashboard-row flex items-center gap-1 mx-2" }, [dashboardLink, collapseBtn]);
  nav.appendChild(dashboardRow);
  // Correlation sits under Dashboard: the leads come before the per-module record.
  nav.appendChild(el("a", {
    href: "#correlation",
    class: `nav-flat-link flex items-center gap-2 mx-2 px-3 py-2 rounded-lg transition-colors duration-200 shrink-0 ${NAV_ROW_TEXT}`,
    dataset: { role: "view-link", view: "correlation" },
  }, [el("span", { class: "nav-label" }, "Correlation")]));
  // A phone report swaps the Machine Summary for the Device summary and the Communications view.
  const summaryLinks = [...insightViews, ...(phone ? [["device", "Device"], ["communications", "Communications"]] : [["machine-summary", "Machine Summary"]]), ...phoneViews.map(([id, label]) => [id, label])];
  for (const [view, label] of summaryLinks)
    nav.appendChild(el("a", {
      href: `#${view}`,
      class: `nav-flat-link flex items-center gap-2 mx-2 px-3 py-2 rounded-lg transition-colors duration-200 shrink-0 ${NAV_ROW_TEXT}`,
      dataset: { role: "view-link", view },
    }, [el("span", { class: "nav-label" }, label)]));
  nav.appendChild(sectionDivider());

  // --- Modules: a real nav entry (label navigates to the overview view; its
  // own chevron expands/collapses the parent-module -> sub-artifact tree).
  // v2.4: chevron moved to the row's right edge — `nav-row-link` carries the
  // row's padding so `modulesRow` itself is layout-only, matching every
  // parent-module row below it. -------------------------------------------
  const modulesChevron = el(
    "button",
    {
      type: "button",
      class: "nav-chevron-btn rotate-90 shrink-0 flex items-center justify-center w-6 h-6 text-text-muted hover:text-text-primary transition-transform duration-200",
      "aria-label": "Toggle modules tree",
      "aria-expanded": "true",
      "aria-controls": "modules-tree",
      onClick: (e) => toggleSection(e.currentTarget, modulesTree, undefined, true),
    },
    "›"
  );
  const modulesLink = el(
    "a",
    {
      href: "#modules-overview",
      class: `nav-row-link flex items-center gap-2 flex-1 min-w-0 pl-3 py-2 rounded-lg ${NAV_ROW_TEXT}`,
      dataset: { role: "view-link", view: "modules-overview" },
    },
    [el("span", { class: "nav-label truncate min-w-0" }, "Modules")]
  );
  const modulesRow = el("div", { class: "nav-parent-btn w-full flex items-center gap-1 pr-2 rounded-lg transition-colors duration-200 min-w-0" }, [
    modulesLink,
    modulesChevron,
  ]);
  // Default expanded (no inline max-height): mirrors v2.2's always-visible
  // module list so there's something under "Modules" to see before any
  // view forces an auto-expand. Uses the same chevron/tree mechanics as the
  // per-module accordions below for consistency, not a separate widget.
  const modulesTree = el("div", { id: "modules-tree", class: "child-list overflow-hidden transition-[max-height] duration-300 ease-out" });
  nav.appendChild(el("div", { class: "px-2" }, [modulesRow, modulesTree]));
  nav.appendChild(sectionDivider());

  const parentEntries = [];
  const childLinks = [];

  modules.forEach((mod) => {
    // A module with no facts keeps its row (badge "0") so the operator sees every selected module.
    const subArtifacts = [...(viewIndex.get(mod.Id)?.keys() ?? [])];
    const moduleSlug = slug(mod.Id);
    const parentId = `module-${moduleSlug}`;

    const childList = el("div", {
      class: "child-list overflow-hidden transition-[max-height] duration-300 ease-out",
      id: `${parentId}-children`,
      style: "max-height:0;",
    });

    const chevronBtn = el(
      "button",
      {
        type: "button",
        class: "nav-chevron-btn shrink-0 flex items-center justify-center w-6 h-6 text-text-muted hover:text-text-primary transition-transform duration-200",
        dataset: { target: parentId },
        "aria-label": `Toggle ${mod.DisplayName} sub-artifacts`,
        "aria-expanded": "false",
        "aria-controls": `${parentId}-children`,
        onClick: (e) => toggleSection(e.currentTarget, childList),
      },
      "›"
    );

    const parentLabel = el("span", { class: "nav-label truncate min-w-0" }, mod.DisplayName);
    const exhibitTotal = subArtifacts.reduce((n, s) => n + (viewIndex.get(mod.Id)?.get(s)?.count ?? 0), 0);
    const collectedTotal = subArtifacts.reduce((n, s) => n + collectedCount(rawIndex, viewIndex, mod.Id, s), 0);
    // The badge states what CLICKING actually shows, which is the capped exhibit count. Leading with
    // the collected total read as a promise the table then broke — a sidebar saying 34,964 opening a
    // table of 5,000 is the misleading half of the pair. The collected figure stays one hover away,
    // and the table's own banner spells the split out.
    const countBadge = el(
      "span",
      {
        // Amber when the module is incomplete, failed or did not run — never styled as a clean run.
        class: `nav-label ml-auto shrink-0 text-[10px] px-1.5 py-0.5 rounded-full bg-bg-tertiary ${mod.IncompleteReason ? "text-warning-amber" : "text-text-muted"}`,
        title: mod.IncompleteReason ?? (collectedTotal !== exhibitTotal ? `${exhibitTotal.toLocaleString()} shown of ${collectedTotal.toLocaleString()} collected` : null),
      },
      String(exhibitTotal)
    );

    // v2.4 whole-row click (UI.md §4/§5 item 5): this `<a>` IS the row's
    // primary control (`nav-row-link` gives it the row's own padding, so it
    // fills the row up to the chevron) — clicking anywhere on it navigates
    // to the module's Level-2 dashboard, same as before. What's new: when
    // this parent is ALREADY the active view, the hash doesn't change on
    // click, so the router's own hashchange-driven auto-expand
    // (setActiveView, below) never fires — this listener covers exactly
    // that gap by toggling the accordion directly. Away from this parent,
    // default navigation plus setActiveView's force-open already handles
    // "navigate AND expand" without any extra code here. Still a plain `<a>`
    // sibling to `chevronBtn`, not nested inside anything interactive.
    const parentLink = el(
      "a",
      {
        href: `#${parentId}`,
        class: `nav-row-link flex items-center gap-2 flex-1 min-w-0 pl-3 py-2 rounded-lg ${NAV_ROW_TEXT}`,
        dataset: { role: "view-link", view: parentId },
        onClick: () => {
          if (location.hash.replace(/^#/, "") === parentId) toggleSection(chevronBtn, childList);
        },
      },
      [parentLabel, countBadge]
    );

    // No sub-artifacts means nothing to expand, so the chevron stays out of the tab order and out of sight.
    if (subArtifacts.length === 0) {
      chevronBtn.style.visibility = "hidden";
      chevronBtn.tabIndex = -1;
    }
    const parentRow = el("div", { class: "nav-parent-btn w-full flex items-center gap-1 pr-2 rounded-lg transition-colors duration-200 min-w-0" }, [
      parentLink,
      chevronBtn,
    ]);
    parentEntries.push({ row: parentRow, chevronBtn, targetId: parentId });

    subArtifacts.forEach((sub) => {
      const exhibitCount = viewIndex.get(mod.Id).get(sub)?.count ?? 0;
      const collected = collectedCount(rawIndex, viewIndex, mod.Id, sub);
      const childId = `sub-${moduleSlug}-${slug(sub)}`;
      const childLink = el(
        "a",
        {
          href: `#${childId}`,
          class: `nav-child-link flex items-center gap-2 pl-8 pr-3 py-1.5 rounded-lg transition-colors duration-200 min-w-0 ${NAV_CHILD_TEXT}`,
          dataset: { role: "view-link", view: childId, parent: parentId },
        },
        [
          el("span", { class: "nav-label truncate flex-1 min-w-0" }, sub),
          el(
            "span",
            {
              class: "nav-label text-[10px] text-text-muted shrink-0",
              title: collected !== exhibitCount ? `${exhibitCount.toLocaleString()} shown of ${collected.toLocaleString()} collected` : null,
            },
            String(exhibitCount)
          ),
        ]
      );
      childLinks.push(childLink);
      childList.appendChild(childLink);
    });

    modulesTree.appendChild(el("div", { class: "px-0" }, [parentRow, childList]));
  });

  // --- Critical Hits (Gateway #16): a top-level nav entry, right ahead of
  // Filter Search — always-on/automatic/severity-scoped, vs. Filter Search's
  // opt-in/ad-hoc/all-severity search. Plain flat link, same treatment. ---
  const criticalHitsLink = el(
    "a",
    {
      href: "#critical-hits",
      class: `nav-flat-link flex items-center gap-2 mx-2 px-3 py-2 rounded-lg transition-colors duration-200 shrink-0 ${NAV_ROW_TEXT}`,
      dataset: { role: "view-link", view: "critical-hits" },
    },
    [el("span", { class: "nav-label" }, "Critical Hits")]
  );
  nav.appendChild(criticalHitsLink);

  // --- Malware Detection: a top-level nav entry beside Critical Hits. Same kind of view — it
  // selects across modules rather than owning facts of its own. ---
  const malwareLink = el(
    "a",
    {
      href: "#malware-detection",
      class: `nav-flat-link flex items-center gap-2 mx-2 px-3 py-2 rounded-lg transition-colors duration-200 shrink-0 ${NAV_ROW_TEXT}`,
      dataset: { role: "view-link", view: "malware-detection" },
    },
    [el("span", { class: "nav-label" }, "Malware Detection")]
  );
  nav.appendChild(malwareLink);

  // --- Filter Search (Gateway #13): a top-level nav entry — the cross-module
  // "filter every collected fact by term" view, distinct from each sub-table's
  // own local search box. Plain flat link, same treatment as Scan Integrity. ---
  const filterSearchLink = el(
    "a",
    {
      href: "#filter-search",
      class: `nav-flat-link flex items-center gap-2 mx-2 px-3 py-2 rounded-lg transition-colors duration-200 shrink-0 ${NAV_ROW_TEXT}`,
      dataset: { role: "view-link", view: "filter-search" },
    },
    [el("span", { class: "nav-label" }, "Filter Search")]
  );
  nav.appendChild(filterSearchLink);

  // --- Scan Integrity: a normal nav entry directly after Modules, in the
  // scrollable nav's own flow — no longer floated/pinned to the bottom. ---
  const integrityLink = el(
    "a",
    {
      href: "#scan-integrity",
      class: `nav-flat-link flex items-center gap-2 mx-2 px-3 py-2 rounded-lg transition-colors duration-200 shrink-0 ${NAV_ROW_TEXT}`,
      dataset: { role: "view-link", view: "scan-integrity" },
    },
    [el("span", { class: "nav-label" }, "Scan Integrity")]
  );
  nav.appendChild(integrityLink);

  container.appendChild(nav);
  makeSidebarResizable(container); // drag/keyboard resize handle on the sidebar's right edge

  /** Called by the router on every view change (main.js) — syncs the
   * active-link/active-parent styling and auto-expands the accordion group
   * that owns the newly active view, whether that's a child sub-module OR
   * the parent's own Level-2 dashboard, and expands the outer Modules tree
   * whenever any module (or the Modules overview itself) is active. Active
   * !== hovering (§5): this only ever applies the cyan accent classes,
   * never .hover-glow.
   *
   * v2.4 (item 2 fix): every view-link gets AT MOST one active treatment.
   * The old code toggled `.nav-integrity-active` onto any non-child link
   * whose `view` matched — which included a parent-module's OWN `<a>`, so
   * an active parent got that class on the link AND `.nav-parent-active` on
   * the row wrapping it: two nested highlight boxes with two left accent
   * bars. `data-parent-module` now marks parent-module links so they're
   * explicitly excluded here — an active parent's ONLY highlight is
   * `.nav-parent-active` on its row (styled identically to
   * `.nav-child-active`/`.nav-integrity-active`, see style.css), same as
   * every other selected row gets exactly one wash. */
  parentEntries.forEach(({ row }) => row.querySelector('[data-role="view-link"]')?.setAttribute("data-parent-module", "true"));

  function setActiveView(activeId) {
    container.querySelectorAll('[data-role="view-link"]').forEach((a) => {
      const isActive = a.dataset.view === activeId;
      a.classList.toggle("nav-child-active", isActive && !!a.dataset.parent);
      a.classList.toggle("nav-integrity-active", isActive && !a.dataset.parent && !a.dataset.parentModule);
    });
    let modulesTreeOwnsActive = activeId === "modules-overview";
    parentEntries.forEach(({ row, chevronBtn, targetId }) => {
      const ownsChild = childLinks.some((c) => c.dataset.parent === targetId && c.dataset.view === activeId);
      const owns = ownsChild || targetId === activeId;
      row.classList.toggle("nav-parent-active", owns);
      if (owns) {
        toggleSection(chevronBtn, document.getElementById(`${targetId}-children`), true);
        modulesTreeOwnsActive = true;
      }
    });
    if (modulesTreeOwnsActive) toggleSection(modulesChevron, modulesTree, true, true);
  }

  return { setActiveView };
}
