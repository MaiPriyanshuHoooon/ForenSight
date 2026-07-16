import { el, slug } from "./dom.js";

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
 * the active view (setActiveView, below). */
export function renderSidebar(container, { modules, factsByModule }) {
  container.classList.add("flex", "flex-col", "overflow-hidden");

  const nav = el("nav", { class: "flex-1 overflow-y-auto py-3 space-y-1 min-h-0", "aria-label": "Report sections" });

  // Generic expand/collapse for both the per-module accordions and the
  // top-level Modules tree — measures real content height so the
  // max-height transition (style.css's .child-list) animates smoothly.
  function toggleSection(chevronBtn, target, forceOpen) {
    const collapsedNow = target.style.maxHeight === "0px";
    const nextOpen = forceOpen !== undefined ? forceOpen : collapsedNow;
    target.style.maxHeight = nextOpen ? `${target.scrollHeight}px` : "0px";
    chevronBtn.classList.toggle("rotate-90", nextOpen);
    chevronBtn.setAttribute("aria-expanded", String(nextOpen));
  }

  // --- Dashboard row: link + the sidebar's one collapse-icon button -------
  const dashboardLink = el(
    "a",
    {
      href: "#dashboard",
      class: "nav-flat-link flex items-center gap-2 flex-1 min-w-0 px-3 py-2 rounded-lg text-[13px] font-medium text-text-primary transition-colors duration-200",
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
  const dashboardRow = el("div", { class: "nav-dashboard-row flex items-center gap-1 mx-2 mb-2" }, [dashboardLink, collapseBtn]);
  nav.appendChild(dashboardRow);

  // --- Modules: a real nav entry (label navigates to the overview view; its
  // own chevron expands/collapses the parent-module -> sub-artifact tree) --
  const modulesChevron = el(
    "button",
    {
      type: "button",
      class: "nav-chevron-btn rotate-90 shrink-0 flex items-center justify-center w-5 text-text-muted hover:text-text-primary transition-transform duration-200",
      "aria-label": "Toggle modules tree",
      "aria-expanded": "true",
      "aria-controls": "modules-tree",
      onClick: (e) => toggleSection(e.currentTarget, modulesTree),
    },
    "›"
  );
  const modulesLink = el(
    "a",
    {
      href: "#modules-overview",
      class: "nav-label flex items-center gap-2 flex-1 min-w-0 text-[13px] font-medium text-text-primary",
      dataset: { role: "view-link", view: "modules-overview" },
    },
    [el("span", { class: "nav-label truncate min-w-0" }, "Modules")]
  );
  const modulesRow = el("div", { class: "nav-parent-btn w-full flex items-center gap-1 px-3 py-2 rounded-lg transition-colors duration-200 min-w-0" }, [
    modulesChevron,
    modulesLink,
  ]);
  // Default expanded (no inline max-height): mirrors v2.2's always-visible
  // module list so there's something under "Modules" to see before any
  // view forces an auto-expand. Uses the same chevron/tree mechanics as the
  // per-module accordions below for consistency, not a separate widget.
  const modulesTree = el("div", { id: "modules-tree", class: "child-list overflow-hidden transition-[max-height] duration-300 ease-out" });
  nav.appendChild(el("div", { class: "px-2" }, [modulesRow, modulesTree]));

  const parentEntries = [];
  const childLinks = [];

  modules.forEach((mod) => {
    const subArtifacts = [...(factsByModule.get(mod.Id)?.keys() ?? [])];
    if (subArtifacts.length === 0) return;
    const moduleSlug = slug(mod.Id);
    const parentId = `module-${moduleSlug}`;

    const chevronBtn = el(
      "button",
      {
        type: "button",
        class: "nav-chevron-btn shrink-0 flex items-center justify-center w-5 text-text-muted hover:text-text-primary transition-transform duration-200",
        dataset: { target: parentId },
        "aria-label": `Toggle ${mod.DisplayName} sub-artifacts`,
        "aria-expanded": "false",
        "aria-controls": `${parentId}-children`,
        onClick: (e) => toggleSection(e.currentTarget, document.getElementById(`${parentId}-children`)),
      },
      "›"
    );

    const parentLabel = el("span", { class: "nav-label truncate min-w-0" }, mod.DisplayName);
    const countBadge = el(
      "span",
      { class: "nav-label ml-auto shrink-0 text-[10px] px-1.5 py-0.5 rounded-full bg-bg-tertiary text-text-muted" },
      String(subArtifacts.reduce((n, s) => n + (factsByModule.get(mod.Id).get(s)?.length ?? 0), 0))
    );

    // Navigates to the module's Level-2 dashboard view (main.js/dashboard.js
    // renderModuleDashboard). Separate element from the chevron, so a click
    // here never fights with the toggle-only control above.
    const parentLink = el(
      "a",
      {
        href: `#${parentId}`,
        class: "nav-label flex items-center gap-2 flex-1 min-w-0 text-[13px] font-medium text-text-primary",
        dataset: { role: "view-link", view: parentId },
      },
      [parentLabel, countBadge]
    );

    const parentRow = el("div", { class: "nav-parent-btn w-full flex items-center gap-1 px-3 py-2 rounded-lg transition-colors duration-200 min-w-0" }, [
      chevronBtn,
      parentLink,
    ]);
    parentEntries.push({ row: parentRow, chevronBtn, targetId: parentId });

    const childList = el("div", {
      class: "child-list overflow-hidden transition-[max-height] duration-300 ease-out",
      id: `${parentId}-children`,
      style: "max-height:0;",
    });

    subArtifacts.forEach((sub) => {
      const facts = factsByModule.get(mod.Id).get(sub);
      const childId = `sub-${moduleSlug}-${slug(sub)}`;
      const childLink = el(
        "a",
        {
          href: `#${childId}`,
          class: "nav-child-link nav-label flex items-center gap-2 pl-8 pr-3 py-1.5 text-[12px] rounded-lg text-text-secondary hover:text-text-primary transition-colors duration-200 min-w-0",
          dataset: { role: "view-link", view: childId, parent: parentId },
        },
        [el("span", { class: "truncate flex-1 min-w-0" }, sub), el("span", { class: "text-[10px] text-text-muted shrink-0" }, String(facts.length))]
      );
      childLinks.push(childLink);
      childList.appendChild(childLink);
    });

    modulesTree.appendChild(el("div", { class: "px-0" }, [parentRow, childList]));
  });

  // --- Scan Integrity: a normal nav entry directly after Modules, in the
  // scrollable nav's own flow — no longer floated/pinned to the bottom. ---
  const integrityLink = el(
    "a",
    {
      href: "#scan-integrity",
      class: "nav-flat-link flex items-center gap-2 mx-2 mt-2 px-3 py-2 rounded-lg text-[13px] font-medium text-text-primary transition-colors duration-200 shrink-0",
      dataset: { role: "view-link", view: "scan-integrity" },
    },
    [el("span", { class: "nav-label" }, "Scan Integrity")]
  );
  nav.appendChild(integrityLink);

  container.appendChild(nav);

  /** Called by the router on every view change (main.js) — syncs the
   * active-link/active-parent styling and auto-expands the accordion group
   * that owns the newly active view, whether that's a child sub-module OR
   * the parent's own Level-2 dashboard, and expands the outer Modules tree
   * whenever any module (or the Modules overview itself) is active. Active
   * !== hovering (§5): this only ever applies the cyan accent classes,
   * never .hover-glow. */
  function setActiveView(activeId) {
    container.querySelectorAll('[data-role="view-link"]').forEach((a) => {
      const isActive = a.dataset.view === activeId;
      a.classList.toggle("nav-child-active", isActive && !!a.dataset.parent);
      a.classList.toggle("nav-integrity-active", isActive && !a.dataset.parent);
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
    if (modulesTreeOwnsActive) toggleSection(modulesChevron, modulesTree, true);
  }

  return { setActiveView };
}
