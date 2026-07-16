import { el, slug } from "./dom.js";

/** UI.md §4 v2.2 — sidebar below the top app bar: Dashboard (first) → parent
 * modules as collapsible accordions with sub-artifact children → Scan
 * Integrity (last). Purely data-driven off the resolved module list — no
 * hardcoded module names. Each nav target is a plain `<a href="#id">` so
 * browser back/forward and #hash deep links work for free; the router
 * (router.js) owns actually showing/hiding views and calls back into
 * `setActiveView` here to keep nav styling in sync.
 *
 * v2.2: clicking a parent module now NAVIGATES to that module's own
 * dashboard view (Level 2), not just toggles the accordion — the expand/
 * collapse chevron is a separate, independently keyboard-operable control
 * (a `<button>` beside the `<a>`, not nested inside it) so the two actions
 * stay distinct. The accordion still auto-expands whenever its parent OR any
 * of its children becomes the active view (setActiveView, below). */
export function renderSidebar(container, { modules, factsByModule }) {
  container.classList.add("flex", "flex-col", "overflow-hidden");

  const nav = el("nav", { class: "flex-1 overflow-y-auto py-3 space-y-1 min-h-0", "aria-label": "Report sections" });

  const dashboardLink = el(
    "a",
    {
      href: "#dashboard",
      class: "nav-flat-link flex items-center gap-2 mx-2 mb-2 px-3 py-2 rounded-lg text-[13px] font-medium text-text-primary transition-colors duration-200",
      dataset: { role: "view-link", view: "dashboard" },
    },
    [el("span", { class: "nav-label" }, "Dashboard")]
  );
  nav.appendChild(dashboardLink);

  if (modules.length > 0) {
    nav.appendChild(el("div", { class: "sidebar-section-label px-4 pt-1 pb-1 text-[10px] uppercase tracking-[0.5px] text-text-muted" }, "Modules"));
  }

  const parentEntries = [];
  const childLinks = [];

  function toggleParent(chevronBtn, forceOpen) {
    const childList = document.getElementById(`${chevronBtn.dataset.target}-children`);
    if (!childList) return;
    const collapsedNow = childList.style.maxHeight === "0px" || childList.style.maxHeight === "";
    const nextOpen = forceOpen !== undefined ? forceOpen : collapsedNow;
    childList.style.maxHeight = nextOpen ? `${childList.scrollHeight}px` : "0px";
    chevronBtn.classList.toggle("rotate-90", nextOpen);
    chevronBtn.setAttribute("aria-expanded", String(nextOpen));
  }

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
        onClick: (e) => toggleParent(e.currentTarget),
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

    nav.appendChild(el("div", { class: "px-2" }, [parentRow, childList]));
  });

  // Icon-only rail collapse (UI.md §4 v2.1 — NEVER a text "Collapse" button).
  const collapseBtn = el(
    "button",
    {
      class: "hover-glow no-print flex items-center justify-center mx-2 mt-2 mb-1 py-2 rounded-lg text-text-muted shrink-0",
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

  const integrityLink = el(
    "a",
    {
      href: "#scan-integrity",
      class: "nav-flat-link flex items-center gap-2 mx-2 mb-3 mt-1 px-3 py-2 rounded-lg text-[13px] font-medium text-text-primary transition-colors duration-200 shrink-0",
      dataset: { role: "view-link", view: "scan-integrity" },
    },
    [el("span", { class: "nav-label" }, "Scan Integrity")]
  );

  container.appendChild(collapseBtn);
  container.appendChild(nav);
  container.appendChild(integrityLink);

  /** Called by the router on every view change (main.js) — syncs the
   * active-link/active-parent styling and auto-expands the accordion group
   * that owns the newly active view, whether that's a child sub-module OR
   * the parent's own Level-2 dashboard (v2.2). Active !== hovering (§5):
   * this only ever applies the cyan accent classes, never .hover-glow. */
  function setActiveView(activeId) {
    container.querySelectorAll('[data-role="view-link"]').forEach((a) => {
      const isActive = a.dataset.view === activeId;
      a.classList.toggle("nav-child-active", isActive && !!a.dataset.parent);
      a.classList.toggle("nav-integrity-active", isActive && !a.dataset.parent);
    });
    parentEntries.forEach(({ row, chevronBtn, targetId }) => {
      const ownsChild = childLinks.some((c) => c.dataset.parent === targetId && c.dataset.view === activeId);
      const owns = ownsChild || targetId === activeId;
      row.classList.toggle("nav-parent-active", owns);
      if (owns) toggleParent(chevronBtn, true);
    });
  }

  return { setActiveView };
}
