import { el, slug } from "./dom.js";

/** UI.md §4 — left vertical nav, parent module → child sub-artifact,
 * collapsible accordion groups, active parent stays visually distinct even
 * collapsed, active child gets the cyan left-border + tint treatment.
 * Purely data-driven off the resolved module list — no hardcoded module
 * names, so a future Windows/Linux collector just shows up here. */
export function renderSidebar(container, { modules, factsByModule }) {
  const nav = el("nav", { class: "flex-1 overflow-y-auto py-3 space-y-1", "aria-label": "Report sections" });

  modules.forEach((mod, i) => {
    const subArtifacts = [...(factsByModule.get(mod.Id)?.keys() ?? [])];
    const moduleSlug = slug(mod.Id);
    const parentId = `module-${moduleSlug}`;
    const isFirst = i === 0;

    const chevron = el("span", { class: "nav-chevron text-text-muted transition-transform duration-200 " + (isFirst ? "rotate-90" : ""), "aria-hidden": "true" }, "›");
    const parentLabel = el("span", { class: "nav-label truncate min-w-0" }, mod.DisplayName);
    const countBadge = el(
      "span",
      { class: "nav-label ml-auto shrink-0 text-[10px] px-1.5 py-0.5 rounded-full bg-bg-tertiary text-text-muted" },
      String(subArtifacts.reduce((n, s) => n + (factsByModule.get(mod.Id).get(s)?.length ?? 0), 0))
    );

    const parentBtn = el(
      "button",
      {
        class:
          "w-full flex items-center gap-2 px-3 py-2 rounded-lg text-[13px] font-medium text-text-primary transition-colors duration-200 min-w-0 " +
          (isFirst ? "nav-parent-active" : ""),
        dataset: { role: "parent-toggle", target: parentId },
        type: "button",
        "aria-expanded": isFirst ? "true" : "false",
        "aria-controls": `${parentId}-children`,
      },
      [chevron, parentLabel, countBadge]
    );

    const childList = el("div", {
      class: "child-list overflow-hidden transition-[max-height] duration-300 ease-out",
      id: `${parentId}-children`,
      style: isFirst ? "" : "max-height:0;",
    });

    subArtifacts.forEach((sub, j) => {
      const facts = factsByModule.get(mod.Id).get(sub);
      const childId = `sub-${moduleSlug}-${slug(sub)}`;
      const childBtn = el(
        "a",
        {
          href: `#${childId}`,
          class:
            "nav-label flex items-center gap-2 pl-8 pr-3 py-1.5 text-[12px] rounded-lg text-text-secondary hover:text-text-primary transition-colors duration-200 min-w-0 " +
            (isFirst && j === 0 ? "nav-child-active" : ""),
          dataset: { role: "child-link", child: childId },
        },
        [
          el("span", { class: "truncate flex-1 min-w-0" }, sub),
          el("span", { class: "text-[10px] text-text-muted shrink-0" }, String(facts.length)),
        ]
      );
      childList.appendChild(childBtn);
    });

    const group = el("div", { class: "px-2" }, [parentBtn, childList]);
    nav.appendChild(group);
  });

  // Accordion toggle
  nav.addEventListener("click", (event) => {
    const toggle = event.target.closest('[data-role="parent-toggle"]');
    if (!toggle) return;
    const targetId = toggle.dataset.target;
    const childList = document.getElementById(`${targetId}-children`);
    if (!childList) return;
    const collapsed = childList.style.maxHeight === "0px" || childList.style.maxHeight === "";
    childList.style.maxHeight = collapsed ? childList.scrollHeight + "px" : "0px";
    const chevron = toggle.querySelector(".nav-chevron");
    chevron?.classList.toggle("rotate-90", collapsed);
    toggle.setAttribute("aria-expanded", String(collapsed));
  });

  // Active-child highlight on click (visited link tracking, not scroll-spy —
  // keeps this simple and dependency-free).
  nav.addEventListener("click", (event) => {
    const link = event.target.closest('[data-role="child-link"]');
    if (!link) return;
    nav.querySelectorAll('[data-role="child-link"]').forEach((n) => n.classList.remove("nav-child-active"));
    link.classList.add("nav-child-active");
  });

  container.appendChild(nav);

  // Icon-only rail collapse (UI.md §4). No icon set is vendored for this
  // report — collapsing hides text labels and shows just the count chip,
  // which is enough wayfinding at rail width without pulling in an SVG
  // sprite/icon font for a handful of glyphs.
  const collapseBtn = el(
    "button",
    {
      class: "hover-glow no-print flex items-center justify-center gap-2 mx-2 mb-2 py-1.5 rounded-lg text-[11px] text-text-muted",
      type: "button",
      onClick: () => {
        const root = document.getElementById("sidebar");
        const main = document.getElementById("main");
        root.classList.toggle("w-64");
        root.classList.toggle("w-14");
        main?.classList.toggle("ml-64");
        main?.classList.toggle("ml-14");
        root.querySelectorAll(".nav-label").forEach((n) => n.classList.toggle("hidden"));
      },
    },
    "≡ Collapse"
  );
  container.insertBefore(collapseBtn, nav);
}
