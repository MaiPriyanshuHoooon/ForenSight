import { el, slug } from "./dom.js";

const SENSITIVE_KEY_PATTERN = /password|passphrase|secret|key\b/i;

function classificationBadge(classification) {
  // Fact.cs has no per-anomaly severity field yet (docs/report-data-contract.md
  // "known schema gap"): SystemContextMetric maps to the locked Low/informational
  // slate token (that IS what slate means per UI.md §1), ThreatAnomaly falls back
  // to the locked High/rose token as a conservative default until an analyzer
  // starts emitting a real severity tier to branch on.
  const isAnomaly = classification === "ThreatAnomaly";
  return el(
    "span",
    { class: `text-[10px] font-medium uppercase tracking-[0.5px] px-2 py-0.5 rounded-full ${isAnomaly ? "severity-high" : "severity-low"}` },
    isAnomaly ? "Anomaly" : "Context"
  );
}

function sensitiveBadge() {
  return el(
    "span",
    { class: "severity-medium text-[10px] font-medium uppercase tracking-[0.5px] px-2 py-0.5 rounded-full inline-flex items-center gap-1" },
    "🔒 Sensitive"
  );
}

function fieldCell(key, value) {
  if (value == null || value === "") return el("td", { class: "px-3 py-1.5 text-text-muted" }, "—");
  if (!SENSITIVE_KEY_PATTERN.test(key)) {
    return el("td", { class: "px-3 py-1.5 mono text-[12px] text-text-secondary break-all" }, value);
  }
  // Cleartext credential (Wi-Fi passwords etc. pulled from Keychain/netsh) —
  // masked by default, explicit reveal control, per-row toggle only.
  const revealed = el("span", { class: "hidden mono" }, value);
  const masked = el("span", {}, "•".repeat(8));
  const toggle = el(
    "button",
    {
      type: "button",
      class: "ml-2 text-[10px] text-accent-cyan hover:text-glow-blue-light underline underline-offset-2",
      onClick: (e) => {
        const btn = e.currentTarget;
        const showing = !revealed.classList.contains("hidden");
        revealed.classList.toggle("hidden", showing);
        masked.classList.toggle("hidden", !showing);
        btn.textContent = showing ? "Reveal" : "Hide";
      },
    },
    "Reveal"
  );
  return el("td", { class: "px-3 py-1.5 text-[12px] text-warning-amber" }, [masked, revealed, toggle]);
}

function buildSubArtifactTable(moduleId, subArtifact, facts) {
  const anchorId = `sub-${slug(moduleId)}-${slug(subArtifact)}`;
  const columns = [];
  const seen = new Set();
  for (const fact of facts) {
    for (const key of Object.keys(fact.Fields ?? {})) {
      if (!seen.has(key)) {
        seen.add(key);
        columns.push(key);
      }
    }
  }
  const hasSensitive = columns.some((c) => SENSITIVE_KEY_PATTERN.test(c));

  const thead = el("thead", {}, [
    el(
      "tr",
      { class: "text-left border-b border-border-rest" },
      columns.map((c) => el("th", { class: "px-3 py-2 text-[11px] uppercase tracking-[0.5px] text-text-muted font-medium" }, c))
    ),
  ]);

  const tbody = el(
    "tbody",
    {},
    facts.map((fact) => {
      const searchText = [subArtifact, ...columns.filter((c) => !SENSITIVE_KEY_PATTERN.test(c)).map((c) => fact.Fields?.[c] ?? "")]
        .join(" ")
        .toLowerCase();
      return el(
        "tr",
        { class: "border-b border-border-rest/60 hover:bg-bg-tertiary/30 fact-row", dataset: { search: searchText, module: moduleId } },
        columns.map((c) => fieldCell(c, fact.Fields?.[c]))
      );
    })
  );

  return el("div", { id: anchorId, class: "fact-subgroup scroll-mt-6", dataset: { module: moduleId } }, [
    el("div", { class: "flex items-center gap-2 mb-2" }, [
      el("h3", { class: "text-[13px] font-medium text-text-primary" }, subArtifact),
      classificationBadge(facts[0]?.Classification),
      hasSensitive ? sensitiveBadge() : null,
      el("span", { class: "text-[11px] text-text-muted ml-auto" }, `${facts.length} fact(s)`),
    ]),
    el("div", { class: "overflow-x-auto rounded-lg border border-border-rest" }, [el("table", { class: "w-full text-[12px]" }, [thead, tbody])]),
  ]);
}

/** Facts explorer — filterable/searchable table grouped by module → sub-artifact
 * (Planning.md §12.2). Every value rendered here comes from `fieldCell`/`el`,
 * which only ever set `textContent` — no `innerHTML` path exists for
 * fact-derived data anywhere in this module. */
export function renderFactsExplorer(container, { modules, factsByModule }) {
  const searchInput = el("input", {
    type: "search",
    name: "fact-search",
    autocomplete: "off",
    placeholder: "Search facts (app names, SSIDs, paths, users…)",
    "aria-label": "Search facts",
    class:
      "hover-glow flex-1 min-w-[220px] bg-bg-tertiary/40 border border-border-rest rounded-lg px-3 py-2 text-[13px] text-text-primary placeholder:text-text-muted",
  });
  const moduleSelect = el(
    "select",
    {
      name: "module-filter",
      "aria-label": "Filter by module",
      class: "hover-glow bg-bg-tertiary/40 border border-border-rest rounded-lg px-3 py-2 text-[13px] text-text-primary",
    },
    [
      el("option", { value: "" }, "All modules"),
      ...modules.map((m) => el("option", { value: m.Id }, m.DisplayName)),
    ]
  );

  const resultSummary = el("p", { class: "sr-only", "aria-live": "polite" }, "");

  const toolbar = el("div", { class: "flex flex-wrap gap-3 mb-4 no-print" }, [searchInput, moduleSelect, resultSummary]);

  const groupsWrap = el("div", { class: "space-y-8" });
  modules.forEach((mod) => {
    const subArtifacts = factsByModule.get(mod.Id);
    if (!subArtifacts || subArtifacts.size === 0) return;
    const section = el("section", { id: `module-${slug(mod.Id)}`, class: "scroll-mt-6 space-y-5", dataset: { moduleSection: mod.Id } }, [
      el("h2", { class: "text-[16px] font-semibold text-text-primary flex items-center gap-2" }, [
        el("span", { class: "w-1.5 h-1.5 rounded-full bg-accent-cyan" }),
        mod.DisplayName,
      ]),
      ...[...subArtifacts.entries()].map(([sub, facts]) => buildSubArtifactTable(mod.Id, sub, facts)),
    ]);
    groupsWrap.appendChild(section);
  });

  function applyFilters() {
    const q = searchInput.value.trim().toLowerCase();
    const moduleFilter = moduleSelect.value;
    let totalVisible = 0;
    groupsWrap.querySelectorAll(".fact-subgroup").forEach((group) => {
      const groupModule = group.dataset.module;
      const moduleOk = !moduleFilter || moduleFilter === groupModule;
      let anyRowVisible = false;
      group.querySelectorAll(".fact-row").forEach((row) => {
        const matches = moduleOk && (!q || row.dataset.search.includes(q));
        row.classList.toggle("hidden", !matches);
        if (matches) {
          anyRowVisible = true;
          totalVisible += 1;
        }
      });
      group.classList.toggle("hidden", !anyRowVisible);
    });
    groupsWrap.querySelectorAll("[data-module-section]").forEach((section) => {
      const anyVisible = [...section.querySelectorAll(".fact-subgroup")].some((g) => !g.classList.contains("hidden"));
      section.classList.toggle("hidden", !anyVisible);
    });
    resultSummary.textContent = q || moduleFilter ? `${totalVisible} fact(s) match.` : "";
  }

  searchInput.addEventListener("input", applyFilters);
  moduleSelect.addEventListener("change", applyFilters);

  container.appendChild(toolbar);
  container.appendChild(groupsWrap);
}
