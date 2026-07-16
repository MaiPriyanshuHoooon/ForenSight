import { el } from "./dom.js";
import { chartCard } from "./kebab.js";
import { statTile } from "./widgets.js";
import { SENSITIVE_KEY_PATTERN, pickComponentStripField } from "./data.js";
import { renderFactsBar, renderCategoryDonut, renderCategoryTreemap } from "./charts.js";
import { categoricalColorMap } from "./theme.js";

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
    return el("td", { class: "px-3 py-1.5 mono text-[13px] text-text-secondary break-all" }, value);
  }
  // Cleartext credential (Wi-Fi passwords etc. pulled from Keychain/netsh) —
  // masked by default, explicit reveal control, per-row toggle only.
  const revealed = el("span", { class: "hidden mono" }, value);
  const masked = el("span", {}, "•".repeat(8));
  const toggle = el(
    "button",
    {
      type: "button",
      class: "ml-2 text-[11px] text-accent-cyan hover:text-glow-blue-light underline underline-offset-2",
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
  return el("td", { class: "px-3 py-1.5 text-[13px] text-warning-amber" }, [masked, revealed, toggle]);
}

/** UI.md §4 v2.2 Level 3 — sub-module views open with a component strip (2-4
 * stat tiles and/or one mini-chart specific to THIS sub-artifact's data)
 * before the full table, never a bare table dump. The mini-chart's field is
 * picked generically (data.js's pickComponentStripField) rather than
 * hardcoded per sub-artifact name, so this same function produces a
 * connection-state donut for network connections, a per-user breakdown for
 * logged-on users, a top-obtained_from bar for installed apps, etc. — driven
 * entirely by whatever low-cardinality field the real facts happen to have. */
function componentStrip(container, facts) {
  const anomalyCount = facts.filter((f) => f.Classification === "ThreatAnomaly").length;
  const picked = pickComponentStripField(facts);

  const tiles = [
    statTile("Total facts", facts.length),
    statTile("Anomalies flagged", anomalyCount, anomalyCount > 0 ? "text-high-rose" : "text-success-emerald"),
  ];
  if (picked) {
    const fieldLabel = picked.field.replace(/_/g, " ");
    tiles.push(statTile(fieldLabel, `${picked.counts.length} distinct`));
    tiles.push(statTile(`Top ${fieldLabel}`, picked.counts[0][0], "text-accent-cyan"));
  }
  container.appendChild(el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-3 mb-4" }, tiles));

  if (!picked) return;
  const fieldLabel = picked.field.replace(/_/g, " ");
  // UI.md §8 v2.3: every chart gets the ⋮ switcher, and the component-strip
  // pairing is doughnut (default) ↔ bar ↔ treemap regardless of category
  // count (v2.2 only offered a single fixed structure here, so small/large
  // fields never even showed a kebab button — chartCard hides it below 2
  // structures). `colorMap` keeps a category's color identical across all
  // three structures (§8 v2.3 categorical color rule).
  const colorMap = categoricalColorMap(picked.counts.map(([label]) => label));
  const chart = chartCard({
    title: `${fieldLabel} breakdown`,
    heightPx: Math.min(280, Math.max(200, picked.counts.length * 26)),
    structures: [
      { id: "donut", label: "Donut" },
      { id: "bar", label: "Bar" },
      { id: "treemap", label: "Treemap" },
    ],
    render: (id, canvas) => {
      if (id === "bar") return renderFactsBar(canvas, picked.counts, colorMap);
      if (id === "treemap") return renderCategoryTreemap(canvas, picked.counts, colorMap);
      return renderCategoryDonut(canvas, picked.counts, colorMap);
    },
  });
  container.appendChild(el("div", { class: "mb-4" }, [chart.el]));
  chart.mount();
}

/** One sub-module's data — table + count strip (UI.md §4 v2.1: the content
 * pane renders exactly one sub-module's data at a time, never every
 * sub-module stacked on one scroll). Every value rendered here comes from
 * `fieldCell`/`el`, which only ever set `textContent` — no `innerHTML` path
 * exists for fact-derived data anywhere in this module. Sensitive columns
 * (password/passphrase/secret/key) are excluded from the search index below,
 * matching the masking rule — search must not be a way to exfiltrate a
 * masked value. */
export function renderSubModuleView(container, { moduleName, subArtifact, facts }) {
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

  container.appendChild(
    el("div", { class: "mb-1 flex items-center gap-2 text-[13px] text-text-secondary" }, [
      el("span", { class: "w-1.5 h-1.5 rounded-full bg-accent-cyan" }),
      moduleName,
    ])
  );
  container.appendChild(
    el("div", { class: "flex flex-wrap items-center gap-2 mb-4" }, [
      el("h1", { class: "text-[24px] font-semibold text-text-primary" }, subArtifact),
      classificationBadge(facts[0]?.Classification),
      hasSensitive ? sensitiveBadge() : null,
      el("span", { class: "text-[13px] text-text-muted ml-auto" }, `${facts.length} fact(s)`),
    ])
  );

  if (facts.length === 0) {
    container.appendChild(el("p", { class: "text-[13px] text-text-muted" }, "No facts collected for this sub-artifact."));
    return;
  }

  componentStrip(container, facts);

  const searchInput = el("input", {
    type: "search",
    name: "fact-search",
    autocomplete: "off",
    placeholder: "Search this table…",
    "aria-label": `Search ${subArtifact} facts`,
    class:
      "hover-glow no-print w-full sm:w-80 bg-bg-tertiary/40 border border-border-rest rounded-lg px-3 py-2 text-[13px] text-text-primary placeholder:text-text-muted mb-3",
  });
  const resultSummary = el("p", { class: "sr-only", "aria-live": "polite" }, "");
  container.appendChild(el("div", { class: "flex items-center gap-3" }, [searchInput, resultSummary]));

  const thead = el("thead", {}, [
    el(
      "tr",
      { class: "text-left border-b border-border-rest" },
      columns.map((c) => el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, c))
    ),
  ]);

  const rows = facts.map((fact) => {
    const searchText = [subArtifact, ...columns.filter((c) => !SENSITIVE_KEY_PATTERN.test(c)).map((c) => fact.Fields?.[c] ?? "")].join(" ").toLowerCase();
    return el("tr", { class: "border-b border-border-rest/60 hover:bg-bg-tertiary/30 fact-row", dataset: { search: searchText } }, columns.map((c) => fieldCell(c, fact.Fields?.[c])));
  });
  const tbody = el("tbody", {}, rows);

  container.appendChild(
    el("div", { class: "overflow-x-auto rounded-lg border border-border-rest" }, [el("table", { class: "w-full text-[14px]" }, [thead, tbody])])
  );

  searchInput.addEventListener("input", () => {
    const q = searchInput.value.trim().toLowerCase();
    let visible = 0;
    rows.forEach((row) => {
      const matches = !q || row.dataset.search.includes(q);
      row.classList.toggle("hidden", !matches);
      if (matches) visible += 1;
    });
    resultSummary.textContent = q ? `${visible} of ${facts.length} fact(s) match.` : "";
  });
}
