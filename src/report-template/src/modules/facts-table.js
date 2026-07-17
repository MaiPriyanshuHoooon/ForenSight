import { el } from "./dom.js";
import { chartCard } from "./kebab.js";
import { statTile, widgetCard } from "./widgets.js";
import { SENSITIVE_KEY_PATTERN, collectColumns, pickFilterFields, pickTimestampField } from "./data.js";
import { renderFactsBar, renderCategoryDonut, renderCategoryTreemap } from "./charts.js";
import { categoricalColorMap, categoricalColorFor } from "./theme.js";
import { makeColumnsResizable, estimateColumnWidth } from "./resizable-table.js";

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

/** Shared mask/reveal control for a cleartext credential value (Wi-Fi
 * passwords etc. pulled from Keychain/netsh) — used by both the truncated
 * table cell and the full-length row-detail area (UI.md §4 v2.4 item 8) so
 * the masking behavior can't drift between the two. `stopPropagation` on the
 * toggle keeps it from also triggering the row's click-to-expand. */
function sensitiveValueNode(value) {
  const revealed = el("span", { class: "hidden mono break-all" }, value);
  const masked = el("span", {}, "•".repeat(8));
  const toggle = el(
    "button",
    {
      type: "button",
      class: "ml-2 text-[11px] text-accent-cyan hover:text-glow-blue-light underline underline-offset-2",
      onClick: (e) => {
        e.stopPropagation();
        const btn = e.currentTarget;
        const showing = !revealed.classList.contains("hidden");
        revealed.classList.toggle("hidden", showing);
        masked.classList.toggle("hidden", !showing);
        btn.textContent = showing ? "Reveal" : "Hide";
      },
    },
    "Reveal"
  );
  return el("span", { class: "inline-flex items-center text-warning-amber" }, [masked, revealed, toggle]);
}

/** One truncated table cell (UI.md §4 v2.4 items 8-9): a data value renders
 * as ONE line, ellipsis-truncated — `truncate` (Tailwind's nowrap + hidden
 * overflow + ellipsis) never breaks mid-word, and relies on the table's
 * `table-layout: fixed` + explicit `<col>` widths (resizable-table.js) to
 * actually have a width to truncate against. The underlying value is never
 * altered — this is a display concern only; CSV/JSON export read `Fields`
 * directly, untouched. */
// `overflow`/`text-overflow: ellipsis`/`white-space: nowrap` applied
// directly to a `<td>` does NOT reliably clip against its `table-layout:
// fixed` column width when the content is one long unbreakable token (a URL
// has no spaces, so the whole value is a single "word") — verified against
// real Chromium: the column silently blows out to the content's width
// regardless of the col's specified width or `min-width: 0` on the td
// itself. Wrapping the truncated content in a nested block-level element
// (a plain `<div>`, block by default) makes the same three properties clip
// correctly, so every truncating cell goes through this instead of setting
// `truncate` straight on the `<td>`.
function truncatedCell(children) {
  return el("div", { class: "truncate" }, children);
}

function fieldCell(key, value) {
  if (value == null || value === "") return el("td", { class: "px-3 py-1.5 text-text-muted" }, [truncatedCell("—")]);
  if (!SENSITIVE_KEY_PATTERN.test(key)) {
    return el("td", { class: "px-3 py-1.5 mono text-[13px] text-text-secondary" }, [truncatedCell(value)]);
  }
  return el("td", { class: "px-3 py-1.5 text-[13px]" }, [truncatedCell([sensitiveValueNode(value)])]);
}

/** The click-to-expand detail row (UI.md §4 v2.4 item 8): every field, full
 * length, wrapped normally and selectable — the un-truncated counterpart to
 * `fieldCell`. Hidden by default; toggled by the data row's own click
 * handler in `renderSubModuleView`. */
function detailRow(fact, columns) {
  const rows = columns.map((col) => {
    const value = fact.Fields?.[col];
    let valueNode;
    if (value == null || value === "") valueNode = el("span", { class: "text-text-muted" }, "—");
    else if (SENSITIVE_KEY_PATTERN.test(col)) valueNode = sensitiveValueNode(value);
    else valueNode = el("span", { class: "mono text-text-secondary break-all whitespace-pre-wrap" }, value);
    return el("div", { class: "grid grid-cols-[160px_1fr] gap-3 py-1.5 border-b border-border-rest/40 last:border-0" }, [
      el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted pt-0.5 truncate" }, col),
      el("div", { class: "text-[13px]" }, [valueNode]),
    ]);
  });
  return el("tr", { class: "fact-detail-row hidden border-b border-border-rest/60" }, [
    el("td", { class: "px-4 py-3", colspan: String(columns.length) }, [el("div", { class: "space-y-0.5" }, rows)]),
  ]);
}

/** A categorical field's clickable chip set, built once and rendered
 * wherever it needs to appear (UI.md §4 v2.4 item 7a: "clicking a chip from
 * item 6 should apply the same filter" — the component strip's value chips
 * ARE a filter control, not just decoration, so both that strip and the
 * dedicated filter bar render chips from this SAME shared state and stay in
 * sync). `includeAll` adds a reset chip — the strip's own copy skips it
 * (nothing to reset from inside an at-a-glance summary), the filter bar's
 * copy always has one. */
function categoricalFilter(fieldLabel, countsDesc, colorMap) {
  const state = { value: null };
  const buttons = [];
  let onChange = () => {};

  function sync() {
    for (const { btn, value } of buttons) btn.setAttribute("aria-pressed", String(state.value === value));
  }
  function select(value) {
    state.value = value;
    sync();
    onChange();
  }

  function render({ includeAll }) {
    const chips = [];
    if (includeAll) {
      const allBtn = el("button", { type: "button", class: "filter-chip", "aria-pressed": String(state.value === null), onClick: () => select(null) }, "All");
      buttons.push({ btn: allBtn, value: null });
      chips.push(allBtn);
    }
    countsDesc.forEach(([label, count], i) => {
      const color = colorMap?.get(label) ?? categoricalColorFor(i);
      const btn = el(
        "button",
        {
          type: "button",
          class: "filter-chip inline-flex items-center gap-1.5",
          "aria-pressed": String(state.value === label),
          onClick: () => select(state.value === label ? null : label),
        },
        [el("span", { class: "w-2 h-2 rounded-full shrink-0", style: `background:${color}` }), el("span", {}, label), el("span", { class: "mono text-text-muted" }, count.toLocaleString())]
      );
      buttons.push({ btn, value: label });
      chips.push(btn);
    });
    return el("div", { class: "flex flex-wrap items-center gap-2" }, chips);
  }

  return {
    state,
    fieldLabel,
    render,
    reset: () => select(null),
    onChange(fn) {
      onChange = fn;
    },
  };
}

/** Wraps a control's chip row with its field-name label — the filter bar's
 * rows need this (it has no per-row card header to supply it); the
 * component strip's copy of the same chips doesn't (its widgetCard already
 * has one, as the card's own UPPERCASE title). */
function labeledFilterRow(control, opts) {
  return el("div", { class: "flex flex-wrap items-center gap-2" }, [
    el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted mr-1" }, control.fieldLabel),
    control.render(opts),
  ]);
}

/** UI.md §4 v2.2 Level 3 — sub-module views open with a component strip (2-4
 * stat tiles and/or one mini-chart specific to THIS sub-artifact's data)
 * before the full table, never a bare table dump. The mini-chart's field is
 * picked generically (data.js's qualifyingCategoricalFields, via
 * pickFilterFields) rather than hardcoded per sub-artifact name, so this
 * same function produces a connection-state donut for network connections,
 * a per-user breakdown for logged-on users, a top-obtained_from bar for
 * installed apps, etc. — driven entirely by whatever low-cardinality field
 * the real facts happen to have.
 *
 * v2.4 item 6: the old "N distinct" count tile + single "Top X" tile are
 * replaced by the actual value names and counts — data-driven, not
 * hardcoded to any field. The chips ARE `primaryControl`'s filter chips
 * (item 7a), just rendered without the "All" reset chip.
 *
 * v2.5 (item 6, packing grid): the old fixed `grid-cols-2 lg:grid-cols-4`
 * forced the chips card to `col-span-4` (always full-width, mostly empty)
 * and put the mini-chart in its own separate full-width block below —
 * OpenCTI's own strip packs cards by actual content width instead. `flex
 * flex-wrap` reproduces that generically for any sub-artifact: the two stat
 * tiles get a fixed-ish basis so several sit on one row, the chips card and
 * chart card get a wide flexible basis so they either share a row with
 * whatever fits or wrap to their own full-width row when the row is already
 * full — no per-sub-artifact layout logic, same code path for every module. */
function componentStrip(container, facts, primaryControl, primaryPick) {
  const anomalyCount = facts.filter((f) => f.Classification === "ThreatAnomaly").length;

  // v2.5.1: back to the flex default `stretch` (not `items-start`) — user
  // review found the short stat tiles left a visible hole under them next to
  // the taller chart/chips cards. Every card here is already `flex flex-col`
  // with its own background/border, so stretching the flex item just makes
  // that background fill the full row height — no per-card height math.
  const strip = el("div", { class: "flex flex-wrap gap-3 mb-4 items-stretch" });

  const tileClass = "flex-1 basis-[150px] min-w-[150px] max-w-[220px]";
  const wideClass = "flex-[2] basis-[300px] min-w-[280px]";

  const totalTile = statTile("Total facts", facts.length);
  totalTile.classList.add(...tileClass.split(" "));
  const anomalyTile = statTile("Anomalies flagged", anomalyCount, anomalyCount > 0 ? "text-high-rose" : "text-success-emerald");
  anomalyTile.classList.add(...tileClass.split(" "));
  strip.append(totalTile, anomalyTile);

  if (primaryControl) {
    const chipsCard = widgetCard(primaryControl.fieldLabel, primaryControl.render({ includeAll: false }));
    chipsCard.classList.add(...wideClass.split(" "));
    strip.appendChild(chipsCard);
  }

  container.appendChild(strip);

  if (!primaryPick) return;
  const picked = primaryPick;
  const fieldLabel = primaryControl.fieldLabel;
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
  chart.el.classList.add(...wideClass.split(" "));
  strip.appendChild(chart.el);
  chart.mount();
}

/** Above-the-table filter bar (UI.md §4 v2.4 item 7, NEW): categorical chips
 * for the strip's field (sharing state with componentStrip's chips, item
 * 7a), a second categorical field when the facts cheaply have one (7b), and
 * a native date-range pair on the primary timestamp column when the view
 * has one (7c) — all client-side, generic, resets whenever the view is
 * navigated away from (see the MutationObserver in renderSubModuleView). */
function filterBar(container, { primaryControl, secondaryControl, timestampField }) {
  if (!primaryControl && !secondaryControl && !timestampField) return { dateFromInput: null, dateToInput: null };

  const rows = [];
  if (primaryControl) rows.push(labeledFilterRow(primaryControl, { includeAll: true }));
  if (secondaryControl) rows.push(labeledFilterRow(secondaryControl, { includeAll: true }));

  let dateFromInput = null;
  let dateToInput = null;
  if (timestampField) {
    dateFromInput = el("input", { type: "date", "aria-label": "Filter from date", class: "hover-glow no-print bg-bg-tertiary/40 border border-border-rest rounded-lg px-2 py-1 text-[12px] text-text-primary" });
    dateToInput = el("input", { type: "date", "aria-label": "Filter to date", class: "hover-glow no-print bg-bg-tertiary/40 border border-border-rest rounded-lg px-2 py-1 text-[12px] text-text-primary" });
    rows.push(
      el("div", { class: "flex flex-wrap items-center gap-2" }, [
        el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted mr-1" }, timestampField.replace(/_/g, " ")),
        el("span", { class: "text-[12px] text-text-muted" }, "From"),
        dateFromInput,
        el("span", { class: "text-[12px] text-text-muted" }, "To"),
        dateToInput,
      ])
    );
  }

  container.appendChild(el("div", { class: "glass-card no-print p-3 mb-3 space-y-2" }, rows));
  return { dateFromInput, dateToInput };
}

/** One sub-module's data — component strip + filter bar + table (UI.md §4
 * v2.1: the content pane renders exactly one sub-module's data at a time,
 * never every sub-module stacked on one scroll). Every value rendered here
 * comes from `fieldCell`/`detailRow`/`el`, which only ever set `textContent`
 * — no `innerHTML` path exists for fact-derived data anywhere in this
 * module. Sensitive columns (password/passphrase/secret/key) are excluded
 * from the search index below, matching the masking rule — search must not
 * be a way to exfiltrate a masked value. */
export function renderSubModuleView(container, { moduleName, subArtifact, facts }) {
  const columns = collectColumns(facts);
  const hasSensitive = columns.some((c) => SENSITIVE_KEY_PATTERN.test(c));

  // v2.5: order inverted — the sub-artifact title leads (and is enlarged
  // past the standard 24px page-title size, since this is the thing the
  // user actually navigated to), the parent module name drops to a small
  // line underneath it instead of sitting above as the more prominent line.
  container.appendChild(
    el("div", { class: "flex flex-wrap items-center gap-2 mb-1" }, [
      el("h1", { class: "text-[30px] font-semibold text-text-primary" }, subArtifact),
      classificationBadge(facts[0]?.Classification),
      hasSensitive ? sensitiveBadge() : null,
      el("span", { class: "text-[13px] text-text-muted ml-auto" }, `${facts.length} fact(s)`),
    ])
  );
  container.appendChild(
    el("div", { class: "mb-4 flex items-center gap-2 text-[12px] text-text-muted" }, [
      el("span", { class: "w-1.5 h-1.5 rounded-full bg-accent-cyan" }),
      moduleName,
    ])
  );

  if (facts.length === 0) {
    container.appendChild(el("p", { class: "text-[13px] text-text-muted" }, "No facts collected for this sub-artifact."));
    return;
  }

  // Shared, data-driven field picks (UI.md §4 v2.4 items 6-7): up to two
  // qualifying categorical fields and, separately, the primary timestamp
  // column if the sub-artifact has one. Built once so the component strip
  // and the filter bar reference the exact same fields/state.
  const [primaryPick, secondaryPick] = pickFilterFields(facts);
  const timestampField = pickTimestampField(facts);

  const primaryControl = primaryPick ? categoricalFilter(primaryPick.field.replace(/_/g, " "), primaryPick.counts, categoricalColorMap(primaryPick.counts.map(([l]) => l))) : null;
  const secondaryControl = secondaryPick ? categoricalFilter(secondaryPick.field.replace(/_/g, " "), secondaryPick.counts, categoricalColorMap(secondaryPick.counts.map(([l]) => l))) : null;

  componentStrip(container, facts, primaryControl, primaryPick);

  const { dateFromInput, dateToInput } = filterBar(container, { primaryControl, secondaryControl, timestampField });

  const searchInput = el("input", {
    type: "search",
    name: "fact-search",
    autocomplete: "off",
    placeholder: "Search this table…",
    "aria-label": `Search ${subArtifact} facts`,
    class:
      "hover-glow no-print w-full sm:w-80 bg-bg-tertiary/40 border border-border-rest rounded-lg px-3 py-2 text-[13px] text-text-primary placeholder:text-text-muted mb-3",
  });
  const resultSummary = el("p", { class: "text-[12px] text-text-muted", "aria-live": "polite" }, `Showing ${facts.length} of ${facts.length} fact(s).`);
  container.appendChild(el("div", { class: "flex flex-wrap items-center gap-3" }, [searchInput, resultSummary]));

  const colWidths = columns.map((c) => estimateColumnWidth(c, facts));
  const colgroup = el(
    "colgroup",
    {},
    colWidths.map((w) => el("col", { style: `width:${w}px` }))
  );
  const theadRow = el(
    "tr",
    { class: "text-left border-b border-border-rest" },
    columns.map((c) => el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, [truncatedCell(c)]))
  );
  const thead = el("thead", {}, [theadRow]);

  const rowEntries = facts.map((fact) => {
    const searchText = [subArtifact, ...columns.filter((c) => !SENSITIVE_KEY_PATTERN.test(c)).map((c) => fact.Fields?.[c] ?? "")].join(" ").toLowerCase();
    const row = el("tr", { class: "border-b border-border-rest/60 hover:bg-bg-tertiary/30 fact-row", dataset: { search: searchText } }, columns.map((c) => fieldCell(c, fact.Fields?.[c])));
    const detail = detailRow(fact, columns);
    // UI.md §4 v2.4 item 8 — click anywhere on the row to see every field
    // full-length. Skipped while the user has an active text selection so
    // copying a truncated value's underlying text doesn't also toggle the
    // row shut on mouse-up.
    row.addEventListener("click", () => {
      if (window.getSelection().toString()) return;
      detail.classList.toggle("hidden");
    });
    return { row, detail, fact };
  });
  const tbody = el("tbody", {}, rowEntries.flatMap(({ row, detail }) => [row, detail]));

  // `table-layout: fixed` only actually governs column sizing in Chromium
  // when the <table> itself has an explicit width — an "auto"-width fixed
  // table still lets one long unbroken cell value (a URL) blow a column out
  // (see resizable-table.js's header comment). The sum of the colgroup's own
  // widths is exactly the width this table should have anyway.
  const table = el("table", { class: "text-[14px]", style: `table-layout:fixed;width:${colWidths.reduce((a, b) => a + b, 0)}px` }, [colgroup, thead, tbody]);
  container.appendChild(el("div", { class: "overflow-x-auto rounded-lg border border-border-rest" }, [table]));
  makeColumnsResizable(table, theadRow, [...colgroup.children]);

  function applyFilters() {
    const q = searchInput.value.trim().toLowerCase();
    const dFrom = dateFromInput?.value ? new Date(`${dateFromInput.value}T00:00:00`) : null;
    const dTo = dateToInput?.value ? new Date(`${dateToInput.value}T23:59:59.999`) : null;
    let visible = 0;
    for (const { row, detail, fact } of rowEntries) {
      let matches = !q || row.dataset.search.includes(q);
      if (matches && primaryControl?.state.value != null) matches = fact.Fields?.[primaryPick.field] === primaryControl.state.value;
      if (matches && secondaryControl?.state.value != null) matches = fact.Fields?.[secondaryPick.field] === secondaryControl.state.value;
      if (matches && timestampField && (dFrom || dTo)) {
        const t = new Date(fact.Fields?.[timestampField]);
        if (Number.isNaN(t.getTime())) matches = false;
        else {
          if (dFrom && t < dFrom) matches = false;
          if (dTo && t > dTo) matches = false;
        }
      }
      row.classList.toggle("hidden", !matches);
      if (!matches) detail.classList.add("hidden");
      if (matches) visible += 1;
    }
    resultSummary.textContent = `Showing ${visible} of ${facts.length} fact(s).`;
  }

  searchInput.addEventListener("input", applyFilters);
  dateFromInput?.addEventListener("change", applyFilters);
  dateToInput?.addEventListener("change", applyFilters);
  primaryControl?.onChange(applyFilters);
  secondaryControl?.onChange(applyFilters);

  // UI.md §4 v2.4 item 7 — filters reset on view change. Views are built
  // once and toggled visible/hidden (never rebuilt per navigation), so
  // "reset" is wired to the moment THIS view is navigated away from (its
  // section's aria-hidden flips to "true", set by router.js) rather than to
  // a re-render that doesn't happen — the next time the user arrives here,
  // it's already back to a clean slate.
  new MutationObserver(() => {
    if (container.getAttribute("aria-hidden") === "true") {
      searchInput.value = "";
      if (dateFromInput) dateFromInput.value = "";
      if (dateToInput) dateToInput.value = "";
      primaryControl?.reset();
      secondaryControl?.reset();
      for (const { detail } of rowEntries) detail.classList.add("hidden");
      applyFilters();
    }
  }).observe(container, { attributes: true, attributeFilter: ["aria-hidden"] });
}
