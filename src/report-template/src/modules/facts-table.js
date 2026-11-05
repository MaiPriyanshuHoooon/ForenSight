import { el, fmtInstant, instantSearchSpellings, isUtcDisplayZone, isInstant, isZoneTimeDisplay, setZoneTimeDisplay, onDisplayTimezoneChange, highlight, displayZoneName, fmtN } from "./dom.js";
import { chartCard } from "./kebab.js";
import { statTile } from "./widgets.js";
import { collectColumns, pickFilterFields, pickTimestampField, pickValueOf, pickLabel, fallbackChartPick } from "./data.js";
import { renderFactsBar, renderCategoryDonut, renderCategoryTreemap } from "./charts.js";
import { categoricalColorMap, categoricalColorFor, themedStyle, severityBadge, highestSeverityTier } from "./theme.js";
import { makeColumnsResizable, estimateColumnWidth } from "./resizable-table.js";
import { structuredContentView, CONTENT_VIEWER_FIELDS } from "./content-viewer.js";
import { fieldLabelFor, fieldValueFor } from "./field-labels.js";
import { onViewLifecycle, isViewVisible } from "./view-lifecycle.js";
import { subArtifactBrief } from "./sub-artifact-brief.js";
import { inferColumn, newColumnState, isActive, rowPasses, sortRows } from "./column-filters.js";
import { columnFilterButton } from "./column-filter-ui.js";
import { createAltSet } from "./alt-views/registry.js";
import { HIT_SUBS } from "./alt-views/hits-in-context.js";

// Temporal clustering (docs/PLAN-SYSTEM-NOISE-FILTERING.md §4, step 6). A quiet hour is where one
// sitting at the machine ends and the next begins, so that is where the table gets a visible break.
// Purely presentational: it hides nothing, drops nothing and reorders nothing.
const CLUSTER_GAP_MS = 60 * 60 * 1000;
// A break is only worth drawing if it separates SESSIONS. Applied on gap alone it separated single
// rows: Installed Applications drew "— days gap in last modified" between almost every consecutive
// pair, so the table read as a stack of one-row clusters with more rules than data. A cluster has to
// be at least this many rows on BOTH sides for its boundary to earn a marker.
const MIN_CLUSTER_ROWS = 5;

/** A "nothing here for this long" marker between two clusters.
 *
 * It NAMES THE COLUMN it measured, and that is not cosmetic. It used to read "no recorded activity
 * for 431 days" — on a VM barely a month old, because the column it had silently landed on for the
 * File Activity Timeline was si_created_utc, and the gap it found was between the date Microsoft
 * built the Windows image and the date of the first cumulative update. Nothing about that is
 * "activity", and a break that claims to measure activity while measuring file creation is a false
 * statement in an evidence document. It says which timestamp it read, so the reader can judge it. */
function clusterBreakRow(gapMs, colSpan, timeField) {
  const hours = gapMs / 3600000;
  const gap = hours >= 48 ? `${Math.round(hours / 24)} days`
    : hours >= 1.5 ? `${Math.round(hours)} hours`
    : `${Math.round(gapMs / 60000)} minutes`;
  const what = timeField ? fieldLabelFor(timeField, true).toLowerCase() : "timestamp";
  const cell = el("td", { class: "px-3 py-1 text-[11px] uppercase tracking-[0.5px] text-text-muted", colspan: String(colSpan) },
    [el("span", { class: "inline-flex items-center gap-2" }, [
      el("span", { class: "inline-block h-px w-6 bg-border-rest" }),
      `${gap} gap in ${what}`,
    ])]);
  return el("tr", { class: "cluster-break bg-bg-tertiary/20 border-b border-border-rest/60" }, [cell]);
}

/** Extraction formats in the order an examiner wants to meet them, most-likely-to-matter first.
 *
 * A content sweep returns thousands of rows in whatever order the walk produced them, and the ones
 * that answer "what is on this machine" are the pictures (an ID card, a screenshot of a chat, a
 * photographed document) and the ordinary office documents. Config fragments, mail parts and
 * spreadsheet exports are still all there, just not in front. `text` is the format label for .txt.
 * Anything unlisted sorts after these, keeping its own relative order. */
const FORMAT_PRIORITY = ["image", "pdf", "docx", "text", "pptx"];
const ORPHAN_PATH_PREFIX = "Path unknown (";
const FORMAT_RANK = new Map(FORMAT_PRIORITY.map((f, i) => [f, i]));

/** A fact's place in FORMAT_PRIORITY, or one past the end when its format is not listed (or absent —
 * every module except content extraction, whose rows then all tie and keep their existing order). */
export function formatRank(fact) {
  const format = fact?.Fields?.format;
  return FORMAT_RANK.get(String(format ?? "").toLowerCase()) ?? FORMAT_PRIORITY.length;
}

/** Tie-break for rows with no timestamp at all, by the collector's own `sequence` field (oldest = 1,
 * ascending) — descending here so the newest entry renders first, matching every dated table's
 * newest-first rule. Shell history without EXTENDED_HISTORY is the motivating case, but generic: any
 * collector adopting the `sequence` convention gets the same fallback for free. Returns 0 (no
 * opinion) when either side lacks a parseable sequence, so it never overrides a real comparison. */
export function bySequenceDesc(a, b) {
  const as = Number(a.fact.Fields?.sequence);
  const bs = Number(b.fact.Fields?.sequence);
  if (Number.isNaN(as) || Number.isNaN(bs)) return 0;
  return bs - as;
}

/** Orphan rows (path "Path unknown (parent record N)\\name") sort after located rows, grouped by numeric parent record (missing last); 0 between two located rows. */
export function byOrphanGroup(a, b) {
  const orphan = (e) => String(e.fact.Fields?.path ?? "").startsWith(ORPHAN_PATH_PREFIX);
  const ao = orphan(a), bo = orphan(b);
  if (ao !== bo) return ao ? 1 : -1;
  if (!ao) return 0;
  const pr = (e) => { const n = parseInt(e.fact.Fields?.parent_record, 10); return Number.isNaN(n) ? Infinity : n; };
  const ap = pr(a), bp = pr(b);
  return ap === bp ? 0 : ap < bp ? -1 : 1;
}

/** Where the marker rows go, keyed by the index of the row they sit ABOVE.
 *
 * Two rules, and the second is the one that matters. A boundary is a CANDIDATE when consecutive rows
 * dated by the SAME field are more than CLUSTER_GAP_MS apart (two rows read from different columns
 * are not a gap in anything an examiner can name). A candidate is only KEPT when it leaves at least
 * MIN_CLUSTER_ROWS rows on either side of it — otherwise a table whose timestamps are all far apart,
 * like Installed Applications, gets a rule between almost every pair of rows and reads as noise
 * rather than as sessions. Greedy left-to-right, so each kept cluster is genuinely that long. */
export function clusterBreaks(entries) {
  const candidates = [];
  let previous = null;
  entries.forEach((entry, i) => {
    if (previous != null && entry.ts != null && previous.ts - entry.ts >= CLUSTER_GAP_MS
        && previous.field === entry.tsField)
      candidates.push({ index: i, gapMs: previous.ts - entry.ts, field: entry.tsField });
    if (entry.ts != null) previous = { ts: entry.ts, field: entry.tsField };
  });

  const kept = new Map();
  let clusterStart = 0;
  for (const candidate of candidates) {
    if (candidate.index - clusterStart < MIN_CLUSTER_ROWS) continue;
    if (entries.length - candidate.index < MIN_CLUSTER_ROWS) break;
    kept.set(candidate.index, candidate);
    clusterStart = candidate.index;
  }
  return kept;
}

/** Which `*_utc` field speaks for a row, most authoritative first.
 *
 * This list is the point. Recency used to be "the first key ending in _utc, in whatever order the
 * collector happened to emit them" — arbitrary, and on the File Activity Timeline it landed on
 * si_created_utc, so a file created with the OS image in 2024 and modified yesterday sorted as 2024.
 * WHEN something happened is its modification/event time; when it was CREATED is a different
 * question and a much weaker answer to "what was done here". Mirrors the same ordering, and the same
 * reasoning, as NoiseClassifier.TimeFields on the C# side. */
const RECENCY_FIELD_ORDER = [
  "si_modified_utc", "modified_utc", "last_modified_utc", "last_modified", "mtime",
  "time_created_utc", "event_time", "timestamp_utc", "timestamp",
  "last_change_utc", "first_change_utc",
  "last_run_utc", "start_time_utc", "start_utc",
  "visit_time_utc", "last_visit_utc", "visit_utc",
  "deletion_time_utc", "deleted_utc",
  "si_mft_changed_utc", "key_last_write_utc",
  "date_added_utc", "date_created_utc", "created_utc", "si_created_utc",
  "si_accessed_utc", "accessed_utc",
];

// Gateway #19 — the field NoiseClassifier stamps on a fact it classed as OS churn or stale.
const NOISE_CLASS_FIELD = "noise_class";

// Stamped by BrowserArtifactsModule. One table can hold three browsers at once, and a bare URL list
// gives no clue which one the suspect actually lived in — so the machine's default browser sorts to
// the top of the table before the newest-first rule applies within each group.
const DEFAULT_SOURCE_FIELD = "is_default_browser";

/** Every built facts table registers {expand, restore} here so printing can momentarily render all
 * matched rows (UI.md §7 print completeness) and then drop back to the on-screen page. */
const printFlushers = new Set();

/** Renders every matched row in every table — the complete-record print. */
export function expandTablesForPrint() {
  for (const f of printFlushers) f.expand();
}

/** Renders every matched row of just the table(s) inside `container` — the 'print what I am
 * looking at' path, which must not pay for (or build) the other 60-odd views. */
export function expandTableInContainer(container) {
  for (const f of printFlushers) if (container.contains(f.container)) f.expand();
}

/** Returns every table to its current page — call from `afterprint`. */
export function restoreTablesAfterPrint() {
  for (const f of printFlushers) f.restore();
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

/** `terms` is the live search box's text, split into words — the matched runs are marked in the cell
 * so a hit is visible without reading the row. Empty terms costs nothing: `highlight` returns a
 * single text node, the same DOM the cell used to build. */
function fieldCell(key, value, terms = []) {
  if (value == null || value === "") return el("td", { class: "px-3 py-1.5 text-text-muted" }, [truncatedCell("—")]);
  const text = fmtInstant(fieldValueFor(key, value));
  return el("td", { class: "px-3 py-1.5 mono text-[13px] text-text-secondary" },
    [truncatedCell(highlight(text, terms, [], []))]);
}

/** The click-to-expand detail row (UI.md §4 v2.4 item 8): every field, full
 * length, wrapped normally and selectable — the un-truncated counterpart to
 * `fieldCell`. Hidden by default; toggled by the data row's own click
 * handler in `renderSubModuleView`. */
export function factDetailBody(fact, columns, terms = []) {
  // An extracted document body gets a schema-driven view instead of a raw text dump: the entity
  // summary first, then a hex viewer / JSON-XML tree / sanitized plaintext viewer depending on what
  // the file is (content-viewer.js). Every other module's facts fall straight through to the
  // generic grid below, unchanged. The fields the viewer renders itself are dropped from that grid
  // so the same body never appears twice in one expanded row.
  const structured = structuredContentView(fact);
  const gridColumns = structured ? columns.filter((c) => !CONTENT_VIEWER_FIELDS.has(c)) : columns;

  const rows = gridColumns.map((col) => {
    const value = fact.Fields?.[col];
    const valueNode = value == null || value === ""
      ? el("span", { class: "text-text-muted" }, "—")
      : el("span", { class: "mono text-text-secondary break-all whitespace-pre-wrap" },
          highlight(fmtInstant(fieldValueFor(col, value)), terms, [], []));
    // The expanded row is the un-truncated view of the RECORD, so a re-rendered instant always
    // shows the collected UTC string alongside it — the display toggle can never hide the value
    // that is actually in facts.json.
    const rawNode = isInstant(value) ? el("span", { class: "mono text-[11px] text-text-muted ml-2" }, `(collected: ${value})`) : null;
    return el("div", { class: "grid grid-cols-[160px_1fr] gap-3 py-1.5 border-b border-border-rest/40 last:border-0" }, [
      el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted pt-0.5 truncate" }, fieldLabelFor(col, isInstant(value))),
      el("div", { class: "text-[13px]" }, rawNode ? [valueNode, rawNode] : [valueNode]),
    ]);
  });
  return el("div", {}, [structured, el("div", { class: "space-y-0.5" }, rows)]);
}

function detailRow(fact, columns, colspan, terms = []) {
  return el("tr", { class: "fact-detail-row hidden border-b border-border-rest/60" }, [
    el("td", { class: "px-4 py-3", colspan: String(colspan) }, [factDetailBody(fact, columns, terms)]),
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
function categoricalFilter(fieldLabel, countsDesc, colorMap, omitted = 0, allCountsDesc = null) {
  const state = { value: null };
  const buttons = [];
  let onChange = () => {};
  let expanded = false; // guards the lazy build below — the "Show all N" panel is built exactly once

  function sync() {
    for (const { btn, value } of buttons) btn.setAttribute("aria-pressed", String(state.value === value));
  }
  function select(value) {
    state.value = value;
    sync();
    onChange();
  }

  function makeChip(entry, i) {
    const [label, count] = entry;
    const shown = entry.display ?? label;
    const colorOf = () => colorMap?.get(label) ?? categoricalColorFor(i);
    const dot = el("span", { class: "w-2 h-2 rounded-full shrink-0" });
    themedStyle(dot, "background", colorOf);
    const btn = el(
      "button",
      {
        type: "button",
        class: "filter-chip inline-flex items-center gap-1.5",
        "aria-pressed": String(state.value === label),
        // The full value is the chip's tooltip, so a shortened path label never hides which
        // directory the chip actually filters on.
        title: shown === label ? null : label,
        onClick: () => select(state.value === label ? null : label),
      },
      [dot, el("span", {}, shown), el("span", { class: "mono text-text-muted" }, fmtN(count))]
    );
    buttons.push({ btn, value: label });
    return btn;
  }

  function render({ includeAll }) {
    const chips = [];
    if (includeAll) {
      const allBtn = el("button", { type: "button", class: "filter-chip", "aria-pressed": String(state.value === null), onClick: () => select(null) }, "All");
      buttons.push({ btn: allBtn, value: null });
      chips.push(allBtn);
    }
    countsDesc.forEach((entry, i) => chips.push(makeChip(entry, i)));

    // Every entity is reachable, not just the top 15: an expander button reveals the rest in a
    // scrollable, type-to-filter panel — built lazily, on first click, never eagerly (this report
    // is already too heavy to render hundreds/thousands of chips for a view nobody opened).
    if (omitted > 0 && allCountsDesc) {
      const extraContainer = el("div", { class: "hidden w-full max-h-64 overflow-y-auto flex flex-wrap gap-2 p-2 mt-1 border border-border-rest rounded-lg" });
      const searchBox = el("input", {
        type: "search", placeholder: "Type to filter…",
        class: "hidden w-full mb-1 bg-bg-tertiary/40 border border-border-rest rounded-lg px-2 py-1 text-[12px] text-text-primary",
        onInput: (e) => {
          const q = e.target.value.toLowerCase();
          for (const node of extraContainer.children)
            node.classList.toggle("hidden", q !== "" && !node.textContent.toLowerCase().includes(q));
        },
      });
      const expandBtn = el("button", {
        type: "button", class: "filter-chip text-[11px]",
        onClick: () => {
          if (!expanded) {
            expanded = true;
            const frag = document.createDocumentFragment();
            allCountsDesc.slice(countsDesc.length).forEach((entry, i) => frag.appendChild(makeChip(entry, countsDesc.length + i)));
            extraContainer.appendChild(frag);
            searchBox.classList.remove("hidden");
            extraContainer.classList.remove("hidden");
          } else {
            extraContainer.classList.toggle("hidden");
            searchBox.classList.toggle("hidden");
          }
        },
      }, `Show all ${fmtN(allCountsDesc.length)} ›`);
      chips.push(expandBtn);
      chips.push(el("div", { class: "w-full" }, [searchBox, extraContainer]));
    }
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

/** Chosen zone ↔ UTC switch, in every sub-module header. Display only — see dom.js: the
 * collected UTC string stays in `fact.Fields`, in every export, and in facts.json. All toggles
 * drive one shared preference, so the whole report follows the switch flipped in any one view. */
export function timezoneToggle() {
  const buttons = (isUtcDisplayZone() ? [false] : [true, false]).map((zone) => {
    const btn = el("button", { type: "button", class: "filter-chip text-[11px]", onClick: () => setZoneTimeDisplay(zone) }, "");
    return { btn, zone };
  });
  const sync = () => buttons.forEach(({ btn, zone }) => {
    btn.textContent = zone ? displayZoneName() : "UTC";
    btn.setAttribute("aria-pressed", String(isZoneTimeDisplay() === zone));
  });
  sync();
  onDisplayTimezoneChange(sync);
  return el("div", { class: "no-print flex items-center gap-1", role: "group", "aria-label": "Timestamp display timezone" }, buttons.map((b) => b.btn));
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
function componentStrip(container, facts, controls, picks, fallbackPick) {
  const primaryControl = controls[0] ?? null;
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

  // No chips card here. The filter bar directly below renders the SAME chips for the same primary
  // field, sharing the same state, so the strip's copy was the identical control twice on one screen
  // -- and it pushed the chart that actually explains the field onto its own row.
  container.appendChild(strip);

  // One chart per FILTER-BAR field, not just the first. The strip used to chart the primary pick
  // only, so on a view whose interesting cut was the second or third field (a process table's image-
  // path verification, a socket table's connection state) the filter bar offered the cut and nothing
  // visualised it. The strip is flex-wrap, so extra cards wrap to their own row.
  // UI.md §8 v2.3: every chart gets the ⋮ switcher, and the component-strip
  // pairing is doughnut (default) ↔ bar ↔ treemap regardless of category
  // count (v2.2 only offered a single fixed structure here, so small/large
  // fields never even showed a kebab button — chartCard hides it below 2
  // structures). `colorMap` keeps a category's color identical across all
  // three structures (§8 v2.3 categorical color rule).
  // A panel whose data is uniform (every firewall-allowed app carries the same permission) or that
  // holds a single settings record has no field qualifying as a FACET, and so rendered no chart at
  // all. It still has something worth showing — see fallbackChartPick — so the strip falls back to
  // that. Chart only: it gets no filter chips, because a chip matching every row filters nothing.
  const charted = picks.length > 0
    ? picks.map((pick, i) => ({ label: controls[i].fieldLabel, counts: pick.counts }))
    : (fallbackPick ? [fallbackPick] : []);

  charted.forEach((picked) => {
    const fieldLabel = picked.label;
    const colorMap = categoricalColorMap(picked.counts.map(([label]) => label));
    // A doughnut puts every category name in a bottom legend, which wraps and then clips inside a
    // 200px card -- with six matchKind values ("pii:Email", "pii:CreditCard", …) the labels were
    // unreadable. A horizontal bar puts them on the axis, where they always fit and stay legible, so
    // it leads once there are more than a few categories. The ⋮ menu still offers all three.
    const manyCategories = picked.counts.length > 4;
    const structures = manyCategories
      ? [{ id: "bar", label: "Bar" }, { id: "donut", label: "Donut" }, { id: "treemap", label: "Treemap" }]
      : [{ id: "donut", label: "Donut" }, { id: "bar", label: "Bar" }, { id: "treemap", label: "Treemap" }];

    const chart = chartCard({
      title: `${fieldLabel} breakdown`,
      // Room for one bar per category plus the axis, so no label is squeezed out.
      heightPx: Math.min(360, Math.max(200, picked.counts.length * 30 + 40)),
      structures,
      render: (id, canvas) => {
        if (id === "bar") return renderFactsBar(canvas, picked.counts, colorMap);
        if (id === "treemap") return renderCategoryTreemap(canvas, picked.counts, colorMap);
        return renderCategoryDonut(canvas, picked.counts, colorMap);
      },
    });
    chart.el.classList.add(...wideClass.split(" "));
    strip.appendChild(chart.el);
    chart.mount();
  });
}

/** Above-the-table filter bar (UI.md §4 v2.4 item 7): one chip row per
 * qualifying categorical field — the first sharing state with
 * componentStrip's chips (item 7a), the rest whatever else the facts
 * cheaply have (7b) — plus a native date-range pair on the primary
 * timestamp column when the view has one (7c). All client-side, generic,
 * and reset whenever the view is navigated away from (see the
 * lifecycle exit hook in renderSubModuleView). */
function filterBar(container, { controls, timestampField }) {
  if (controls.length === 0 && !timestampField) return { dateFromInput: null, dateToInput: null };

  const rows = controls.map((control) => labeledFilterRow(control, { includeAll: true }));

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
 * module. Product policy (locked): the on-screen report masks NOTHING — the
 * investigator sees every field, cleartext, including extracted document
 * content and PII; only the CSV/JSON exports mask credential-shaped fields
 * (export.js). Search below therefore indexes every column too. */
/** A record shape a sub-artifact mixes with others in one table. Collectors already stamp it (a
 * firewall panel holds a global STATE row and a list of ALLOWED APPS; a cloud panel holds an
 * ACCOUNT row and a FILE CENSUS row), and the result was one table whose columns were populated by
 * roughly half its rows — every state column blank on every app row and vice versa. Splitting on
 * this field gives each shape its own table, its own columns and its own filter bar, without
 * moving anything to a different sub-module. Generic: any collector that stamps `record_type`
 * gets the split, none of them needed changing for it. */
const RECORD_TYPE_FIELD = "record_type";

export function renderSubModuleView(container, { moduleName, subArtifact, facts, truncation = null, moduleId = null, siblings = () => [], allFacts = () => [], whenAll = () => true, truncationOf = () => null }) {
  // v2.5: order inverted — the sub-artifact title leads (and is enlarged
  // past the standard 24px page-title size, since this is the thing the
  // user actually navigated to), the parent module name drops to a small
  // line underneath it instead of sitting above as the more prominent line.
  const recordTypes = [...new Set(facts.map((f) => f.Fields?.[RECORD_TYPE_FIELD]).filter((v) => v != null && v !== ""))];
  const splittable = recordTypes.length > 1 && facts.every((f) => {
    const v = f.Fields?.[RECORD_TYPE_FIELD];
    return v != null && v !== "";
  });
  const detailRef = { fn: null }; // bound by renderFactsPanel once the detail columns are known
  const altSet = splittable ? null : createAltSet({ moduleId, subArtifact, siblings, allFacts, whenAll, truncationOf, truncation, renderDetail: (f) => detailRef.fn(f) });
  if (HIT_SUBS.includes(subArtifact)) container.classList.add("hit-plain"); // search matches stay plain in hit tables and drawers
  const timezoneNote = el("span", {}, "");
  container.appendChild(
    el("div", { class: "flex flex-wrap items-center gap-2 mb-1" }, [
      el("h1", { class: "text-[30px] font-semibold text-text-primary" }, subArtifact),
      severityBadge(highestSeverityTier(facts)),
      el("span", { class: "text-[13px] text-text-muted ml-auto" }, `${facts.length} fact(s)`),
      altSet?.node,
      timezoneToggle(),
    ])
  );
  container.appendChild(
    el("div", { class: "mb-4 flex items-center gap-2 text-[12px] text-text-muted" }, [
      el("span", { class: "w-1.5 h-1.5 rounded-full bg-accent-cyan" }),
      moduleName,
      el("span", { class: "text-text-muted/60" }, "·"),
      timezoneNote,
    ])
  );
  const brief = subArtifactBrief(subArtifact);
  if (brief) container.appendChild(brief);

  if (facts.length === 0) {
    container.appendChild(el("p", { class: "text-[13px] text-text-muted" }, "No facts collected for this sub-artifact."));
    return;
  }

  // Gateway #19 layer 3 — a table the report's volume budget trimmed says so on its own face, with
  // real numbers. Never a quiet omission: an exhibit that shows 5,000 of 200,000 deleted files and
  // does not say which it is, is a misleading exhibit.
  //
  // `Total` is what the sub-artifact put INTO THE RECORD. Classifier-tagged system noise is removed
  // from the whole run before anything counts it, so it is in no total here and is not mentioned —
  // the operator asked for the collected/shown reading and nothing else. That also keeps this number
  // equal to the scan screen's and to facts.json's own line count, and makes the sentence below
  // literally true: everything not shown here IS in facts.json.
  if (truncation && truncation.Total > truncation.Carried) {
    container.appendChild(
      el("div", { class: "glass-card border border-warning-amber/40 p-3 mb-4 text-[13px] text-text-secondary" }, [
        el("strong", { class: "text-warning-amber" },
          `Showing ${fmtN(truncation.Carried)} of ${fmtN(truncation.Total)} facts. `),
        `The remaining ${fmtN((truncation.Total - truncation.Carried))} are in facts.json beside this file, ` +
          "complete and unmodified — this exhibit carries a fixed number of facts per sub-artifact so it stays openable. " +
          "The cap is ABSOLUTE: no table exceeds it, findings included. Facts scored Medium or above, and every " +
          "Critical finding, get FIRST CLAIM on this table's budget — most severe first, newest first within a tier " +
          "— so unflagged facts are only shown once every finding already is, and a table whose findings alone " +
          "exceed the cap is trimmed from its least severe, oldest end.",
      ])
    );
  }


  // One panel, or one panel per record shape. The header, the fact count and the truncation notice
  // stay at the top and describe the sub-artifact as a whole — a reader must not have to add up
  // panels to learn how many facts the sub-artifact holds.

  if (!splittable) {
    renderFactsPanel(container, { subArtifact, facts, timezoneNote, dropColumns: redundantProvenanceIn(facts), altSet, detailRef });
    return;
  }

  for (const recordType of recordTypes) {
    const panelFacts = facts.filter((f) => f.Fields?.[RECORD_TYPE_FIELD] === recordType);
    const panel = el("section", { class: "mb-8" }, [
      el("div", { class: "flex flex-wrap items-baseline gap-2 mb-3" }, [
        el("h2", { class: "text-[19px] font-semibold text-text-primary" }, recordType),
        el("span", { class: "text-[12px] text-text-muted" }, `${fmtN(panelFacts.length)} record(s)`),
      ]),
    ]);
    container.appendChild(panel);
    // Inside a split panel the record-type column holds one value on every row and the panel
    // heading already states it — a column of the same word repeated is spent width.
    renderFactsPanel(panel, { subArtifact: `${subArtifact} — ${recordType}`, facts: panelFacts, timezoneNote, dropColumns: [RECORD_TYPE_FIELD] });
  }
}

/** One table with its own component strip, filter bar, search, pagination and print flusher. Called
 * once for an ordinary sub-artifact, or once per record shape when the sub-artifact mixes them. */
/** Provenance fields an analyzer finding carries to say WHERE it was found. They earn their place in
 * the analyzer's own view, which mixes findings from every module — but in a view already scoped to
 * one source (Document Extraction is, by construction, every hit found inside an extracted document)
 * they repeat the same value on every row and answer a question the view's own name already answered.
 * Dropped only when they are in fact constant here; a view carrying a mix keeps them. */
const PROVENANCE_FIELDS = ["sourceModuleId", "sourceSubArtifact"];

function redundantProvenanceIn(facts) {
  return PROVENANCE_FIELDS.filter((field) => {
    const seen = new Set();
    for (const fact of facts) {
      const value = fact.Fields?.[field];
      if (value == null || value === "") continue;
      seen.add(value);
      if (seen.size > 1) return false;
    }
    return seen.size === 1;
  });
}

function renderFactsPanel(container, { subArtifact, facts, timezoneNote, dropColumns = [], altSet = null, detailRef = null }) {
  // A column every fact leaves empty is a column of dashes — it costs horizontal room the columns
  // with evidence in them need. Dropped from the DISPLAY only: exports read `fact.Fields` directly
  // and facts.json is untouched, so nothing here can hide a value that exists.
  const populatedColumns = collectColumns(facts).filter((c) => !dropColumns.includes(c) && facts.some((f) => {
    const v = f.Fields?.[c];
    return v != null && v !== "";
  }));

  // The noise fields are the classifier's own plumbing — the "show N system-noise facts" checkbox
  // already surfaces the classification, and `noise_reason` is a paragraph that wrecks the row
  // rhythm. Kept in the expanded detail row, where the reason is worth reading.
  //
  // Constant columns go the same way (CLAUDE.md §4C — drop what holds the same value for every
  // row). A column with one value across the whole table discriminates nothing: it costs horizontal
  // room every row and answers no triage question. Measured examples — syslog's `hostname` (one
  // machine per scan, by definition), ext4's `links_count` (always 0, since that IS the test for a
  // deleted inode) and `recoverable`, and every artifact's `source_file` where it read one file.
  // Nothing is hidden: the value is stated once under the table and every constant stays in the
  // expanded detail row.
  // ...but only once there is more than one row to compare. With a single fact EVERY column holds
  // "the same value in every row" by definition, so the rule dropped all of them and the table
  // rendered with no columns at all — a sub-artifact that found exactly one thing showed nothing.
  // Reported by an operator, and the reason a one-row artifact looked broken rather than sparse.
  const constantColumns = facts.length < 2 ? [] : populatedColumns.filter((c) => {
    const seen = new Set();
    for (const fact of facts) {
      const value = fact.Fields?.[c];
      if (value == null || value === "") continue;
      seen.add(value);
      if (seen.size > 1) return false;
    }
    // Constant only when EVERY row carries it. A column present on some rows and blank on others is
    // telling you which rows have it, which is information.
    return seen.size === 1 && facts.every((f) => {
      const v = f.Fields?.[c];
      return v != null && v !== "";
    });
  });

  const columns = populatedColumns.filter(
    (c) => c !== NOISE_CLASS_FIELD && c !== "noise_reason" && !constantColumns.includes(c));
  const detailColumns = populatedColumns;
  // Gateway #19 layer 2 — noise classification is a VIEW filter, on by default, one click to undo.
  const noiseCount = facts.filter((f) => f.Fields?.[NOISE_CLASS_FIELD]).length;

  // Shared, data-driven field picks (UI.md §4 v2.4 items 6-7): up to two
  // qualifying categorical fields and, separately, the primary timestamp
  // column if the sub-artifact has one. Built once so the component strip
  // and the filter bar reference the exact same fields/state.
  // Up to THREE qualifying categorical fields. Two was one short for the document-extraction view,
  // where the three an investigator actually cuts by — which folder it came from, how the text was
  // obtained, and what kind of file it is — all qualify and the third was silently dropped. Generic,
  // not a special case: any view with three cheap categorical fields now offers all three.
  const picks = pickFilterFields(facts);
  const timestampField = pickTimestampField(facts);

  // Recency is resolved per FACT — its own first parseable `*_utc` value, the same rule ReportBudget
  // uses server-side — rather than from one column picked for the whole table. Browser history used
  // to need this (Safari filed visits under `visit_utc`, Chromium under `last_visit_utc`, so a single
  // picked column scored every Safari row undated); the collectors now normalize that to
  // `visit_time_utc`, but any table fed by more than one collector can hit the same mismatch.
  const parseAt = (fields, key) => {
    const value = fields?.[key];
    if (value == null || value === "") return null;
    const t = new Date(value).getTime();
    return Number.isNaN(t) ? null : t;
  };
  // Priority order first; only then fall back to whatever `*_utc` the fact carries, so a field this
  // list has never heard of still dates its row rather than sorting to the end as undated.
  const recencyFieldOf = (fact) => {
    for (const key of RECENCY_FIELD_ORDER)
      if (parseAt(fact.Fields, key) != null) return key;
    for (const key of Object.keys(fact.Fields ?? {}))
      if (/_utc$/i.test(key) && parseAt(fact.Fields, key) != null) return key;
    return null;
  };
  const recencyOf = (fact) => {
    const key = recencyFieldOf(fact);
    return key == null ? null : parseAt(fact.Fields, key);
  };

  const anyDated = facts.some((f) => recencyOf(f) != null);

  const controls = picks.map((pick) => ({
    pick,
    // A derived facet (a path column faceted by its parent directory) reads its value through the
    // pick rather than straight off the field, so the filter and its chip counts agree.
    readValue: pickValueOf(pick),
    // The color map is built off the FULL label set (allCounts, when the field was truncated), not
    // just the top 15 — so a chip revealed later by "Show all N" gets a stable, pre-assigned color
    // instead of categoricalColorFor(i)'s positional fallback colliding with an already-shown chip.
    control: categoricalFilter(
      pickLabel(pick),
      pick.counts,
      categoricalColorMap((pick.allCounts ?? pick.counts).map(([l]) => l)),
      pick.omitted ?? 0,
      pick.allCounts,
    ),
  }));
  componentStrip(container, facts, controls.map((c) => c.control), picks, fallbackChartPick(facts, dropColumns));

  const { dateFromInput, dateToInput } = filterBar(container, {
    controls: controls.map((c) => c.control),
    // Labelled with the picked column when there is a single obvious one, otherwise generically —
    // the filter itself always runs on each fact's own timestamp.
    timestampField: anyDated ? (timestampField ?? "timestamp") : null,
  });

  const searchInput = el("input", {
    type: "search",
    name: "fact-search",
    autocomplete: "off",
    placeholder: "Search this table…",
    "aria-label": `Search ${subArtifact} facts`,
    class:
      "hover-glow no-print w-full sm:w-80 bg-bg-tertiary/40 border border-border-rest rounded-lg px-3 py-2 text-[13px] text-text-primary placeholder:text-text-muted mb-3",
  });
  const resultSummary = el("p", { class: "text-[12px] text-text-muted", "aria-live": "polite", "data-role": "result-summary" }, `Showing ${facts.length} of ${facts.length} fact(s).`);

  // Hidden by default when there is anything to hide, and the label always states the count — so the
  // filter announces itself rather than quietly shrinking the table.
  const noiseToggle =
    noiseCount === 0
      ? null
      : el("label", { class: "no-print flex items-center gap-2 text-[12px] text-text-muted cursor-pointer" }, [
          el("input", { type: "checkbox", name: "show-noise", class: "accent-accent-cyan" }),
          `Show ${fmtN(noiseCount)} system-noise fact(s) hidden by default`,
        ]);
  const noiseCheckbox = noiseToggle?.querySelector("input") ?? null;

  const resetColumnFilters = () => {
    colSort = null;
    for (const { state, ui } of colFilters.values()) { Object.assign(state, newColumnState()); ui.reset(); }
  };
  const colClear = el("button", { type: "button", class: "filter-chip no-print hidden" }, "Clear column filters");
  colClear.addEventListener("click", () => { resetColumnFilters(); applyFilters(); });
  container.appendChild(
    el("div", { class: "flex flex-wrap items-center gap-3" }, [searchInput, resultSummary, noiseToggle, colClear])
  );

  const colWidths = columns.map((c) => estimateColumnWidth(c, facts));
  const colgroup = el(
    "colgroup",
    {},
    colWidths.map((w) => el("col", { style: `width:${w}px` }))
  );
  // Per-column header filters (kind inferred from the values) and the one active column sort, if any.
  const colFilters = new Map();
  let colSort = null;
  const activeColFilters = () => new Map([...colFilters].filter(([, f]) => isActive(f.kind, f.state)).map(([c, f]) => [c, f]));
  const theadRow = el(
    "tr",
    { class: "text-left border-b border-border-rest" },
    columns.map((c) => {
      const label = fieldLabelFor(c, facts.some((f) => isInstant(f.Fields?.[c])));
      const disp = (v) => fieldValueFor(c, v);
      const inferred = inferColumn(facts.map((f) => f.Fields?.[c]), disp);
      let btn = null;
      if (inferred) {
        const state = newColumnState();
        const ui = columnFilterButton({
          label, kind: inferred.kind, choices: inferred.choices, state,
          onChange: () => applyFilters(),
          getSort: () => (colSort?.col === c ? colSort.dir : null),
          setSort: (dir) => { colSort = dir ? { col: c, kind: inferred.kind, dir } : (colSort?.col === c ? null : colSort); applyFilters(); },
        });
        colFilters.set(c, { kind: inferred.kind, state, ui, disp });
        btn = ui.btn;
      }
      return el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, [el("div", { class: "flex items-center gap-1" }, [truncatedCell(label), btn])]);
    })
  );
  const thead = el("thead", {}, [theadRow]);

  // Row entries are lightweight DESCRIPTORS (fact + precomputed search text) — no DOM, no
  // listeners. The DOM for a row is built only when that row is actually on the visible page.
  //
  // This used to build every row up front and hide the off-page ones with `.page-hidden`. On a
  // sub-artifact carrying 10,000 facts that meant ~20,000 <tr> (row + detail row), tens of
  // thousands of <td>, and one click listener PER FACT, all constructed synchronously the first
  // time the view was opened — so clicking a big module in the sidebar stalled before it painted.
  // Paging was only ever a visibility pass, so it capped what you could SEE, never what was built.
  // Long free-text field values (text_content chief among them — measured 22.4 MB across 5,000 rows,
  // avg 4.4 KB/row) are excluded from the eager join below and matched lazily instead, only when the
  // search box is non-empty (see applyFilters) — a table that just opened never pays to concatenate
  // them. `longFields` remembers which columns were skipped for THIS row (length varies row to row).
  const LONG_FIELD_CHAR_THRESHOLD = 500;
  const rowEntries = facts.map((fact) => {
    const longFields = [];
    const searchText = [subArtifact, ...detailColumns.flatMap((c) => {
      const v = fact.Fields?.[c] ?? "";
      if (typeof v === "string" && v.length > LONG_FIELD_CHAR_THRESHOLD) {
        longFields.push(c);
        return [];
      }
      // Instants are indexed in BOTH spellings so a date typed in local time still finds a row
      // currently displayed in UTC, and vice versa — the display toggle never hides a row from search.
      return instantSearchSpellings(v);
    })].join(" ").toLowerCase();
    return { fact, ts: recencyOf(fact), tsField: recencyFieldOf(fact), searchText, longFields };
  });

  // v2.7 — a triage exhibit is read from the most recent activity backwards, so every table that
  // has a primary timestamp column opens newest-first, and where the facts name a default source
  // (the machine's default browser) that source's rows lead. Display order only: facts.json keeps
  // the collector's own emission order. Rows with no parseable timestamp keep their relative order
  // and sort to the end — "undated" must never read as "oldest".
  //
  // Extraction `format` breaks the tie under recency, so it decides the order of a table whose rows
  // carry no event timestamp at all — which is exactly the content-extraction tables, where the
  // order was otherwise the walk order, and the walk order is not information. Pictures and the
  // ordinary office documents come first. A dated table is unaffected: its rows never tie here.
  const defaultSource = facts.find((f) => f.Fields?.[DEFAULT_SOURCE_FIELD] === "yes")?.Fields?.browser ?? null;
  const anyFormat = facts.some((f) => f.Fields?.format != null && f.Fields.format !== "");
  // No *_utc field anywhere on this table, but a collector-stamped emission order to fall back on
  // (shell history without EXTENDED_HISTORY timestamps) — see bySequenceDesc.
  const anySequence = facts.some((f) => f.Fields?.sequence != null && f.Fields.sequence !== "" && !Number.isNaN(Number(f.Fields.sequence)));
  const anyOrphan = facts.some((f) => String(f.Fields?.path ?? "").startsWith(ORPHAN_PATH_PREFIX));
  if (anyDated || defaultSource || anyFormat || anySequence || anyOrphan) {
    const pinned = (fact) => (fact.Fields?.[DEFAULT_SOURCE_FIELD] === "yes" ? 0 : 1);
    // Explicit, because `(b.ts ?? -Infinity) - (a.ts ?? -Infinity)` is NaN when BOTH rows are
    // undated — a comparator that returns NaN has no defined result and would make the format tie-
    // break below unreachable in exactly the tables it exists for.
    const byRecency = (a, b) =>
      a.ts === b.ts ? 0 : a.ts == null ? 1 : b.ts == null ? -1 : b.ts - a.ts;
    rowEntries.sort((a, b) =>
      (defaultSource ? pinned(a.fact) - pinned(b.fact) : 0) ||
      (anyOrphan ? byOrphanGroup(a, b) : 0) ||
      byRecency(a, b) ||
      (anySequence ? bySequenceDesc(a, b) : 0) ||
      (anyFormat ? formatRank(a.fact) - formatRank(b.fact) : 0));
  }

  // The words currently typed in this table's search box, lowercased — set by applyFilters before it
  // re-renders, read by every cell built afterwards.
  let searchTerms = [];

  function buildRowNodes({ fact, searchText }) {
    const row = el("tr", { class: "border-b border-border-rest/60 hover:bg-bg-tertiary/30 fact-row", dataset: { search: searchText } }, columns.map((c) => fieldCell(c, fact.Fields?.[c], searchTerms)));
    const detail = detailRow(fact, detailColumns, columns.length, searchTerms);
    // UI.md §4 v2.4 item 8 — click anywhere on the row to see every field
    // full-length. Skipped while the user has an active text selection so
    // copying a truncated value's underlying text doesn't also toggle the
    // row shut on mouse-up.
    row.addEventListener("click", () => {
      if (window.getSelection().toString()) return;
      detail.classList.toggle("hidden");
    });
    return [row, detail];
  }

  const tbody = el("tbody", {}, []);

  /** Replaces the tbody with freshly-built DOM for exactly these entries, in one fragment so the
   * table reflows once rather than per row.
   *
   * Temporal clustering (docs/PLAN-SYSTEM-NOISE-FILTERING.md §4, step 6) is applied here and ONLY
   * here: it is a browsing aid, not a filter. Nothing is hidden, no row is reordered, and facts.json
   * is untouched — a marker row is drawn where consecutive rows are separated by more than
   * CLUSTER_GAP_MS, so a wall of timestamps reads as the handful of activity sessions it actually is.
   * The table is sorted newest-first, so the gap runs from the row above to the row below. */
  function renderRows(entries) {
    const breaks = colSort ? new Map() : clusterBreaks(entries); // session breaks assume newest-first order
    const frag = document.createDocumentFragment();
    entries.forEach((entry, i) => {
      const brk = breaks.get(i);
      if (brk) frag.appendChild(clusterBreakRow(brk.gapMs, columns.length, brk.field));
      for (const node of buildRowNodes(entry)) frag.appendChild(node);
    });
    tbody.replaceChildren(frag);
  }

  // `table-layout: fixed` only actually governs column sizing in Chromium
  // when the <table> itself has an explicit width — an "auto"-width fixed
  // table still lets one long unbroken cell value (a URL) blow a column out
  // (see resizable-table.js's header comment). The sum of the colgroup's own
  // widths is exactly the width this table needs at minimum.
  //
  // `max(100%, sum)` rather than a bare `sum`: a sub-artifact with only one
  // or two columns (SSID/INTERFACE, USERNAME) summed to a few hundred px,
  // so the table sat narrow inside its full-width bordered container and
  // every row rule stopped dead a third of the way across — the container's
  // border ran on to the right edge, the row lines didn't. With `max()` the
  // table fills the container whenever the columns don't, and `table-layout:
  // fixed` hands the slack to the columns in proportion to their specified
  // widths, so the last (usually widest) column absorbs most of it. Wide
  // tables are unaffected: their sum already exceeds 100% and still scrolls
  // inside the `overflow-x-auto` wrapper.
  const minTableWidth = colWidths.reduce((a, b) => a + b, 0);
  const table = el("table", { class: "text-[14px]", style: `table-layout:fixed;width:max(100%, ${minTableWidth}px)` }, [colgroup, thead, tbody]);
  const tableHost = el("div", { class: "alt-table-host" });
  container.appendChild(tableHost);
  tableHost.appendChild(el("div", { class: "facts-table-block overflow-x-auto rounded-lg border border-border-rest" }, [table]));
  makeColumnsResizable(table, theadRow, [...colgroup.children]);

  // v2.6 pagination. Even inside the report's volume budget a sub-artifact can carry thousands of
  // rows, and 5,000 <tr> in one scroll is both unusable and slow. Only the current page's rows are
  // built (see renderRows); print completeness is kept by rebuilding EVERY matched row on
  // `beforeprint` instead of by leaving them all in the DOM permanently.
  const PAGE_SIZE = 250;
  let page = 0;
  let matchedEntries = rowEntries;

  /** True while this view is on screen and its page of rows is in the DOM. A hidden view holds no
   * rows at all — only `rowEntries`, the lightweight descriptors it rebuilds them from. Filtering
   * still RUNS while hidden (it is a cheap array pass, and print needs the correct matched set);
   * only the DOM build is skipped. */
  let rowsLive = isViewVisible(container);

  // Alternate view (alt-views.js): when its toggle is on, the table host is hidden and builds no rows.
  const chatOn = () => !!altSet?.isAlt();
  const altHost = altSet?.host ?? null;
  const altApi = altSet;
  let syncMode = null;
  const pageLabel = el("span", { class: "text-[12px] text-text-muted" }, "");
  const firstBtn = pageButton("« First", () => setPage(0));
  const prevBtn = pageButton("‹ Prev", () => setPage(page - 1));
  const nextBtn = pageButton("Next ›", () => setPage(page + 1));
  const lastBtn = pageButton("Last »", () => setPage(Number.MAX_SAFE_INTEGER)); // setPage already clamps to pageCount - 1
  const pager = el("div", { class: "no-print flex items-center gap-2 mt-3" }, [firstBtn, prevBtn, pageLabel, nextBtn, lastBtn]);

  function pageButton(label, onClick) {
    const b = el(
      "button",
      {
        type: "button",
        class:
          "hover-glow px-3 py-1.5 rounded-lg border border-border-rest text-[12px] text-text-secondary " +
          "disabled:opacity-40 disabled:cursor-not-allowed",
      },
      label
    );
    b.addEventListener("click", onClick);
    return b;
  }

  function setPage(next) {
    const pageCount = Math.max(1, Math.ceil(matchedEntries.length / PAGE_SIZE));
    page = Math.min(Math.max(0, next), pageCount - 1);
    const start = page * PAGE_SIZE;
    const end = start + PAGE_SIZE;
    // Anchor the pager's on-screen position across the re-render. A partial last page holds fewer
    // than PAGE_SIZE rows, so leaving it for a full page (Prev from the last page, First from deep
    // in the table) changes the table's height and pushes the pager -- the element the user just
    // clicked -- away from the cursor, which reads as the screen jumping. Guarded to only the case
    // that actually has this problem: the view is on screen AND a page was already rendered (the
    // very first render, or the beforeprint/idle-hidden paths where rowsLive is false, have nothing
    // meaningful to anchor from).
    const anchoring = rowsLive && tbody.children.length > 0;
    const before = anchoring ? pager.getBoundingClientRect().top : null;
    if (rowsLive && !chatOn()) renderRows(matchedEntries.slice(start, end));
    if (anchoring) {
      const after = pager.getBoundingClientRect().top;
      if (after !== before) window.scrollBy(0, after - before);
    }
    const shown = Math.min(end, matchedEntries.length);
    pageLabel.textContent = matchedEntries.length === 0
      ? "No rows"
      : `Rows ${fmtN((start + 1))}–${fmtN(shown)} of ${fmtN(matchedEntries.length)} (page ${page + 1} of ${pageCount})`;
    firstBtn.disabled = page === 0;
    prevBtn.disabled = page === 0;
    nextBtn.disabled = page >= pageCount - 1;
    lastBtn.disabled = page >= pageCount - 1;
    pager.classList.toggle("hidden", matchedEntries.length <= PAGE_SIZE);
  }

  function applyFilters() {
    const q = searchInput.value.trim().toLowerCase();
    // Whole query AND each word: the row filter matches the query as one substring, so that is what
    // gets marked; the words are marked too, for a multi-word query no single cell contains whole.
    searchTerms = q ? [...new Set([q, ...q.split(/\s+/)])].filter(Boolean) : [];
    const dFrom = dateFromInput?.value ? new Date(`${dateFromInput.value}T00:00:00`) : null;
    const dTo = dateToInput?.value ? new Date(`${dateToInput.value}T23:59:59.999`) : null;
    const showNoise = noiseCheckbox?.checked ?? false;
    const matched = [];
    const activeCols = activeColFilters();
    for (const entry of rowEntries) {
      const { fact, searchText } = entry;
      // The eager join above dropped this row's long fields (text_content, chiefly); a query that
      // misses the short-field join still gets one lazy full-text check per long field — the cost
      // only exists once the operator has actually typed something.
      let matches = !q || searchText.includes(q) ||
        (entry.longFields.length > 0 && entry.longFields.some((c) => String(fact.Fields?.[c] ?? "").toLowerCase().includes(q)));
      // Noise is a filter like any other, and it is the FIRST thing search overrides: typing a query
      // searches everything, so a hidden system-churn row can always still be found by name.
      if (matches && !showNoise && !q && fact.Fields?.[NOISE_CLASS_FIELD]) matches = false;
      for (const { readValue, control } of controls) {
        if (!matches) break;
        if (control.state.value != null) matches = readValue(fact) === control.state.value;
      }
      if (matches && (dFrom || dTo)) {
        if (entry.ts == null) matches = false;
        else {
          if (dFrom && entry.ts < dFrom.getTime()) matches = false;
          if (dTo && entry.ts > dTo.getTime()) matches = false;
        }
      }
      if (matches && activeCols.size > 0 && !rowPasses(fact.Fields, activeCols)) matches = false;
      if (matches) matched.push(entry);
    }
    matchedEntries = colSort ? sortRows(matched, colSort.col, colSort.kind, colSort.dir) : matched;
    colClear.classList.toggle("hidden", activeCols.size === 0 && !colSort);
    colClear.textContent = activeCols.size > 0 ? `${activeCols.size} column filter${activeCols.size > 1 ? "s" : ""} active · clear` : "Clear column sort";
    for (const { ui } of colFilters.values()) ui.sync();
    // The count of hidden noise is NOT repeated here: the checkbox sitting next to this line already
    // reads "Show N system-noise fact(s) hidden by default", so Gateway #19's "the filter announces
    // itself" rule is satisfied once, not twice.
    resultSummary.textContent = `Showing ${matched.length} of ${facts.length} fact(s).`;
    altApi?.setRows(matchedEntries, { q, from: dFrom?.getTime() ?? null, to: dTo?.getTime() ?? null, noise: showNoise });
    setPage(0);
  }

  if (constantColumns.length > 0) {
    const shown = constantColumns.map((c) => `${fieldLabelFor(c)} = ${fieldValueFor(c, facts[0].Fields?.[c])}`);
    tableHost.appendChild(el(
      "p",
      { class: "text-[11px] text-text-muted mt-2" },
      `Same on every row, so not shown as columns: ${shown.join(" · ")}. Each is still in a row's expanded detail.`
    ));
  }

  tableHost.appendChild(pager);
  noiseCheckbox?.addEventListener("change", applyFilters);
  searchInput.addEventListener("input", applyFilters);
  dateFromInput?.addEventListener("change", applyFilters);
  dateToInput?.addEventListener("change", applyFilters);
  for (const { control } of controls) control.onChange(applyFilters);

  // Print completeness (UI.md §7): the printed exhibit must carry every row, not just the page on
  // screen. Rows are no longer all resident in the DOM for `@media print` to un-hide, so this
  // rebuilds the full matched set on `beforeprint` and returns to the current page afterwards.
  // Registered centrally rather than as a per-table `beforeprint` listener because main.js builds
  // any still-unbuilt views inside ITS beforeprint handler — listeners added during an event's own
  // dispatch never fire for that dispatch, so a table born there would silently print one page.
  printFlushers.add({
    container,
    expand: () => renderRows(matchedEntries),
    // Back to the on-screen page — or to nothing at all, if this view was never on screen. Printing
    // builds and expands every view; without this check `afterprint` would leave all 60-odd of them
    // holding a full page of rows, which is precisely the resident-DOM growth the exit hook exists
    // to prevent.
    restore: () => (rowsLive && !chatOn() ? setPage(page) : tbody.replaceChildren()),
  });

  // Timestamps are re-rendered, not re-fetched: flipping the header toggle just rebuilds the
  // visible page from the same descriptors.
  // The ordering rule is stated on the page: a reader must never have to guess why a row is on top.
  const orderNote = [
    defaultSource ? `${defaultSource} (default browser) first` : null,
    anyOrphan ? "orphans grouped by lost parent after located rows" : null,
    anyDated ? "newest first" : (anySequence ? "most recent entry first (file order, no timestamps recorded)" : null),
  ].filter(Boolean).join(", ");
  function syncTimezoneNote() {
    const zone = isZoneTimeDisplay() ? `Times shown in ${displayZoneName()}` : "Times shown in UTC";
    timezoneNote.textContent = orderNote ? `${zone} · sorted ${orderNote}` : zone;
  }
  onDisplayTimezoneChange(() => {
    syncTimezoneNote();
    if (rowsLive) setPage(page); // a hidden table has no rows to re-render; entering rebuilds them
  });
  syncTimezoneNote();

  // Initial pass. On a visible view this renders page 1; on one the idle filler built ahead of time
  // it computes the matched set and the counts WITHOUT building any DOM (see `rowsLive` in setPage).
  // It still has to run either way: the default noise filter is applied here, and a view the
  // operator never opens must print the same filtered set as one they did.
  if (altSet) {
    container.appendChild(altHost);
    detailRef.fn = (fact) => factDetailBody(fact, fact.SubArtifact === subArtifact.split(" — ")[0] ? detailColumns : Object.keys(fact.Fields ?? {}).filter((k) => fact.Fields[k] != null && fact.Fields[k] !== ""));
    syncMode = () => {
      const on = chatOn();
      tableHost.classList.toggle("alt-off", on);
      altHost.classList.toggle("alt-off", !on);
      if (on) tbody.replaceChildren();
      if (on && rowsLive) { altApi.setRows(matchedEntries); altApi.show(); }
      else { altApi.hide(); if (rowsLive) setPage(page); }
    };
    altSet.onChange(syncMode);
  }
  applyFilters();
  if (altSet?.isAlt()) syncMode(); // a view chosen by navigate() before this table was built

  // UI.md §4 v2.4 item 7 — filters reset on view change. Views are built once and toggled
  // visible/hidden (never rebuilt per navigation), so "reset" is wired to the moment THIS view is
  // navigated away from rather than to a re-render that doesn't happen.
  //
  // Leaving also DROPS the page's DOM. 250 visible rows plus 250 detail rows is ~500 elements per
  // table, and a session that browses 60-odd sub-artifacts used to leave every one of them resident
  // for good. Rebuilding a page on arrival costs one fragment append; keeping 60 of them costs every
  // subsequent style recalculation on the document. Expanded detail rows need no separate reset —
  // the rows are gone, and freshly-built ones start hidden.
  //
  // Reset is skipped entirely when no filter was touched, which is the common case: it used to
  // re-filter the whole fact list and rebuild a full page of rows on EVERY navigation away, to
  // arrive at the state the table was already in.
  onViewLifecycle(container, {
    enter: () => {
      if (rowsLive) return; // built while already on screen — the initial pass above rendered it
      rowsLive = true;
      applyFilters();
      syncMode?.();
    },
    exit: () => {
      rowsLive = false;
      altApi?.hide();
      page = 0;
      tbody.replaceChildren();
      const wasFiltered =
        searchInput.value !== "" ||
        !!dateFromInput?.value ||
        !!dateToInput?.value ||
        !!noiseCheckbox?.checked ||
        controls.some(({ control }) => control.state.value != null) ||
        colSort != null || activeColFilters().size > 0;
      if (!wasFiltered) return;
      resetColumnFilters();
      searchInput.value = "";
      if (dateFromInput) dateFromInput.value = "";
      if (dateToInput) dateToInput.value = "";
      for (const { control } of controls) control.reset();
      if (noiseCheckbox) noiseCheckbox.checked = false;
      // Recomputes the DEFAULT matched set rather than assigning `rowEntries` wholesale — the
      // default is noise-FILTERED, and print reads `matchedEntries`, so a view that had been
      // visited and left would otherwise print system-noise rows that a never-visited one omits.
      // Builds no DOM: `rowsLive` is already false, so setPage skips the render (see setPage).
      applyFilters();
    },
  });
  syncMode?.();
}
