import { el, clear, highlight, fmtN } from "./dom.js";
import { onViewLifecycle } from "./view-lifecycle.js";
import { expand, boundaryIncludes, CONCEPTS, HIGH_VALUE } from "./smart-match.js";
import { severityBadge, severityTier } from "./theme.js";

// Gateway #13 — Filter Search (docs/gateways/filter-search-live-triage.md, Option B + smart-match
// amendment). The report's cross-module "curate every row mentioning X, now" view: one term, one
// unified list of every collected fact matching it, across ALL modules/sub-artifacts — the OUTRIDER
// Filter Search analog. Distinct from each sub-table's own local search box (facts-table.js), which
// only narrows the one sub-artifact you're looking at. Metadata strings only — never document
// bodies (§5 hard boundary; that stays the Gateway #10 index's job).
//
// Match: literal case-insensitive substring + whitespace token-AND (locked §6). SMART mode expands
// each token via the offline stemmer + curated DFIR thesaurus (smart-match.js) — every expansion is
// disclosed so each non-literal hit stays explainable (forensic defensibility). Expanded matches are
// highlighted in a distinct colour from literal ones.

// ponytail: caps the RENDERED rows (not the count) so a huge scan can't build a giant DOM on every
// keystroke; the summary always reports the true total.
const PAGE = 200;   // matches are drawn a page at a time as you scroll: every match is listed, the summary holds the true total
// ponytail: cap concept-suggestion counting cost on very large scans — count over at most this many
// facts (a suggestion count is a hint, not evidence). Live filtering always covers every fact.
const CONCEPT_SAMPLE = 40000;

// A literal term handed over by another view (the Correlation drawer), consumed on the next enter.
let pendingTerm = null;

/** Opens Filter Search on a literal term, e.g. a finding id so it lists every row whose finding_refs cites it. */
export function openFilterSearch(term) {
  pendingTerm = term;
  location.hash = "#filter-search";
}

function searchableStrings(fact) {
  const out = [fact.ModuleId ?? "", fact.SubArtifact ?? ""];
  for (const v of Object.values(fact.Fields ?? {})) if (v != null) out.push(String(v));
  return out;
}

function tokenize(query) {
  const q = query.trim();
  return q.length ? q.split(/\s+/) : [];
}

/** Per-token term sets for a query. Smart → each token's {substring, boundary} expansion; literal →
 * the token itself as a substring term. Blobs are lowercased once, so matching is plain includes. */
function termSets(tokens, smart) {
  return tokens.map((t) => (smart ? expand(t) : { substring: [t.toLowerCase()], boundary: [] }));
}

function matchBlob(blob, sets) {
  return sets.every(
    (set) => set.substring.some((t) => blob.includes(t)) || set.boundary.some((t) => boundaryIncludes(blob, t))
  );
}

function matchCard(fact, hl) {
  const mark = (v) => highlight(v, hl.literal, hl.expandedSubstring, hl.expandedBoundary);
  const header = el("div", { class: "flex flex-wrap items-center gap-2 mb-1.5" }, [
    el("span", { class: "text-[13px] font-medium text-text-primary" }, mark(fact.SubArtifact ?? "—")),
    el("span", { class: "text-[11px] text-text-muted" }, mark(fact.ModuleId ?? "")),
    severityBadge(severityTier(fact)),
  ]);
  const fields = Object.entries(fact.Fields ?? {})
    .filter(([, v]) => v != null && v !== "")
    .map(([k, v]) =>
      el("div", { class: "grid grid-cols-[140px_1fr] gap-3 py-0.5" }, [
        el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted truncate" }, k),
        el("span", { class: "mono text-[13px] text-text-secondary break-all" }, mark(v)),
      ])
    );
  return el("div", { class: "glass-card p-3" }, [header, el("div", {}, fields)]);
}

/** One clickable suggestion chip that runs a search when clicked. */
function suggestionChip(label, count, highValue, onPick) {
  return el(
    "button",
    {
      type: "button",
      class:
        "filter-chip inline-flex items-center gap-1.5 no-print " +
        (highValue ? "border-warning-amber/50" : ""),
      onClick: () => onPick(label),
    },
    [
      highValue ? el("span", { class: "w-1.5 h-1.5 rounded-full bg-warning-amber shrink-0" }) : null,
      el("span", {}, label),
      el("span", { class: "mono text-text-muted" }, fmtN(count)),
    ]
  );
}

export function renderFilterSearch(container, { facts, modules = [] }) {
  // The blob is built ON DEMAND and kept, not built for every fact up front. Measured on a
  // 30k-fact Lab report, doing it eagerly cost 1.7s to OPEN this view — paid before the operator
  // had typed anything, and paid over full extracted document bodies. Built once per fact on first
  // use, so a keystroke still never re-walks fields.
  const entries = facts.map((f) => ({ fact: f, blob: null }));
  const blobOf = (e) => (e.blob ??= searchableStrings(e.fact).join(" ").toLowerCase());

  // Which module the search is scoped to; null is every module. A module owns several sub-artifacts
  // and this view is the only place they can be searched TOGETHER — each sub-table's own box narrows
  // one table, and picking through a module's tables one at a time is not a search.
  let moduleFilter = null;
  const scopedEntries = () => (moduleFilter ? entries.filter((e) => e.fact.ModuleId === moduleFilter) : entries);

  container.appendChild(
    el("div", { class: "mb-1 flex flex-wrap items-center gap-2" }, [
      el("h1", { class: "text-[30px] font-semibold text-text-primary" }, "Filter Search"),
      el("span", { class: "text-[13px] text-text-muted ml-auto" }, `${facts.length} fact(s) collected`),
    ])
  );
  container.appendChild(
    el("p", { class: "mb-4 text-[13px] text-text-secondary max-w-2xl" },
      "Curate every collected fact mentioning a term across all modules — filenames, paths, URLs, " +
      "values, hit descriptions. Case-insensitive; multiple words must all match. Metadata only " +
      "(document interiors stay in the Lab content index).")
  );

  const searchInput = el("input", {
    type: "search",
    name: "filter-search",
    autocomplete: "off",
    placeholder: "Filter all collected facts…",
    "aria-label": "Filter all collected facts",
    class:
      "hover-glow no-print flex-1 min-w-[240px] bg-bg-tertiary/40 border border-border-rest rounded-lg px-3 py-2 text-[14px] text-text-primary placeholder:text-text-muted",
  });

  // Smart-match toggle — ON by default so synonyms/word-forms work out of the box; every expansion is
  // disclosed below the box, and one click reverts to the strict literal filter.
  const smartCheckbox = el("input", { type: "checkbox", checked: "checked", class: "no-print accent-accent-cyan", "aria-label": "Smart match" });
  const smartToggle = el("label", { class: "no-print inline-flex items-center gap-1.5 text-[12px] text-text-secondary cursor-pointer select-none" }, [
    smartCheckbox,
    el("span", {}, "Smart match"),
  ]);

  container.appendChild(el("div", { class: "flex flex-wrap items-center gap-3 mb-2" }, [searchInput, smartToggle]));

  // --- Module scope chips -------------------------------------------------------------------
  // Names come from the report's own module list where it has one, so a chip reads "Browser Data"
  // rather than "crossplatform.browserartifacts"; a module present only in the facts falls back to
  // its id rather than being left out.
  const moduleNames = new Map(modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
  const moduleCounts = new Map();
  for (const f of facts) if (f.ModuleId !== "analyzers.correlation") moduleCounts.set(f.ModuleId, (moduleCounts.get(f.ModuleId) ?? 0) + 1);
  const moduleRow = el("div", { class: "no-print flex flex-wrap items-center gap-2 mb-3" });
  const moduleButtons = [];

  function selectModule(id) {
    moduleFilter = id;
    for (const { btn, value } of moduleButtons) btn.setAttribute("aria-pressed", String(value === id));
    apply();
  }
  function moduleChip(label, id, count) {
    const btn = el("button", {
      type: "button",
      class: "filter-chip inline-flex items-center gap-1.5",
      "aria-pressed": String(moduleFilter === id),
      title: id ?? "Every module in this report",
      onClick: () => selectModule(moduleFilter === id ? null : id),
    }, [el("span", {}, label), count == null ? null : el("span", { class: "mono text-text-muted" }, fmtN(count))]);
    moduleButtons.push({ btn, value: id });
    return btn;
  }
  if (moduleCounts.size > 1) {
    container.appendChild(el("p", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted mb-2" },
      "Search in — one module, across all of its sub-artifacts"));
    moduleRow.appendChild(moduleChip("All modules", null, facts.length));
    for (const [id, count] of [...moduleCounts.entries()].sort((a, b) => b[1] - a[1]))
      moduleRow.appendChild(moduleChip(moduleNames.get(id) ?? id, id, count));
    container.appendChild(moduleRow);
  }

  const disclosure = el("p", { class: "text-[12px] text-warning-amber/90 mb-2 min-h-[1rem]" });
  const summary = el("p", { class: "text-[13px] text-text-muted mb-3", "aria-live": "polite" });
  const suggestions = el("div", { class: "mb-3" });
  const results = el("div", { class: "space-y-2" });

  container.appendChild(disclosure);
  container.appendChild(summary);
  container.appendChild(suggestions);
  container.appendChild(results);

  // --- Empty-state suggestions: DFIR concepts actually present in this report, with live counts,
  // high-value ones first. Computed once (smart-expanded), the "important & common keywords" the
  // user can jump straight into. ---
  function conceptCount(concept, pool) {
    const set = expand(concept);
    let n = 0;
    const cap = Math.min(pool.length, CONCEPT_SAMPLE);
    for (let i = 0; i < cap; i++) {
      const blob = blobOf(pool[i]);
      if (set.substring.some((t) => blob.includes(t)) || set.boundary.some((t) => boundaryIncludes(blob, t))) n++;
    }
    return n;
  }
  // Recomputed per module scope rather than once, so a chip's suggestions describe the module the
  // operator just picked — a count for the whole report would send them after a term that module
  // does not contain. Cached because the empty state is rebuilt on every keystroke back to blank.
  const conceptCache = new Map();
  function conceptsPresent() {
    const key = moduleFilter ?? "";
    if (!conceptCache.has(key)) {
      const pool = scopedEntries();
      conceptCache.set(key, CONCEPTS.map((c) => ({ concept: c, count: conceptCount(c, pool), high: HIGH_VALUE.has(c) })).filter((x) => x.count > 0));
    }
    return conceptCache.get(key);
  }

  function pick(term) {
    searchInput.value = term;
    apply();
    searchInput.focus();
  }
  // Counting every concept across the pool forces a blob for each fact, so it must not sit between
  // the click and the view appearing. Scheduled instead: the box is usable immediately and the chips
  // fill in. `seq` drops a scan whose scope or query has already moved on.
  let suggestSeq = 0;
  const idle = globalThis.requestIdleCallback ?? ((fn) => setTimeout(fn, 0));
  function scheduleSuggestions() {
    const mine = ++suggestSeq;
    idle(() => {
      if (mine !== suggestSeq || suggestions.classList.contains("hidden")) return;
      buildSuggestions();
    });
  }

  function buildSuggestions() {
    clear(suggestions);
    const present = conceptsPresent();
    const highRow = present.filter((x) => x.high).sort((a, b) => b.count - a.count);
    const commonRow = present.filter((x) => !x.high).sort((a, b) => b.count - a.count).slice(0, 14);
    if (present.length === 0) return;
    suggestions.appendChild(el("p", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted mb-2" },
      moduleFilter ? `Suggested — key terms found in ${moduleNames.get(moduleFilter) ?? moduleFilter}` : "Suggested — key terms found in this report"));
    if (highRow.length > 0) {
      suggestions.appendChild(el("p", { class: "text-[11px] text-text-secondary mb-1" }, "High-value"));
      suggestions.appendChild(el("div", { class: "flex flex-wrap items-center gap-2 mb-3" }, highRow.map((x) => suggestionChip(x.concept, x.count, true, pick))));
    }
    if (commonRow.length > 0) {
      suggestions.appendChild(el("p", { class: "text-[11px] text-text-secondary mb-1" }, "Also present"));
      suggestions.appendChild(el("div", { class: "flex flex-wrap items-center gap-2" }, commonRow.map((x) => suggestionChip(x.concept, x.count, false, pick))));
    }
  }

  let pageIO = null;
  function apply() {
    pageIO?.disconnect(); pageIO = null;
    const smart = smartCheckbox.checked;
    const tokens = tokenize(searchInput.value);
    const pool = scopedEntries();
    const scopeName = moduleFilter ? (moduleNames.get(moduleFilter) ?? moduleFilter) : null;
    clear(results);
    clear(disclosure);

    if (tokens.length === 0) {
      summary.textContent = scopeName
        ? `Searching ${scopeName} only (${fmtN(pool.length)} fact(s)). Type a term, or pick a suggestion below.`
        : "Type a term, or pick a suggestion below.";
      suggestions.classList.remove("hidden");
      scheduleSuggestions();
      return;
    }
    suggestions.classList.add("hidden");

    const sets = termSets(tokens, smart);
    const literalTerms = tokens.map((t) => t.toLowerCase());

    // Disclosure (forensic defensibility): show exactly what each term expanded to.
    if (smart) {
      const lines = [];
      tokens.forEach((tok, i) => {
        const extra = [...sets[i].substring, ...sets[i].boundary].filter((t) => t !== tok.toLowerCase());
        if (extra.length) lines.push(`${tok} → ${extra.join(", ")}`);
      });
      if (lines.length) disclosure.textContent = "Smart match — also matching: " + lines.join("  ·  ");
    }

    // Highlight terms: literal (cyan) vs expanded substring / boundary (amber), boundary painted only
    // at whole-word positions.
    const expandedSubstring = smart ? [...new Set(sets.flatMap((s) => s.substring))].filter((t) => !literalTerms.includes(t)) : [];
    const expandedBoundary = smart ? [...new Set(sets.flatMap((s) => s.boundary))] : [];
    const hl = { literal: literalTerms, expandedSubstring, expandedBoundary };

    const hits = pool.filter((e) => matchBlob(blobOf(e), sets));
    const within = scopeName ? ` in ${scopeName}` : "";
    if (hits.length === 0) {
      summary.textContent = `No facts${within} match "${searchInput.value.trim()}"${smart ? " (smart match)" : ""}.`;
      return;
    }
    summary.textContent = `${fmtN(hits.length)} of ${fmtN(pool.length)} fact(s)${within} match.`;
    let n = 0;
    const sentinel = el("div", { "aria-hidden": "true", style: "height:1px" });
    const more = () => {
      const end = Math.min(hits.length, n + PAGE), frag = document.createDocumentFragment();
      for (; n < end; n++) frag.appendChild(matchCard(hits[n].fact, hl));
      results.insertBefore(frag, sentinel);
      if (n >= hits.length) { pageIO?.disconnect(); pageIO = null; sentinel.remove(); } else if (pageIO) { pageIO.unobserve(sentinel); pageIO.observe(sentinel); }
    };
    results.appendChild(sentinel);
    if (hits.length > PAGE && typeof IntersectionObserver !== "undefined") pageIO = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) more(); }, { rootMargin: "900px 0px" });
    more();
    if (n < hits.length) { if (pageIO) pageIO.observe(sentinel); else { while (n < hits.length) more(); } }   // no observer: draw the rest in one go
  }

  searchInput.addEventListener("input", apply);
  smartCheckbox.addEventListener("change", apply);

  // Reset when navigated away from, same pattern as facts-table.js — views are built once and
  // toggled. Leaving also drops whatever was rendered: a broad term matches many
  // match cards, and holding that DOM for a view nobody is looking at costs every later style
  // recalculation. `apply()` on the way back in rebuilds the empty state or the suggestion chips,
  // whichever is right, so nothing is rendered here at build time either.
  onViewLifecycle(container, {
    enter: () => {
      if (pendingTerm != null) {
        searchInput.value = pendingTerm;
        smartCheckbox.checked = false; // an id must match literally, never through the thesaurus
        pendingTerm = null;
      }
      apply();
    },
    exit: () => {
      searchInput.value = "";
      smartCheckbox.checked = true;
      moduleFilter = null;
      for (const { btn, value } of moduleButtons) btn.setAttribute("aria-pressed", String(value === null));
      clear(results);
      clear(disclosure);
    },
  });
}
