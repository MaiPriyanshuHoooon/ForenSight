import { el, clear } from "./dom.js";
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
const MAX_RENDERED = 500;
// ponytail: cap concept-suggestion counting cost on very large scans — count over at most this many
// facts (a suggestion count is a hint, not evidence). Live filtering always covers every fact.
const CONCEPT_SAMPLE = 40000;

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

/** Highlight `value`, marking literal-term hits and expanded-term hits in different colours. Per-char
 * cover map keeps overlaps correct and literal always winning; text-only output (no innerHTML). Boundary
 * terms are painted only where they match as whole words, so a colour can't leak into "ethernet". */
function highlight(value, literalTerms, expandedSubstring, expandedBoundary) {
  const text = String(value ?? "");
  if (literalTerms.length === 0 && expandedSubstring.length === 0 && expandedBoundary.length === 0)
    return [document.createTextNode(text)];
  const lower = text.toLowerCase();

  const isAlnum = (c) => (c >= 48 && c <= 57) || (c >= 97 && c <= 122) || (c >= 65 && c <= 90);
  const cover = new Int8Array(text.length); // 0 none, 1 expanded, 2 literal
  const paint = (terms, kind, boundary) => {
    for (const t of terms) {
      if (!t) continue;
      let i = lower.indexOf(t);
      while (i !== -1) {
        const end = i + t.length;
        const ok = !boundary || ((i === 0 || !isAlnum(lower.charCodeAt(i - 1))) && (end === lower.length || !isAlnum(lower.charCodeAt(end))));
        if (ok) for (let j = i; j < end; j++) if (cover[j] < kind) cover[j] = kind;
        i = lower.indexOf(t, i + 1);
      }
    }
  };
  paint(expandedSubstring, 1, false);
  paint(expandedBoundary, 1, true);
  paint(literalTerms, 2, false); // literal wins on overlap

  const nodes = [];
  let run = 0;
  let runKind = cover[0] ?? 0;
  const flush = (end) => {
    const slice = text.slice(run, end);
    if (runKind === 0) nodes.push(document.createTextNode(slice));
    else nodes.push(el("mark", { class: runKind === 2 ? "rounded-sm px-0.5 bg-accent-cyan/30 text-text-primary" : "rounded-sm px-0.5 bg-warning-amber/25 text-text-primary" }, slice));
  };
  for (let i = 1; i < text.length; i++) {
    if (cover[i] !== runKind) {
      flush(i);
      run = i;
      runKind = cover[i];
    }
  }
  if (text.length > 0) flush(text.length);
  return nodes;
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
      el("span", { class: "mono text-text-muted" }, count.toLocaleString()),
    ]
  );
}

export function renderFilterSearch(container, { facts }) {
  // Precompute the lowercased searchable blob once per fact — reused for both the live filter and the
  // suggestion counts, so neither re-walks fields on every keystroke.
  const entries = facts.map((f) => ({ fact: f, blob: searchableStrings(f).join(" ").toLowerCase() }));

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
  function conceptCount(concept) {
    const set = expand(concept);
    let n = 0;
    const cap = Math.min(entries.length, CONCEPT_SAMPLE);
    for (let i = 0; i < cap; i++) {
      const blob = entries[i].blob;
      if (set.substring.some((t) => blob.includes(t)) || set.boundary.some((t) => boundaryIncludes(blob, t))) n++;
    }
    return n;
  }
  const present = CONCEPTS.map((c) => ({ concept: c, count: conceptCount(c), high: HIGH_VALUE.has(c) })).filter((x) => x.count > 0);
  const highRow = present.filter((x) => x.high).sort((a, b) => b.count - a.count);
  const commonRow = present.filter((x) => !x.high).sort((a, b) => b.count - a.count).slice(0, 14);

  function pick(term) {
    searchInput.value = term;
    apply();
    searchInput.focus();
  }
  function buildSuggestions() {
    clear(suggestions);
    if (present.length === 0) return;
    suggestions.appendChild(el("p", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted mb-2" }, "Suggested — key terms found in this report"));
    if (highRow.length > 0) {
      suggestions.appendChild(el("p", { class: "text-[11px] text-text-secondary mb-1" }, "High-value"));
      suggestions.appendChild(el("div", { class: "flex flex-wrap items-center gap-2 mb-3" }, highRow.map((x) => suggestionChip(x.concept, x.count, true, pick))));
    }
    if (commonRow.length > 0) {
      suggestions.appendChild(el("p", { class: "text-[11px] text-text-secondary mb-1" }, "Also present"));
      suggestions.appendChild(el("div", { class: "flex flex-wrap items-center gap-2" }, commonRow.map((x) => suggestionChip(x.concept, x.count, false, pick))));
    }
  }

  function apply() {
    const smart = smartCheckbox.checked;
    const tokens = tokenize(searchInput.value);
    clear(results);
    clear(disclosure);

    if (tokens.length === 0) {
      summary.textContent = "Type a term, or pick a suggestion below.";
      suggestions.classList.remove("hidden");
      buildSuggestions();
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

    const hits = entries.filter((e) => matchBlob(e.blob, sets));
    if (hits.length === 0) {
      summary.textContent = `No facts match "${searchInput.value.trim()}"${smart ? " (smart match)" : ""}.`;
      return;
    }
    const shown = hits.slice(0, MAX_RENDERED);
    summary.textContent =
      hits.length > shown.length
        ? `${hits.length} fact(s) match — showing the first ${shown.length}.`
        : `${hits.length} of ${facts.length} fact(s) match.`;
    for (const e of shown) results.appendChild(matchCard(e.fact, hl));
  }

  searchInput.addEventListener("input", apply);
  smartCheckbox.addEventListener("change", apply);

  // Reset when navigated away from, same pattern as facts-table.js — views are built once and
  // toggled. Leaving also drops whatever was rendered: a broad term matches up to MAX_RENDERED
  // match cards, and holding that DOM for a view nobody is looking at costs every later style
  // recalculation. `apply()` on the way back in rebuilds the empty state or the suggestion chips,
  // whichever is right, so nothing is rendered here at build time either.
  onViewLifecycle(container, {
    enter: apply,
    exit: () => {
      searchInput.value = "";
      smartCheckbox.checked = true;
      clear(results);
      clear(disclosure);
    },
  });
}
