# Gateway #13 — Filter Search Utility (Live Triage)

> **Status:** ✅ GATEWAY APPROVED — 2026-07-29, **Option B**. Q1–Q5 locked (see §6). Q3 was MODIFIED at
> approval: match is case-insensitive substring **+ optional whitespace token-AND** (not substring-only).
> Structural gap analysis + blueprint comparison below.
>
> Inherits the locked decisions of Gateways #1–#12 and does not re-argue them: the **ephemeral
> in-memory/temp-scoped SQLite store wiped on exit** (Planning.md §4), the **collectors-emit-facts /
> analyzers-score** split, the **read-only + zero-footprint** pillar, and the **CLI-first, GUI-as-thin-
> shell** rule. This feature reads only data ALREADY in the ephemeral store — it is a view/query layer,
> not a collector — so most of the target-access risk surface simply does not apply.

---

## 0. What this is (and what it is NOT)

Three keyword capabilities are easy to blur; this gateway is only about the middle one:

| Capability | Status | Mode |
|---|---|---|
| Predefined keyword-**list** hits (watchlist/IOC terms → flagged w/ severity) | ✅ built (Gateway #4 `analyzers.keywordhash`) | live + lab |
| **Ad-hoc filter/search over collected results** ("curate every row mentioning *X*, now") | ❌ **this gateway** | **live** (harmless in lab too) |
| Full-text search **inside document bodies** (persistent index) | ✅ built (Gateway #10) | lab only |

The ask: during/after a Live-Triage scan, the investigator types a term and instantly gets a curated
one-place view of every collected fact/hit matching it — filenames, paths, URLs, registry values,
metadata strings, hit descriptions. **No re-scan, no content extraction, no target access, no footprint.**
It operates purely on the ephemeral fact store the scan already populated.

**Hard scope boundary (a feature, not a shortcut):** in Live Triage this filters collected fact/hit
*metadata strings*, **never document interiors** — those are not extracted on-scene by design (extraction
is the Lab step, §footprint). "Find every filename/URL/registry value/hit mentioning `bitcoin`" → yes,
live. "Find `bitcoin` inside a 40-page PDF's text" → stays the Gateway #10 Lab index's job. That line is
what keeps live triage fast.

## 1. How tier-one tools handle it

| Tool | Live result filter/search | Notes |
|---|---|---|
| **Magnet OUTRIDER** | ✅ **Filter Search utility** — live search/filter box over the on-scene results grid | The direct analog; instant, no re-scan, operates on already-collected results |
| **KAPE** | ⚠️ indirect — review happens downstream (Timeline Explorer over the CSV output) | Collect-and-parse; the *filterable grid* lives in the EZ review tools |
| **Velociraptor** | ✅ VQL queries over collected artifacts | More powerful (a query language), heavier than a filter box |
| **FTK / EnCase / AXIOM** | ✅ full **indexed** search (dtSearch-class) | That's the heavy *indexed* tier = our Lab index (Gateway #10); their live grid-filter is the lightweight analog |

**Pattern:** every triage-class tool gives the examiner a way to *narrow the results it already has* live,
distinct from building a heavy full-content index. OUTRIDER's Filter Search is exactly a live, instant,
on-scene filter over collected results — no separate index build.

## 2. Open-source baseline

- **Eric Zimmerman — Timeline Explorer**: the canonical "load your collected results into a filterable,
  search-as-you-type grid" UX. The EZ tools' CSV outputs are built for this review pattern.
- **SQLite `LIKE` / FTS over the in-memory store**: the mechanism. We *already* keep collected facts in an
  ephemeral SQLite store — a parameterised `WHERE <col> LIKE $term` (or a small in-memory FTS mirror) is a
  few lines, no new dependency.
- **Avalonia + reactive LINQ filtering**: the view-layer option (as the §18 parity row already anticipates:
  *"Filter search utility → Avalonia + LINQ reactive filtering"*).

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER's Filter Search is a live, instant, on-scene filter over collected results — no re-scan, no
separate index build. It is a triage *accelerant*: "out of everything I found, show me the crypto-wallet
rows." That is precisely this request, and it confirms the scope: filter over collected facts/hits, live,
cheap — not a new pass over the disk, not a document-body index.

## 4. Architectural options

### Option A — View-layer reactive filter (client-side LINQ over the results collection)
Filter the already-loaded `ObservableCollection` of facts/hits in the live-scan/results view by
substring/token match across displayed fields. Pure UI, no store query.
- ➕ Trivial, zero backend, filters live as results stream in.
- ➖ Only reaches what the view has materialized (misses store rows beyond the on-screen slice/paging/caps);
  filtering a very large collection on the UI thread can jank. Not CLI-testable (it's view-only).

### Option B — Store-backed filter query over the ephemeral SQLite fact store — **RECOMMENDED**
A parameterised `SELECT … WHERE <searchable columns> LIKE $term` (values always bound, §4 no-concat) over
the ephemeral store, offloaded to a background thread exactly like the Gateway #10 Lab search already is,
returning a curated result set the view binds to. Covers the WHOLE collected set, not just the on-screen
slice.
- ➕ Complete, scales, reuses the existing ephemeral-store + offloaded-query architecture, mirrors the Lab
  `search` verb's shape at a smaller scope (metadata, not bodies); parameterised → no injection; **CLI-first**
  (a headless filter over the collected facts is directly testable before GUI wiring).
- ➖ Slightly more plumbing than A — the store must expose a filter query. But that store+query pattern
  already exists (the content index does exactly this).

### Option C — Live in-memory FTS index over collected fact strings
Build a small ephemeral FTS5 index over collected fact strings *during* the scan, enabling BM25 / phrase /
prefix queries live (the Gateway #10 engine, scoped to metadata, never persisted).
- ➕ Richest live querying (phrases, prefix, ranking).
- ➖ Over-engineered for triage: building an index during the fast on-scene pass adds cost to the exact
  phase that must stay fast, and the persistent full-text tier already exists for Lab. Fights the
  "live = fast" pillar. YAGNI on-scene.

## 5. Recommendation

**Adopt Option B.** A parameterised substring/token filter query over the ephemeral fact store, offloaded
to a background thread, surfaced in the live-scan/results view **and** headlessly as a CLI filter over the
collected facts. It is complete (whole collected set, not just the visible slice), reuses the existing
store-query pattern, stays cheap enough for on-scene (no index build, no content extraction, no target
access, no footprint), and honors the honest boundary — it filters collected fact/hit *metadata strings*,
never document interiors, which remain the Gateway #10 Lab index's job. Option C's live FTS build is
deferred as unnecessary; Option A remains the fallback if store exposure proves disproportionate, but B is
the right default and keeps the CLI-first testability rule intact.

## 6. Locked decisions (approved 2026-07-29)

1. **Searchable fields:** ALL collected metadata strings — path · name · url · value · hit-description ·
   module · sub-artifact.
2. **Match semantics:** case-insensitive substring **+ optional whitespace token-AND** (a term with
   spaces requires every token to match). *(Modified from the drafted substring-only default.)*
3. **Timing:** both — filters live as results stream AND post-scan.
4. **Modes:** both Live Triage and Lab (same ephemeral store).
5. **Hard boundary CONFIRMED:** never touches document bodies — full-text-in-content stays Gateway #10.

## 7. Smart-match amendment (approved 2026-07-30) — BUILT

Q2's literal match was **extended** (opt-in, default-on toggle) with offline "similar-meaning" search,
per user request. Approach chosen (of stemming+thesaurus / embedding model / typo-tolerance):
**lightweight offline stemming + a curated DFIR synonym thesaurus** — no model, deterministic, and
every expansion is a version-controlled rule, so every smart hit stays explainable (forensic
defensibility). Motivating misread to avoid: "smart" must never silently return non-literal hits —
the expansion is always **disclosed** ("wallet → also matching: crypto, bitcoin, ledger…") and
expanded matches are highlighted in a distinct colour from literal ones.

- **Engine (`ForenSight.Core.SmartMatch` + `FactFilter.Apply(…, smart)`):** query token → its stem
  (`photos`→`photo`) + its thesaurus group. **Long** synonyms match as substrings; **short (≤4 char)**
  synonyms (`eth`, `btc`, `ip`, `tor`…) match only on **word boundaries**, so they can't leak into
  `ethernet`/`script`/`storage`. `MatchesSmart` is unit-pinned (`FactFilterTests`).
- **Thesaurus** (`src/report-template/src/modules/thesaurus.json`): ~24 curated DFIR concept groups,
  the **single source of truth** — the report JS imports it; `ForenSight.Core` links the same file as
  an embedded resource (no CLI-vs-report drift). Edit there to tune recall.
- **Surfaces:** CLI `triage filter --facts <facts.json> [--smart] <query>` (headless, discloses the
  expansion); report **Filter Search** view (smart toggle + disclosure line + dual-colour highlight).
- **Recommendations/suggestions (user request):** the empty Filter Search state shows the DFIR concepts
  actually present in the report as clickable chips with live counts — a **High-value** row
  (crypto/passwords/encryption/remote/vpn/deleted…) and an **Also-present** row — one click to search.
- **GUI live-scan grid: still DEFERRED** — the GUI streams a log, not a facts grid, so "surface in the
  live view" needs a results grid built first; the engine is shared and ready when it is.

_Original open questions (now resolved as above):_
1. Which fact columns are searchable? → all metadata strings.
2. Match semantics? → substring + optional token-AND.
3. Live-as-streaming, post-scan, or both? → both.
4. Available in both modes? → both.
5. Confirm the hard boundary. → confirmed.

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
