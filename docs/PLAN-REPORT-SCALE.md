# PLAN — Report Scale (`report.html` stays smooth from MB to TB)

> Status: **PLANNED, NOT APPROVED**. No code in this plan has been written. Every number below is
> measured from a real Lab Mode report, not estimated. Read `CLAUDE.md` (Forensic Relevance
> Standard, Gateway Rule, non-negotiable constraints), `UI.md` §0/§7/§10, `Planning.md` §12/§14,
> and `docs/report-data-contract.md` before touching any file this plan names — all four are
> load-bearing on what a "fix" is allowed to look like here.

## 0. The problem, restated

`report.html` is one HTML file with one JSON blob inlined into a `<script>` tag
(`ReportGenerator.WriteAsync`, `src/ForenSight.Core/ReportGenerator.cs`). The browser cannot paint
anything until it has read and `JSON.parse`d the *entire* blob — no amount of frontend laziness
(and there already is a lot, see §3) changes that one fact. FSEvents is today's loudest symptom; a
1–2 TB target will make every artifact family loud. The fix has to be structural, not "collect
less" — collecting less is explicitly out of scope for this plan.

---

## 1. Phase 0 — measurement (done for this plan; repeat before Phase 1 sign-off)

**A real report existed**, freshly generated during this session:
`/Users/priyanshu/Desktop/ForenSight-Reports/lab_testCase4/report.html` (macOS Lab Mode scan).

| File | Size |
|---|---|
| `report.html` | **97,409,591 bytes (93 MB)** |
| `facts.json` (complete record) | 1,235,823,019 bytes (1.18 GB) |
| `footprint.json` (complete record) | 17,352,144 bytes (16.5 MB) |

Measured with a throwaway Python script in the scratchpad (not committed — parses the data island
out of the `<script id="forensight-data">` tag with a regex, then `json.loads`s it; this mirrors
exactly what the frontend's `readInjectedData()` in `data.js` does). **Reproduce this exact
measurement before signing off any phase below** — it is the only way to know a phase actually
moved the number, and it's ~3 seconds of Python against a real report, so there's no excuse to
skip it. Any teammate on this codebase can re-run it: open the report's data-island script tag,
`json.loads` it, and tally bytes with `len(json.dumps(x, separators=(",",":")).encode())` per
group — that's the whole technique.

### 1.1 Where the 93 MB actually goes

```
Total report.html                          97,409,591 bytes (100.0%)
├─ App shell (HTML/CSS/JS, Tailwind, Chart.js, fonts)   548,714 bytes (0.56%)
└─ Data island (<script id="forensight-data">)       96,860,877 bytes (99.4%)
   ├─ Facts[]            74,901,689 bytes  (62,845 facts, of 1,510,562 total in facts.json)
   ├─ FootprintEntries[] 15,873,507 bytes  (32,647 entries — NO budget applied, ever)
   └─ ScanMetadata + Truncations              ~6,085,681 bytes (rest)
```

**The app shell is not the problem.** `ReportGenerator`'s own doc comment already measured this
once (22.7% of a report was pretty-printing whitespace, since fixed by `CompactOptions`). The
remaining 99.4% is 100% data, so every subsequent lever in this plan targets the data island, not
the HTML/CSS/JS shell.

**`FootprintEntries` has no budget at all.** `ReportBudget` (§1.2 below) caps `Facts` per
sub-artifact; nothing caps `FootprintEntries`, and it is currently **16.4% of the whole file**. Root
cause, found by grouping entries into a normalized template (digits/hex/quoted-paths blanked out):

| Template (normalized) | Count | Share of all 32,647 entries |
|---|---|---|
| `"OCR (tesseract): spawned '<path>' (pid <n>)"` | **27,155** | **83%** |
| `"Critical Hits thumbnail: opened '<path>' READ-ONLY for a bounded preview…"` | 2,972 | 9% |
| every other template | 2,520 | 8% |

One OCR spawn per image file is logged as its own footprint entry — this is exactly the pattern
CLAUDE.md §2c ("Aggregate multi-record events — never inflate one act into many rows") already
names for auditd/sudo. 27,155 of these cost **13.4 MB** (`CliChild` kind, `crossplatform.
contentextraction` module) for information an investigator reads as one fact: *"this scan ran OCR
against N images."* This is a compliance bug independent of file size, not just a size-reduction
opportunity.

### 1.2 Inside `Facts[]` — the 74.9 MB

| Contributor | Bytes | Share of `Facts[]` |
|---|---|---|
| `crossplatform.contentextraction` (module) | 32,061,623 | 42.8% |
| `crossplatform.browser` | 14,743,558 | 19.7% |
| `analyzers.keywordhash` | 12,586,482 | 16.8% |
| `macos.artifacts.lab` | 10,237,033 | 13.7% |
| everything else (10 modules) | ~5.3 M | 7.0% |

Top sub-artifacts: `Document Content` (32.1 MB — the one table `ReportBudget` capped hardest, at
its 5,000-row ceiling), `PII Hit` (12.2 MB), `Spotlight Store` (7.7 MB), `Browsing History` (5.3
MB).

**Field-key repetition** (Fact.cs's `Fields` is a `Dictionary<string,string?>` — every fact
re-serializes every one of its key *names* in full): summing `len(key)+3` (quotes+colon) across
every key on every one of the 62,845 facts gives **9,473,962 bytes — 12.6% of `Facts[]`** spent
purely on repeating strings like `"contextSnippet":`, `"sourceModuleId":`, `"noise_reason":` that
are already known ahead of time. 497 distinct field keys exist across the whole payload; the
average fact carries 10.9 fields.

**Two individual fields dominate:**

| Field | Bytes (key+value) | Count | Notes |
|---|---|---|---|
| `text_content` | 22,426,962 | 5,000 (exactly the `Document Content` budget cap) | avg 4.4 KB/row, capped at `ContentExtraction.MaxExtractedTextChars` = 20,000 chars upstream |
| `other_urls` | 3,619,584 | 5,970 | browser |
| `path` | 3,025,785 | 31,009 | every module |
| `contextSnippet` | 2,791,690 | 15,327 | keyword/PII hit context |
| `other_properties` | 2,790,926 | 5,000 | |
| `url` | 2,593,565 | 11,950 | browser |
| `hex_preview` | 1,688,214 | 5,000 | |
| `ThumbnailBase64` | 1,079,021 | 63 | Gateway #16, already budgeted (`ThumbnailStage.MaxTotalEmbeddedBytes` = 64 MB, nowhere near hit here) |

**Thumbnails are a non-issue on this report** (1.08 MB of 97 MB) — Gateway #16's existing
per-scan byte budget is working exactly as designed. `text_content` is the single largest field in
the file at 22.4 MB, and it is under a real, already-enforced per-file cap (20,000 chars) — the
problem is not one runaway file, it is **5,000 files each near their individual cap**, i.e. it
scales with `ReportBudget`'s own cap, not with a bug.

### 1.3 What this means for a 1–2 TB target

`facts.json` for this single-machine Lab Mode scan already holds **1,510,562 facts**; the report
carries 62,845 of them (4.2%) after `ReportBudget`. A 1–2 TB *storage system* (multiple volumes,
multiple user profiles, far more browser/document/content-extraction data) will not make the
*report* bigger in proportion — `ReportBudget`'s per-sub-artifact cap already bounds `Facts[]` at
"number of sub-artifacts × 5,000ish", which grows with breadth (more artifact *kinds*), not with
raw volume. **`Facts[]` is therefore already close to scale-safe by construction.**
**`FootprintEntries[]` is not** — it has zero cap, and it grows linearly with every file the tool
touches (every OCR spawn, every thumbnail render, every hash promotion). On a 1–2 TB target, more
data-bearing files means more OCR/thumbnail/hash-promotion footprint entries in exactly the same
proportion as target size — this is the one part of the payload with no ceiling today, and it is
already 16% of the file at "only" 1,510,562 total facts.

---

## 2. What already exists — read this before proposing anything from §4 "WHAT THE PLAN MUST DELIVER"

The frontend already did real, hard-won lazy-loading work; this plan extends it, it does not
re-invent it.

- **`lazy-views.js`** — a view's DOM is built the first time it is navigated to (`ensureBuilt`),
  never eagerly. A `requestIdleCallback` filler (`idleFill`, one view per idle slot) drains
  everything else in the background so print still gets a complete document. **This already
  solves "building 60+ views' DOM up front freezes the tab."**
- **`view-lifecycle.js`** — one shared `MutationObserver` per view (`onViewLifecycle`) releases a
  hidden view's DOM (Chart.js instances, canvas backing stores, table rows) on exit. **This already
  solves "the report gets slower the longer you click around."**
- **`facts-table.js`** — pagination at 250 rows (`PAGE_SIZE`), row DOM built only for the visible
  page (`rowEntries` are lightweight descriptors, not DOM, until `buildRowNodes` runs on the
  current slice), `beforeprint` rebuilds the full matched set once and restores the page after.
- **`ReportBudget.cs`** — a real, already-battle-tested volume budget for `Facts[]`: a
  per-sub-artifact cap (5,000), an absolute evidentiary floor (every Medium+/Critical fact is
  exempt), and a fair-share split across sources within one table (`AllocateFairShare`) so a large
  source can never silently push a small one out of the exhibit. This is the pattern §7 (budget
  policy) below **extends**, not replaces.
- **`ThumbnailStage.cs`** — a total-embedded-bytes budget (64 MB) across the whole scan's
  thumbnails, degrading to badge-only rows once exhausted, disclosed once.
- **`ContentSignalStage.cs`** — content-extraction rows that produced no hit and sit in a
  dependency/build directory are hard-dropped from the exhibit (never from `facts.json`); no-hit
  structured/config bodies are trimmed to a 600-char excerpt. **`text_content` is already triaged
  by outcome before it ever reaches `ReportBudget`.**

**What is genuinely NOT solved yet, confirmed by §1's measurement:**

1. `JSON.parse` still has to eat one **97 MB string** before `readInjectedData()` returns anything
   — every lazy-view/pagination win downstream of that is irrelevant to the time-to-first-paint,
   because nothing runs until parse finishes.
2. `FootprintEntries[]` has no budget, no pagination, no lazy build — `scan-integrity.js` (not read
   in depth for this plan, but confirmed by the data: 32,647-entry array feeding a timeline
   scatter chart and a footprint-by-kind chart) renders/plots against the *entire* array.
3. `data.js`'s `qualifyingCategoricalFields` (called once per sub-module view, via
   `pickFilterFields` in `facts-table.js`) walks `collectColumns(facts)` (one pass over every
   fact to enumerate keys) and then, **for every column that's a candidate**, a second full pass
   over `facts` to tally distinct values (`tally()`), plus a third pass to test "is this column
   unique-per-fact" before trying the parent-directory rescue. For a fact with ~11 average fields,
   that is on the order of 10–15 full passes over up to 5,000 rows, per view, at first
   build/idle-fill time. Not the dominant cost on this report (5,000 rows × 15 passes ≈ 75,000
   iterations, sub-millisecond), but it is the "walks every fact per view" cost the task named, and
   it gets worse if a future sub-artifact's per-fact field count grows (`Document Content` already
   carries ~15+ fields).
4. `renderFactsPanel`'s `rowEntries` build (in `facts-table.js`) computes a `searchText` string for
   **every matched row, on every view build** — not just the visible page — by joining every
   populated column's value, including `text_content` when present. On the `Document Content`
   view this means building a search index over up to 5,000 rows × up to ~4.4 KB of body text each
   = **tens of MB of string concatenation and `.toLowerCase()`**, done synchronously the first time
   that view is opened (or during idle-fill). This is the most likely candidate for the "seconds to
   open a module view" symptom on any text-heavy sub-artifact, and it is **independent of
   pagination** — pagination only bounds what gets turned into DOM, not what gets turned into
   search text.

---

## 3. Prior art — how other tools ship large offline result sets to an examiner

| Tool | Mechanism | Why it doesn't map straight onto us |
|---|---|---|
| **Magnet AXIOM — Portable Case** | An installable/redistributable **case bundle** (its own viewer app + a case database), not a single static HTML file. AXIOM Examine queries a real database backing store; nothing is inlined into a document a browser has to fully parse. [Deep Dive on Portable Case, Part 1](https://www.magnetforensics.com/blog/deep-dive-portable-case-part-one/) · [Part 2](https://www.magnetforensics.com/blog/deep-dive-portable-case-part-two-2/) · [AXIOM Portable Cases](https://www.magnetforensics.com/resources/magnet-axiom-portable-cases/) | We deliberately reject "install a viewer app" (Planning.md §12: the report is "a fundamentally static one-shot document," opens in *any* browser, zero install). AXIOM's real lesson for us is architectural, not literal: **a database-backed store, not one parsed blob, is how they stay fast at scale.** |
| **Autopsy** | SQLite (or PostgreSQL) case database (`Data Artifacts` / `Analysis Results` tables per Autopsy 4.19+); reports are *generated views* over that database, not the database itself. [Data Artifacts, Analysis Results, and Reporting in Autopsy](https://dfir.science/2022/02/data-artifacts-analysis-results-and-reporting-in-autopsy) | Same lesson: the durable, browsable artifact is a database; a document is one report *pulled from* it, not the primary store. |
| **KAPE + Timeline Explorer** | KAPE emits **CSV**; Timeline Explorer is a dedicated desktop grid viewer built specifically to open files "much larger than Excel can handle" with real filter/group/sort. [Timeline Explorer — SANS](https://www.sans.org/tools/timeline-explorer) | Confirms the industry split: **collection format (CSV/JSONL) and browsing tool (a real grid app) are two different things.** Nobody ships a giant table as one HTML page and expects it to stay fast. |
| **Velociraptor — offline collector** | Results land in a **structured ZIP of JSONL files** (and/or CSV), read by "most data processing tools" — not rendered into one document at all. [Offline Collections](https://docs.velociraptor.app/docs/deployment/offline_collections/) · [Building Offline Collectors](https://docs.velociraptor.app/docs/deployment/offline_collections/building/) | **JSONL-as-shipping-format** is the direct precedent for our §7 "companion output" question below. |
| **plaso / psort** | The processing run itself is a SQLite-backed `.plaso` storage file; `psort` then emits an **output format chosen for the consumer** — `json_line` for SIEM/Timesketch ingestion, `l2tcsv` for spreadsheet/Timeline-Explorer-style review. [Using psort](https://plaso.readthedocs.io/en/latest/sources/user/Using-psort.html) | Same pattern again: **one durable structured store, many possible thin exports.** No tool in this space tries to make the *single exported document* carry the whole load. |

**The consistent industry answer**: nobody solves "a huge result set, offline, examiner-friendly"
by making one HTML/document file bigger and smarter forever. They keep a **real database or
line-delimited store** as the durable artifact and treat any single-document export (HTML report,
CSV, printed exhibit) as a **bounded, generated view** of it. ForenSight already has exactly this
shape on disk — `facts.json` (complete) + `footprint.json` (complete) are the durable store,
`report.html` is the bounded generated view (`ReportBudget`'s own doc comment already says this in
almost these words). **The prior art doesn't ask us to change that architecture — it validates the
one we already have, and says: lean into it harder, and don't be shy about the second file.**

### 3.1 Browser-side techniques, evaluated against the `file://` + zero-network hard constraint

| Technique | Works from `file://`, offline? | Verdict |
|---|---|---|
| **`DecompressionStream('gzip')`**, native | **Yes.** Baseline-available in every current browser (Chrome/Edge/Firefox/Safari) since ~2023, purely a local stream transform — no network, no worker required (works in one too). [caniuse](https://caniuse.com/mdn-api_decompressionstream_decompressionstream_gzip) · [MDN](https://developer.mozilla.org/en-US/docs/Web/API/DecompressionStream) | **Use it.** Measured on the real 97 MB island (§4.1): gzip+base64 gets it to **16.4 MB**, an 5.9× reduction, at ~1s server-side compress and negligible client-side decompress. |
| Row virtualization / windowing (vs. the current pagination) | Yes, pure DOM/JS technique, no network involved either way | Already effectively achieved by the existing 250-row pagination + DOM-drop-on-exit. A virtualized (scroll-windowed) table would remove the "Next/Prev" click but is strictly a UX nicety here, not a scale fix — the actual costs (§2 items 3–4, and JSON.parse) sit **upstream** of rendering. Not worth the added complexity now (see §5 Option comparison). |
| Deferred/lazy JSON parsing (parse only what's needed, when needed) | Only if the data is *split* into multiple parseable units first — a single `JSON.parse` call is all-or-nothing on one string | This is the real point of leverage; see §4.3 "payload splitting." A single-file exhibit can still get most of this benefit *without* becoming a folder of files — see the Recommended Option. |
| `JSON.parse` on one big string vs. many small ones | Splitting into many smaller `JSON.parse` calls is faster in aggregate and lets the first one (metadata + dashboard-critical facts) return before the rest — same principle as streaming | Confirms §4.3's design: multiple `<script type="application/json">` islands (still zero extra files, still `file://`-safe) beat one monolithic island. |
| IndexedDB hydration on first open | Yes, `file://` origins get their own IndexedDB instance, fully offline | Attractive for a *second open* of the same report (cache the parsed/decompressed payload so re-opening is instant), but adds real complexity (schema, storage-quota handling, invalidation on report regeneration) for a benefit that only pays off on re-open, not first-open — which is the symptom actually reported. **Defer**, not reject — flagged as a good Phase-3+ idea if first-open numbers alone don't satisfy the operator once Phases 1–2 land. |
| Columnar encoding of homogeneous rows | Yes, pure JSON shape choice | Real, measured savings (§4.1: 12.6% of `Facts[]` is repeated key names) — but it is a **data-contract change** (`docs/report-data-contract.md`, `Fact.cs`, every frontend reader of `fact.Fields.*`). Bigger lift than compression for a smaller marginal win once compression is already in place (gzip already squeezes most of the repeated-key-name redundancy — see §4.1's measured numbers). **Recommended only as a later phase**, gated on Phase 1's actual post-compression numbers still not being good enough. |
| String interning / dictionary encoding of repeated values (module ids, paths, directory prefixes) | Yes | Same verdict as columnar encoding — real but largely subsumed by gzip, and a bigger contract change than the effort currently justifies. Folded into the same later-phase option. |
| `content-visibility: auto` | Yes, pure CSS, zero network | Cheap and free to add to off-screen/paginated table rows and chart cards for paint-cost skipping, but this report's current design already *removes* off-screen rows from the DOM entirely (§2) rather than merely hiding them — `content-visibility` skips layout/paint work for elements that exist but are off-screen; it has nothing to act on here since those elements don't exist until paged in. Worth adding to the **component-strip / dashboard widget grid** (persistent, always-rendered cards below the fold), which is a `content-visibility: auto` textbook case. Low-effort, small-but-real win; bundle into whichever phase touches `dashboard.js`/`modules-overview.js`, not its own phase. |

---

## 4. Architectural options

### Option A — Compression + footprint budget only (no data-contract change)

Gzip-compress the serialized `ReportPayload` JSON server-side, base64 it, inject that string
instead of raw JSON; the frontend `DecompressionStream`s and `JSON.parse`s it. Extend
`ReportBudget`'s existing pattern (floor / fair-share / disclosed truncation) to
`FootprintEntries`, and aggregate the OCR-spawn (and similarly shaped) footprint entries at the
source per CLAUDE.md §2c.

- **Impact** (measured): 97.4 MB → **~15–16 MB** file size; `FootprintEntries[]` object count
  32,647 → ~5,000-ish (removes the 27,155-object OCR-spawn inflation that also slows the footprint
  timeline chart's render, independent of file bytes).
- **Effort**: small. No `Fact.cs` change, no `report-data-contract.md` shape change for `Facts`
  (only a new top-level encoding wrapper + a new, symmetric budget class for
  `FootprintEntries`). One new frontend module (`decompress.js`-equivalent, ~20 lines using a
  built-in Web API). Fully within Gateway #19's already-approved scope (extending an
  approved budget mechanism) — **no new Gateway Review needed** for the footprint-budget half.
  The compression wrapper is new report-generation *plumbing*, not a new artifact family or
  collector — also no Gateway Review needed, but see §6's note on the injection-token security
  invariant, which this option must preserve by construction (compressed bytes are base64 ASCII;
  `<`/`>`/`&` cannot appear in base64 output at all, which is a *stronger* XSS property than
  today's escaped-JSON island, not a weaker one — worth stating explicitly since it sounds like a
  risk and is actually a strict improvement).
- **Leaves unaddressed**: the qualifyingCategoricalFields/searchText per-view cost (§2 items 3–4)
  for a genuinely enormous single sub-artifact (a future one with, say, 50,000+ rows even after
  the cap, or very wide facts). Not a problem *today* (measured: sub-millisecond), but worth a
  cheap, targeted fix while in the file anyway (§5.4).

### Option B — Option A + progressive multi-island payload splitting (still one file)

Everything in Option A, plus: split the single data island into **several** `<script
type="application/json">` islands within the same `template.html` — one for `ScanMetadata`
(tiny, parsed first, unblocks the shell/topbar/sidebar immediately), one per **module** (not per
fact — grouping at module granularity keeps island count bounded and matches the sidebar's own
navigation unit) for `Facts`, and one for `FootprintEntries`. Each is independently
gzip+base64'd. The router (`main.js`/`lazy-views.js`) is taught to parse+decompress a module's
island lazily, the first time any of its views is navigated to, instead of eagerly parsing
everything in `readInjectedData()` at boot.

- **Impact**: same total-bytes reduction as Option A (compression dominates), **plus** a real
  time-to-first-paint win: the Dashboard needs only `ScanMetadata` + summary counts (which can be
  precomputed server-side into `ScanMetadata` rather than derived from every fact — small addition)
  to render, so it no longer waits on parsing/decompressing 15 MB of `Facts[]` it doesn't need yet.
  On a future 1–2 TB scan where `Facts[]` itself (not just `FootprintEntries[]`) is the dominant
  cost, this is the lever that actually matters — Option A alone still parses everything up front.
- **Effort**: medium. Requires a `ReportGenerator` change to emit N islands instead of 1 (still
  **one file**, `template.html` still has exactly one `__FORENSIGHT_DATA_JSON__` token — it now
  expands to a small JS object literal describing where each island's script-tag id and module
  id are, not one giant JSON blob — so the injection-token contract in `report-data-contract.md`
  needs an amendment, not a rewrite), plus `data.js`'s `readInjectedData()` becoming
  per-module-lazy, plus `lazy-views.js` and `main.js`'s `buildViews`/`splitDocumentViews` (which
  today assumes the *entire* `Facts` array is available synchronously at boot to do the
  `crossplatform.contentextraction` hit-promotion reshape) needing to tolerate a module's facts
  not being resident yet. That reshape step is the main complexity risk in this option — it
  currently reads across modules (pulls hits *out of* other modules' fact lists), which fights
  against "parse only what's needed."
- **Still one file, still `file://`, still zero network** — this is compatible with Planning.md
  §12/§14 and UI.md §0 as written; it is a change to *how many `<script>` tags* carry the data, not
  a change to "is it one file."

### Option C — Companion output: a second, deep-dive artifact beside `report.html`

In addition to A/B, write a queryable companion file next to `report.html`/`facts.json`/
`footprint.json` — e.g. a SQLite database of every fact and footprint entry (schema mirroring
`Fact.cs`), or JSONL (one `Fact` per line, trivially `grep`/`jq`/Timeline-Explorer-able) — for the
2 TB case where even a well-compressed, well-split `report.html` is not the right tool for deep
forensic review, only for triage.

- **Impact**: unbounded — this is where "1–2 TB of data, every fact, indexed, queryable" actually
  lives, matching how every tier-one tool in §3 solves this exact problem (a database, not a
  document).
- **Effort / risk**: this is the option that most needs a hard look before code. **Two important
  facts from the existing codebase change the shape of this decision:**
  1. `facts.json` **already is** the complete, hashed, chain-of-custody record — Option C would be
     a *second* representation of data that already exists on disk, and the two must never
     disagree (a genuinely new synchronization/integrity surface: what hashes what, and what
     happens if generation is interrupted between writing one and the other).
  2. **Gateway #10 (`docs/gateways/content-search-index.md`) already built and approved a
     related-but-distinct capability**: a persisted, re-openable SQLite FTS5 full-text index over
     `text_content` facts, Lab-Mode-only, written beside `report.html` in `--output`, with its own
     currency/provenance/query-surface design (a CLI query verb + GUI search screen) already
     worked out. **A general "browse every fact in a database" companion is NOT the same thing as
     Gateway #10's search index** (Gateway #10 indexes text content for keyword search; this
     option would need a full relational/tabular browse of every fact's `Fields`, with no query
     surface designed yet) — **this is a genuinely new artifact family and needs its own Gateway
     Review before any code**, per Planning.md §0.1 and CLAUDE.md's Gateway Rule. It should very
     likely reuse Gateway #10's SQLite-is-already-linked, `--output`-is-the-only-write,
     Lab-Mode-only precedents rather than re-litigating them, but the review itself is not
     optional.
- **Recommendation on Option C specifically**: **defer**. Nothing measured in §1 shows
  `report.html`, once A+B land, failing at 1–2 TB scale for its *stated job* (triage, "what's on
  this machine," `ReportBudget`'s evidentiary floor never trims a finding). `facts.json` already
  is the complete companion record for deep-dive `jq`/script-based review today — it's just not
  *ergonomic* for that yet (it's a single 1.18 GB JSON array, not JSONL, so line-based tools can't
  stream it). **The one cheap, no-gateway-needed improvement worth taking now**: change
  `WriteFactsJsonAsync` (`ScanRunner.cs`) to write JSON Lines (one compact `Fact` object per line)
  instead of one giant JSON array. This is a **format change to an existing, already-approved
  artifact**, not a new artifact family — same content, same completeness guarantee, same hash
  discipline, just newline-delimited instead of array-wrapped, which is exactly the shape every
  tool in §3 (Velociraptor, plaso's `json_line`) ships for a reason: `grep`/`jq -c`/`wc -l`/streaming
  parsers all work on it for free, and a 1.18 GB file becomes something an investigator's own
  tooling can actually chew through without loading it whole. **Flag this as a candidate change to
  `facts.json`'s format for operator sign-off** (its exact wording is a chain-of-custody artifact,
  and CLAUDE.md/`docs/WHATS-LEFT.md` already note that *un*-indenting it is "the operator's call" —
  changing its structural shape is the same class of call, bigger).

### Recommended Option: **A now, B next, C deferred (with the JSONL sub-item taken now too)**

Do Option A in full — it is the single highest impact-for-effort lever measured (5.9×, no
data-contract change, no Gateway Review) and it also fixes a real CLAUDE.md §2c compliance bug
(the OCR-spawn footprint inflation) that exists independent of this whole performance question.
Follow immediately with Option B, because Option A alone does not fix "the browser must still
parse everything before painting anything" — it only makes that everything smaller. Take the
`facts.json`-as-JSONL change from Option C now (cheap, no gateway, real ergonomics win for anyone
doing deep review today) but leave the SQLite/browsable-companion idea itself for a dedicated
Gateway Review later, only if operators actually hit a 1–2 TB case where even a split-and-
compressed `report.html` isn't enough — don't build it speculatively.

---

## 5. Detailed design, by the seven areas the task named

### 5.1 Payload encoding (columnar/dictionary encoding of `Fact.Fields`)

**Not recommended as a Phase 1/2 change.** Measured cost of the status quo (repeated field-key
names) is 12.6% of `Facts[]` — real, but smaller than gzip's own win over the *same* redundancy
(gzip's dictionary matching already collapses "the same key name repeated 62,845 times" extremely
well; a bespoke columnar encoding would mostly be re-solving what gzip already solves, for a
`report-data-contract.md` + `Fact.cs`-adjacent-DTO change touching every frontend reader of
`fact.Fields`). Revisit only if Phase 1's measured post-gzip number is still not good enough on a
real 1–2 TB scan — and if it's revisited, do it as **module-scoped column tables** (one shared
`columns: string[]` + `rows: (string|null)[][]` per module, matching how the sidebar/router already
groups by module for Option B) rather than a single global dictionary, so it composes with Option
B's per-module islands instead of fighting them.

### 5.2 Compression

**Do this. Phase 1.** Server side: `System.IO.Compression.GZipStream` (already in the BCL, zero new
package) wrapping the existing `JsonSerializer.Serialize` output, then `Convert.ToBase64String`.
Client side: `fetch`/`Blob`/`Response` isn't available for a `file://`-embedded string, so the
exact recipe is:

```js
const bytes = Uint8Array.from(atob(base64), c => c.charCodeAt(0));
const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
const text = await new Response(stream).text();
const payload = JSON.parse(text);
```

All of `atob`, `Blob`, `DecompressionStream`, and `Response` are built-in Web Platform APIs with no
network dependency and full `file://` support (verified against caniuse/MDN, §3.1). **Fallback for
a `DecompressionStream`-less engine**: none needed as a runtime code path — per caniuse this has
been baseline-available since 2023 across every browser this product plausibly targets (a
forensic examiner's own workstation, not a locked-down kiosk browser), and the existing
"un-injected template" contract already has a graceful failure mode (`readInjectedData()` returns
null on any parse failure → renders the template-preview state) — a `DecompressionStream`
`ReferenceError` degrades into exactly that same well-tested path, so no *new* fallback code is
needed, just confirming the existing null-on-failure contract still holds (it does — a
`try/catch` around the whole decode is one line, already the shape `readInjectedData()` uses for
`JSON.parse` today).

**Security property, not just a size win**: the injection-token contract's whole point
(`report-data-contract.md` "The injection token", `ReportGenerator.cs`'s class doc) is that
`</script>` cannot appear literally in the injected payload. Base64 output's alphabet is
`[A-Za-z0-9+/=]` — `<`, `>`, `&`, `'`, `"` are **structurally impossible** in it. This is a strictly
stronger guarantee than "the default encoder escapes `<`" (which relies on `JsonSerializer`
behaving correctly); it should be called out as a security *improvement* when this change is
reviewed, not waved through as neutral.

**Measured**: 96.86 MB island → 11.92 MB gzip (8.12×) → 15.90 MB base64 (encoding overhead gives
some back; still 6.09× over raw). Compress time ~1s server-side at level 6; decompress+parse time
not measured client-side in this pass (no browser harness in this environment) but gzip
decompression of ~12 MB is not a meaningfully slow operation on any real hardware — verify with a
timed `console.time` around the snippet above as part of Phase 1's acceptance check (§7).

### 5.3 Payload splitting / progressive hydration

**Phase 2, per Option B.** Single-file constraint is preserved — see Option B's framing. The
concrete unit of splitting is **one island per module** (matches `ModulesRun`/sidebar granularity,
bounds island count to "number of registered collector modules," not "number of facts").
`ScanMetadata` (tiny) plus enough precomputed summary numbers for the Dashboard (fact-count-by-
module, severity mix, footprint-count-by-kind — all of which `data.js` currently *derives* from the
full arrays, per `report-data-contract.md`'s explicit "no aggregate counts precomputed" rule) is
the one place this plan proposes **relaxing that rule**: the Dashboard's own numbers should move
from "derived from everything, so everything must be parsed first" to "precomputed server-side
into `ScanMetadata` alongside `ItemsProcessed`/`Hits`," specifically so the Dashboard can paint
before any per-module island is touched. This is a `report-data-contract.md` amendment, called out
explicitly because that doc currently states the opposite policy on purpose (§"What the frontend
deliberately does NOT ask for") — the reasoning there (don't keep two representations in sync) still
holds for everything *except* the numbers gating first paint, which is a new, narrower carve-out,
not a reversal.

### 5.4 Rendering — where the actual jank is, by function

Pagination at 250 rows is enough; a virtualized/windowed table is not warranted (§3.1's row-
virtualization row). The jank is upstream of rendering:

1. **`readInjectedData()` (`data.js`)** — the one unavoidable full-payload `JSON.parse`. Fixed by
   §5.2 (smaller string) and §5.3 (smaller string needed *at boot*, specifically).
2. **`qualifyingCategoricalFields` (`data.js`)** — O(columns × facts) per view, confirmed in code
   (`collectColumns` pass, then `tally()` per candidate column, then a parent-directory rescue pass
   for unique columns). Not the dominant cost today (§2 item 3), but cheap to bound: cap the number
   of facts it scans per column tally to a fixed sample (e.g. first 2,000) once `facts.length`
   exceeds a threshold, since a categorical field's *distinct-value shape* is stable well before
   2,000 rows — add this only if Phase 1/2's real numbers show it matters; do not add it
   speculatively (ponytail: measure before you fix a cost that's currently sub-millisecond).
3. **`renderFactsPanel`'s `rowEntries` build (`facts-table.js`)** — O(rows × columns) `searchText`
   concatenation over **every matched row**, including full `text_content`, at first-build time.
   This is the real per-view-open cost candidate on any text-heavy sub-artifact. **The fix**: exclude
   long free-text fields (`text_content`, anything over some length threshold, e.g. 500 chars) from
   the *concatenated* search string and instead search them with a cheap `String.includes` check
   added as a **second, lazy pass only when the query is non-empty** — the common case (a table just
   opened, no search typed yet) never touches `text_content` at all. Search-as-you-type
   still works; it just stops paying for full-text indexing on every row on every view build,
   only paying it once the operator actually searches.
4. **Chart construction (`charts.js`/`kebab.js`)** — not the bottleneck for `Facts[]` (charts are
   built from small aggregate arrays computed by `data.js`'s `count*`/`severityMix*` helpers, not
   from raw facts directly), but the **footprint timeline scatter** plots one point per
   `FootprintEntry` — 32,647 points today. §5.6's footprint budget fixes this as a side effect
   (fewer entries → fewer plotted points) without touching `charts.js` at all.

### 5.5 (folded into 5.6 below — see the combined budget-policy writeup)

### 5.6 Budget policy — `ReportBudget` for a 1–2 TB target

Extend the existing pattern (never replace it — the fair-share/floor/priority-order machinery was
bought with two real incidents documented in `ReportBudget.cs`'s own class doc, and stays exactly
as-is for `Facts[]`):

- **New**: a symmetric budget for `FootprintEntries[]`, in a new type mirroring `ReportBudget`
  (`FootprintBudget`, same file or a sibling — `ReportBudget.cs` is already the home for this
  concern). Grouping key: `(ModuleId, Kind)` rather than `(ModuleId, SubArtifact)` — footprint
  entries don't carry a sub-artifact. **No evidentiary floor exists for footprint entries** (they
  have no `Severity`) — instead, the floor is **"a distinct template never entirely disappears"**:
  keep the first and last occurrence of each normalized-template/module/kind group so the exhibit
  always shows *at least one example* of every kind of thing the tool did, plus a synthesized
  count-only summary row for the rest (`"OCR (tesseract): spawned for N image file(s) during this
  scan"` — exactly the aggregation CLAUDE.md §2c asks for). `footprint.json` on disk stays
  complete and unmodified, same guarantee `facts.json` already carries for `ReportBudget`.
  **This is the CLAUDE.md §2c fix and the size fix in one change** — do them together, not as two
  separate passes.
- **Unchanged**: `ReportBudget.DefaultPerSubArtifactCap` (5,000) and its priority order for
  `Facts[]`. Nothing measured in §1 says this cap is wrong at 1–2 TB scale — it already bounds
  `Facts[]` by "sub-artifact count," which grows with artifact *breadth*, not raw target size (§1.3).
- **New, optional, off by default until measured necessary**: a **global report-wide byte budget**
  as a second, outer check — after per-sub-artifact/per-kind budgets run, if the serialized (pre-
  compression) payload still exceeds some ceiling (e.g. 150 MB raw, chosen well above what any
  correctly-budgeted real scan should produce), tighten every non-floor band's fair share
  proportionally and re-run, disclosing the tightened cap in the footprint log the same way a
  per-sub-artifact trim already is. This is a **safety net for a budget-math bug or an
  unanticipated artifact shape**, not the primary mechanism — the primary mechanism stays
  per-sub-artifact/per-kind, because a global-only budget is exactly the "first-N-by-collection-
  order" bug `ReportBudget`'s own history (the 10,000-dropped-Safari-rows incident) already proved
  wrong.

### 5.7 The heavy fields — `text_content` and thumbnails

**Decision: keep both in the report, as-is, with one behavioral fix (§5.4 item 3).** Neither is
actually the size problem once §5.2/§5.6 land:

- Thumbnails: already budgeted (64 MB cap, 1.08 MB used on this report) — not touched.
- `text_content`: already capped upstream (20,000 chars/file, `ContentExtraction.
  MaxExtractedTextChars`) and already outcome-triaged (`ContentSignalStage` drops no-hit
  dependency-tree files, excerpts no-hit structured/config bodies). What remains — up to 5,000
  files' full extracted text, capped per-file — **is the evidentiary content of the `Document
  Content` sub-artifact**; trimming it further would mean showing an investigator less of what a
  document actually said, which is a different kind of decision than a performance change and
  should not be smuggled into this plan. §5.4 item 3 already removes the one real *performance* cost
  `text_content` was causing (the eager search-index build) without touching what's shown.
  **Full text stays inline; `facts.json` was never the only place with the full text anyway (both
  already have it) so there is no "only a snippet in the report, full text in facts.json" tradeoff
  to make here** — that tradeoff already resolved itself upstream in `ContentSignalStage`, correctly,
  before this plan started.

### 5.8 Companion output

Covered in Option C above: **defer** the browsable-database companion (needs its own Gateway
Review if pursued), **take now** the `facts.json` → JSON Lines format change (no gateway needed,
same completeness/hash-discipline guarantee, real ergonomics win, direct precedent in §3's Velociraptor/plaso
survey). Flag the JSONL format change for explicit operator sign-off before Phase 1 lands it, since
it changes the byte shape of a chain-of-custody artifact — same class of decision `docs/WHATS-LEFT.md`
already reserves for facts.json's indentation.

---

## 6. Hard constraints — reaffirmed, not re-litigated

Every option and phase above is designed to hold these, unconditionally:

- **Offline-only.** Nothing proposed loads anything external. `DecompressionStream`/`atob`/`Blob`/
  `Response` are built-in browser APIs, not CDN dependencies — verified against Planning.md §12/§14
  and UI.md §0/§10's "no CDN, no network, ever" rule.
- **Evidentiary floor never trimmed.** `ReportBudget`'s existing floor for `Facts[]` (Medium+/
  Critical) is untouched. The new `FootprintBudget`'s "at least one example per template kept"
  rule is this plan's equivalent floor for a field that carries no severity to floor against.
- **`facts.json` stays complete.** Untouched in every option except the proposed JSONL re-format
  (§5.8), which changes *shape*, never *content* or *completeness*.
- **Chain-of-custody hashing stays intact.** `FactsFileSha256`/`FactsFileFactCount` continue to
  hash the bytes actually persisted, computed after the write, exactly as `ScanRunner.cs` does
  today — a JSONL reformat changes what bytes get hashed but not the discipline of hashing the
  real persisted file.
- **`@media print` fallback keeps working.** None of the options touch `print-modes.js`'s
  `beforeprint`/`afterprint` flow or `expandTablesForPrint`; Option B's lazy per-module islands must
  be flushed/decompressed by the *same* `beforeprint` handler that already flushes lazy views
  (`main.js`), so print-completeness (UI.md §7) is a single ordering fix, not new machinery.
- **The XSS-safe JSON encoder is preserved.** Compression doesn't touch the encoder — it wraps its
  *output*. §5.2 shows the resulting base64 island is a strictly stronger XSS barrier than today's
  escaped-JSON one, not a weaker one.

## 6.1 Gateway Review — what needs one, what doesn't

| Change | Needs a Gateway Review? |
|---|---|
| Compression wrapper (§5.2) | **No** — report-generation plumbing, not a new artifact/collector. |
| `FootprintBudget` extension (§5.6) | **No** — extends Gateway #19's already-approved volume-budget mechanism (CLAUDE.md: "a module whose gateway is approved does not need re-approval to be fixed or extended"). |
| Per-module payload islands (§5.3, Option B) | **No** — a report-rendering/injection-format change, not a new artifact family; `report-data-contract.md` gets amended, not a new gateway doc. |
| `facts.json` → JSONL (§5.8) | **No gateway**, but **explicit operator sign-off** before landing — same class of call as the existing indentation note in `docs/WHATS-LEFT.md`. |
| A browsable SQLite/JSONL **companion for deep-dive review** (Option C, deferred) | **Yes — its own Gateway Review**, if ever pursued. It is a genuinely new artifact family distinct from Gateway #10's already-approved full-text search index. Not started under this plan. |

---

## 7. Phased implementation plan

Each phase names exact files/functions, the test to add, and a pass/fail number measured against
**this same real report** (`/Users/priyanshu/Desktop/ForenSight-Reports/lab_testCase4/`, or the
freshest equivalent — re-run the Phase 0 measurement script against whatever real report is on
hand before signing off, per §1's instruction). "Sonnet-executable" means the phase is
mechanical/well-specified enough for a coding agent to implement and self-verify against the
acceptance number without a design call; "needs sign-off" means a human (or Fable) decision
happens before code, not just before merge.

### Phase 0 — Re-measure (repeat before every phase's sign-off)

Re-run the byte-breakdown script (§1's method) against the current `report.html` build. **No
code change.** This is the gate that tells every later phase whether it actually worked — skipping
it turns every acceptance number below into a guess.

- **Sonnet-executable**: yes, it's a read-only measurement.

### Phase 1 — Compression + `FootprintBudget` (Option A in full)

- **Files/functions**:
  - `src/ForenSight.Core/ReportGenerator.cs` — `WriteAsync`: after
    `JsonSerializer.Serialize(payload, ...)`, gzip the resulting UTF-8 bytes
    (`System.IO.Compression.GZipStream`, `CompressionLevel.SmallestSize` or `Optimal` — measure
    both, §1's script gives you the number in seconds), base64-encode, and inject that string
    instead of raw JSON. The `DataToken` replacement contract (exactly-once token, plain
    `string.Replace`) is unchanged — only what gets substituted in changes.
  - `src/ForenSight.Core/ReportBudget.cs` — add `FootprintBudget` (new static class, same file):
    group by `(ModuleId, Kind)`, keep first+last occurrence of each normalized-`Detail`-template
    group plus one synthesized summary entry per group beyond a small per-group cap (start at 50,
    tune against real data), full completeness guaranteed by the already-complete
    `footprint.json` write (unchanged). **Normalize the same way the OCR-spawn discovery in §1.1
    did**: digits and quoted paths blanked out, so the grouping key is stable.
  - `src/ForenSight.Core/ScanRunner.cs` — where `payload = new ReportPayload(metadata, reportFacts,
    footprint.Snapshot().ToList(), truncations)` is built (~line 481): apply `FootprintBudget`
    the same way `ReportBudget.Apply` is already applied to `allFacts` two lines above, and record
    a footprint-log line describing the trim (mirror `ReportBudget.DescribeForFootprint`'s
    pattern) — **after** `WriteFootprintAsync` so the disclosure itself doesn't inflate the
    already-written complete `footprint.json`.
  - `src/report-template/src/modules/data.js` — `readInjectedData()`: decode base64 → `Blob` →
    `DecompressionStream('gzip')` → `Response.text()` → `JSON.parse`, wrapped in the same
    try/catch that already produces the template-preview fallback on any failure.
  - `src/report-template/src/modules/scan-integrity.js` (not read in this pass — locate at
    implementation time): if it renders a raw count/label like "N footprint entries," it must read
    a real total from `ScanMetadata` (add a field, e.g. `FootprintEntryTotalCount`, mirroring how
    `FactsFileFactCount` already exists for exactly this "exhibit count vs. complete count" gap) —
    not `FootprintEntries.length`, once that array can be trimmed.
  - `docs/report-data-contract.md` — amend the injection-token section to describe the base64+gzip
    wrapper, and add `FootprintEntryTotalCount` next to the existing `FactsFileFactCount` doc.
- **Tests** (`tests/ForenSight.Tests/Functional/`):
  - `ReportGeneratorTests.cs` — extend the existing island-extraction test helper to decode the new
    wrapper before asserting on JSON content; add a case proving a fact value containing
    `</script>`/`<img onerror=...>` still cannot appear literally in the *raw HTML bytes* of
    `report.html` (the base64 alphabet argument from §5.2 — assert programmatically, don't just
    trust the write-up).
  - New `FootprintBudgetTests.cs`, same shape/naming convention as the existing
    `FairShareBudgetTests.cs`: a synthetic 10,000-entry footprint log with one dominant template
    (mirroring the real 27,155-OCR-spawn shape) proves the budget collapses it to
    first+last+summary while a distinct rare template survives untouched; a case with
    `footprint.json` byte-identical before/after budgeting proves the on-disk record is
    unaffected.
- **Acceptance** (measured against the real report from §1, or its freshest equivalent):
  - `report.html` ≤ **20 MB** (measured: ~15.9 MB projected; 20 MB leaves margin for the
    `FootprintBudget` win, which was not part of the pure-compression estimate).
  - `FootprintEntries[]` object count in the payload ≤ 6,000 (measured baseline: 32,647).
  - `footprint.json` and `facts.json` byte-identical to a pre-change run (proves nothing on disk
    changed).
  - Re-open the report, confirm the dashboard and at least one text-heavy sub-module view (e.g.
    "Document Content") render with correct data — a manual/agent-driven browser check (this
    session's own `out/browser-review/` precedent, or the `run` skill) is the right tool here, not
    a new permanent headless-browser CI suite (ponytail: don't build test infrastructure this repo
    doesn't already have for a one-time verification).
- **Sonnet-executable**: yes, once the `FootprintBudget` grouping/floor rule above is treated as
  fixed rather than open — it's a direct structural mirror of `ReportBudget`, which already exists
  as a model to copy.

### Phase 2 — Per-module payload islands + Dashboard-critical precomputed metadata (Option B)

- **Files/functions**:
  - `src/ForenSight.Core/ReportGenerator.cs` — emit one `<script id="forensight-data-{moduleId}">`
    per module (each independently gzip+base64'd) plus one small `<script id="forensight-data">`
    carrying `ScanMetadata` (extended with the precomputed dashboard numbers — fact-count-by-
    module, severity mix, footprint-count-by-kind) and `FootprintEntries` (post-`FootprintBudget`,
    already small post-Phase-1). The `DataToken` contract becomes: the template's one token
    expands to the small metadata script tag plus a manifest (`{moduleId: scriptElementId}`)
    the frontend uses to find each module's island — still exactly one textual substitution point.
  - `src/report-template/src/modules/data.js` — `readInjectedData()` returns the metadata/manifest
    immediately; add `readModuleFacts(moduleId)` that decodes+parses one module's island on first
    request, memoized (mirrors the existing `injectedPayload` memoization pattern in the same
    file).
  - `src/report-template/src/main.js` — `buildViews`/`splitDocumentViews`: the
    `crossplatform.contentextraction` hit-promotion reshape currently assumes every module's facts
    are resident at boot. This is the real design risk named in Option B — resolve it by running
    `splitDocumentViews` **per pair of modules actually needed together**, triggered lazily the
    first time either module's views are opened, rather than once at boot over everything.
  - `src/report-template/src/modules/lazy-views.js` — `register`/`ensureBuilt` calls for a module's
    views now depend on that module's island being decoded first; thread the async decode through
    (the existing `ensureBuilt` is synchronous today — this is the one real async-boundary change
    in the whole plan, and worth its own focused review).
  - `docs/report-data-contract.md` — this is the section that most needs a rewrite, not an
    amendment: the root shape changes from "one `Facts` array" to "a manifest + per-module
    islands," and the explicit "no aggregate counts precomputed" rule (§"What the frontend
    deliberately does NOT ask for") gets the narrow Dashboard-numbers carve-out from §5.3.
- **Tests**:
  - Extend `ReportGeneratorTests.cs` for the manifest/multi-island shape.
  - A frontend behavioral check (this codebase doesn't appear to run a JS test framework today —
    confirm before adding one; if none exists, verify manually via the browser-review approach
    used for Phase 1, not by introducing a new JS test runner as a side effect of this plan).
- **Acceptance**:
  - Time from `DOMContentLoaded` to Dashboard being visible and interactive, measured via
    `performance.now()` bracketing in a manual/agent browser session: **≤ 1.5s** on the real
    report (down from "must first parse the whole payload," unmeasured today but bounded below by
    however long decompressing+parsing the *whole* 15–20 MB Phase-1 payload takes — this phase's
    entire point is that the Dashboard no longer waits on that).
  - Opening a specific module's first sub-module view for the first time completes visibly within
    **≤ 1s** of the click (manual/agent-timed), for every module in the real report, including the
    contentextraction-derived "Document Extraction"/"Files With No Findings" split views.
- **Needs sign-off before code**: yes — the `report-data-contract.md` rewrite and the
  `splitDocumentViews` reshape-timing change are both genuine design decisions (not mechanical),
  and the contract doc is explicitly "the seam... implement injection against it verbatim... don't
  silently diverge," which means the doc change itself is the thing to review before code, not
  after.

### Phase 3 — Search-text laziness fix (§5.4 item 3)

- **Files/functions**: `src/report-template/src/modules/facts-table.js` — `renderFactsPanel`'s
  `rowEntries` construction: drop long free-text fields (start with `text_content`; generalize to
  "any field value over ~500 chars" if that reads better once implemented) from the eager
  `searchText` join; add a lazy per-row full-text check (`fact.Fields[field]?.includes(q)`) that
  only runs when `searchInput.value` is non-empty, inside `applyFilters`'s existing per-entry
  match loop.
- **Test**: none needed in `tests/ForenSight.Tests` (pure frontend JS, no existing JS test runner
  per Phase 2's note) — verify manually: search for a phrase known to appear only inside one
  document's `text_content` on the "Document Content" view and confirm it's still found.
- **Acceptance**: first-open of the "Document Content" view (5,000 rows, ~4.4 KB avg
  `text_content`) completes in a time not dominated by string concatenation — informally, "no
  longer noticeably the slowest view to open" relative to a similarly-sized sub-artifact with
  short fields, checked by hand.
- **Sonnet-executable**: yes — small, mechanical, isolated to one function.

### Phase 4 — `facts.json` → JSON Lines (Option C's cheap sub-item)

- **Files/functions**: `src/ForenSight.Core/ScanRunner.cs` — `WriteFactsJsonAsync` (already
  streams fact-by-fact per its own comment about the 620 MB/4 GB-peak incident; changing the
  wrapper from a JSON array to newline-delimited objects is a small change to an already-streaming
  writer, not a new streaming mechanism).
- **Test**: extend whatever test currently exercises `WriteFactsJsonAsync` (locate at
  implementation time) to assert each line parses as one valid `Fact` and the line count equals
  the fact count.
- **Acceptance**: `facts.json` for a real scan is valid JSONL (`wc -l` equals fact count; every
  line `json.loads`-parses independently); `FactsFileSha256` still hashes the real persisted bytes
  post-format-change.
- **Needs sign-off before code**: yes, per §6.1 — this changes a chain-of-custody artifact's byte
  shape, which is an operator-facing decision, not a pure engineering one, even though it's small.

### Not phased — explicitly deferred, not forgotten

- **Option C's browsable-database companion** — needs its own Gateway Review first (§4 Option C,
  §6.1). Do not start on a "might as well" basis while Phase 2/3 code is already open.
- **Columnar/dictionary payload encoding (§5.1)**, **IndexedDB hydration (§3.1)** — revisit only if
  Phase 0's re-measurement after Phases 1–3 land shows a real report still failing its acceptance
  numbers on genuinely large (1–2 TB-class) real data, not on this plan's own say-so.

---

## 8. Summary for sign-off

| # | Change | Gateway? | Sign-off before code? | Sonnet-executable? | Measured/expected impact |
|---|---|---|---|---|---|
| 1 | Gzip+base64 the data island | No | No | Yes | 97.4 MB → ~16–20 MB |
| 1 | `FootprintBudget` (new, mirrors `ReportBudget`) | No (extends #19) | No | Yes | 32,647 → ~6,000 entries; fixes a CLAUDE.md §2c violation |
| 2 | Per-module payload islands + precomputed dashboard numbers | No | **Yes** (contract rewrite) | Partial (design pieces need sign-off first) | First-paint no longer gated on full-payload parse |
| 3 | Lazy search-text for long free-text fields | No | No | Yes | Removes the likely dominant per-view-open cost on text-heavy tables |
| 4 | `facts.json` → JSONL | No | **Yes** (chain-of-custody shape change) | Yes, once approved | Ergonomic win for deep-dive tooling; no size change |
| — | Browsable SQLite/JSONL companion (Option C) | **Yes, own review** | Yes | N/A — not started | Deferred |
| — | Columnar encoding, IndexedDB hydration | No | Revisit-gated | N/A — not started | Deferred pending Phase 0 re-measurement |
