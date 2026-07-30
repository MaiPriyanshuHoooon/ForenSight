# Gateway #17 — GUI Live-Scan Facts Grid

> **Status:** ✅ GATEWAY APPROVED — 2026-07-31, **Option C** (poll the existing ephemeral fact store on a
> timer from `LiveScanViewModel`, rather than retrofitting ~20 already-gated collectors for per-item
> push). Locked decisions in §5.2 below. **Implementation deliberately HELD** — user has queued build
> order #16 → #17 → #18 and asked to hold all coding until told to start.
>
> Inherits the locked decisions of Gateways #1–#16 and does not re-argue them: **read-only + zero
> footprint**, **collectors emit facts / analyzers score**, **ephemeral in-memory store**, **CLI-first,
> GUI-as-thin-shell** (`CLAUDE.md`), and Gateway #13's already-built `FactFilter`/`SmartMatch` engine. This
> gateway touches **only the Avalonia GUI's live-scan view model and its binding to the existing scan
> engine** — it adds no new target reads, no new collector, no new analyzer, and no new persistence. It is
> the named PREREQUISITE for wiring Gateway #13's Filter Search into the GUI (`docs/DEFERRED-FEATURES.md`
> Gateway #13 section) and a likely dependency for #16's GUI-side Critical Hits surfacing.

---

## 0. What this is (and what it is NOT)

| Already exists | This gateway |
|---|---|
| `ObservableCollection<string> LogLines` — a scrolling text log of phase transitions and counters (`LiveScanViewModel.cs`) | An `ObservableCollection<Fact>`-class binding that surfaces **structured findings** (module, sub-artifact, severity, key fields) live, in a real data-grid control |
| `ProgressBroadcaster` streaming `ScanProgress(Phase, ItemsProcessed, Hits)` — three numbers, no `Fact` payload | A path for actual `Fact` records (already flowing into the ephemeral `EphemeralFactStore` today) to reach the GUI process's bound collection **during** the run, not only after `ScanRunner.RunAsync` returns |
| Post-scan `facts.json` + the static HTML report's fact table (built, works, includes Gateway #13's Filter Search) | The **live, in-scan** equivalent inside the desktop app itself |

**Hard scope line:** this is a view-layer/data-flow wiring gap, not a new collector, analyzer, or store.
Every `Fact` this grid will ever show is one the engine already produces and already writes to
`facts.json` — this gateway only decides *how and when* the GUI process gets to see them before the scan
finishes. It is **not** a request to build a new filter box (that engine and UI already exist server-side
per Gateway #13 and are explicitly deferred-not-wired here — see §5), and **not** a request to change what
any collector collects.

## 1. Current GUI live-scan state (the gap, read from the actual code)

Read directly from `src/ForenSight.Core/ProgressBroadcaster.cs`, `src/ForenSight.Core/ScanRunner.cs`,
`src/ForenSight.Core/ICollectorModule.cs`, `src/ForenSight.Core/EphemeralFactStore.cs`, and
`src/ForenSight.Gui/ViewModels/LiveScanViewModel.cs` / `ModuleSelectionViewModel.cs` / `ScanSession.cs`:

1. **`ProgressBroadcaster` carries no `Fact` payload at all.** Its `ScanProgress` record is exactly three
   fields — `Phase`, `ItemsProcessed`, `Hits` — deliberately indeterminate counters (Planning.md §13.2:
   "no fake percentages, no artificial delays"). `LiveScanViewModel.OnProgressUpdated` turns each snapshot
   into one more `LogLines` string. There is no existing "fact observed" event anywhere in Core today —
   this is not a case of an unused stream the GUI merely forgot to subscribe to.
2. **`ICollectorModule.CollectAsync` returns `Task<IReadOnlyList<Fact>>`** — one full batch, handed back
   only when the WHOLE collector finishes. Every currently-built collector (Gateways #1–#15, ~20 files)
   accumulates its own list internally and returns it once at the end; none of them call out per-item as
   they walk the filesystem/registry/etc. True "one row appears the instant it's found" streaming does not
   exist at the collector-contract level today.
3. **`ScanRunner.RunAsync`'s own loop already has two real batch-completion points**, independent of any
   collector change: `foreach (var module in modules) { var facts = await module.CollectAsync(...); store.Add(...) }`
   (one boundary per collector module), and the analyzer loop right after it — `foreach (var analyzer in
   analyzers) { var findings = await analyzer.AnalyzeAsync(...); store.Add(...) }` (one boundary per
   analyzer, and there are several: keyword/hash, encryption/FDE, live-IoC severity, etc.). Nothing calls
   out of these loops today except the counters — but the loop STRUCTURE already gives module-grained
   checkpoints without touching a single collector/analyzer file.
4. **`EphemeralFactStore` is entirely local to `ScanRunner.RunAsync`** — `using var store = new
   EphemeralFactStore();` is created, filled, and disposed inside that one method call. No reference to it
   escapes to the caller (GUI or CLI) while the scan is running; `store.All()` / the Gateway #13
   `store.Filter(query)` are only reachable after the method returns the finished `ScanRunResult`, or by
   an already-materialized `IReadOnlyList<Fact>` at the very end. The store has no change event either
   (`Add` is a plain synchronous SQLite insert).
5. **The GUI's own wizard is single-collector today.** `ScanSession.SelectedModule` is singular and
   `ModuleSelectionViewModel.SelectedModule => Modules.FirstOrDefault(m => m.IsEnabled)?.Module` — exactly
   one collector module runs per GUI scan today (the CLI supports the multi-module `IReadOnlyList<
   ICollectorModule>` overload; the GUI doesn't expose that yet). This matters for granularity: a
   "per-collector-module" checkpoint would, in the CURRENT GUI, fire exactly once (a single large lump at
   the Collection→Analysis boundary); the several sequential analyzers are what actually give step-wise,
   watchable filling during a GUI run today.
6. **Gateway #13's `FactFilter`/`SmartMatch` engine is OS-agnostic, store-backed, and already proven**
   (`FactFilterTests`, the CLI `triage filter` verb, the report's Filter Search view) — it operates on any
   `IReadOnlyList<Fact>` handed to it. Nothing about it needs to change to eventually filter a live GUI
   grid; it is waiting on exactly the grid this gateway is about.

## 2. How tier-one tools handle it

| Tool | Live, in-progress results view during acquisition? | Notes |
|---|---|---|
| **Magnet OUTRIDER** | **Partial** — OUTRIDER's whole design center is speed-to-verdict ("urgent banner"/hit-first triage), not a row-by-row live grid. It shows scan progress and surfaces **hits** (keyword/hash/CSAM matches, encrypted-volume flags) as they're found during the pass, but the deep per-artifact browsing/results grid is the **post-scan review** screen, not a row-per-file live feed. See §3. |
| **KAPE** | **No live grid.** KAPE is collect-then-parse: it runs targets/modules to completion, then the reviewer opens the CSV/JSON output in a separate tool (classically Eric Zimmerman's Timeline Explorer) *after* the collection finishes. There is no in-KAPE live results view at all. |
| **Velociraptor** | **Yes, closest OSS analog.** Hunts/flows stream results back to the server continuously; the GUI's Notebook/flow view shows a results table that fills in as clients report, and **event artifacts run continuously and stream results live** to the table. This is genuinely the "rows appear as they're found" pattern. |
| **FTK / EnCase / AXIOM** | **No — post-index review only.** These are index-then-browse tools: the examiner waits for indexing/processing to complete (a progress bar, not a fact table), then reviews in a fully-built case database. There is no partial-index live grid during the index pass itself. |
| **Autopsy** | **Partial.** Autopsy's ingest runs modules in the background while the case tree/result viewer is already open, so completed artifacts (e.g., a keyword hit, a recovered file) DO appear in the tree as ingest modules finish with them — closer to Velociraptor's pattern than FTK's, though ingest-module-level, not per-file. |

**Pattern:** a genuinely per-item live grid during acquisition is the exception, not the norm, among
tier-one triage tools — Velociraptor is the one built for it (event-driven collection was its design
goal); FTK/EnCase/KAPE are honestly index/collect-then-browse. OUTRIDER sits in between: fast **hit**
surfacing during the scan, full browsing after.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER's whole product philosophy is triage *speed to a verdict*, not exhaustive live review on-scene —
the design bet is "tell the officer in under a minute whether this device is worth seizing," not "let the
officer browse every file as it's hashed." That maps to a **hit-first, not fact-first** live posture:
during the pass, what surfaces prominently is the small set of things that matter (keyword/hash/CSAM
matches, an encrypted volume, a crypto wallet file) — not a scrolling table of every innocuous
`SystemContextMetric` fact ForenSight's collectors also emit (installed apps, Wi-Fi list, install date,
etc.). Full per-artifact browsing is the **post-scan** review screen.

This is directly relevant to scoping THIS gateway honestly: a live grid that dumps every collected fact —
`SystemContextMetric` and `ThreatAnomaly` alike — the instant it lands is closer to Velociraptor's
"show me everything" posture than OUTRIDER's "surface what matters, fast" posture. Both are legitimate UX
choices and this gateway does not have to pick between them exclusively (a full grid with severity as a
sortable/filterable column, defaulting to showing everything, gets you both — an examiner can already see
`Hits` climbing in the counters today and would naturally want to jump straight to the `ThreatAnomaly`/
Critical rows once the grid exists). But it is worth flagging plainly: **the ask in this gateway ("bind
every Fact object as it streams in") is closer to Velociraptor's design point than OUTRIDER's**, and the
sibling Gateway #16 (Critical Hits UI) is the piece that would actually deliver OUTRIDER's hit-first
posture on top of whatever this gateway builds. This gateway is infrastructure; #16 is (likely) the
OUTRIDER-flavored consumer of it.

## 4. Cross-cutting architecture constraints (apply to every option)

- **Read-only / no timestamp mutation / no shell concat / runtime OS gating** — structurally inapplicable
  to every option below. This gateway adds **zero new target reads**: every `Fact` it would ever display
  is already produced by an already-approved, already-built collector or analyzer. Nothing here opens a
  new handle on the target system.
- **Honest footprint disclosure** — this gateway changes **nothing** in the footprint log. It is a
  pure in-process GUI wiring change (view model → view binding); it does not add a single new OS-level
  trace (no new prefetch/USBSTOR/registry touch) beyond what already exists from running the GUI
  executable itself, which is already disclosed elsewhere.
- **Ephemeral state only** — the GUI-side `ObservableCollection<Fact>` this gateway would add is itself
  ephemeral: it lives only for the duration of the wizard session and is cleared by `ScanSession.Reset()` /
  `LiveScanViewModel.Start()`'s existing `LogLines.Clear()`-style reset, same as today. Nothing new
  persists to disk; the only durable write remains `--output`'s `facts.json`/`report.html`.
- **Offline-first** — trivially satisfied; this is in-process binding between two parts of the same
  running executable, no network involved in any option.
- **CLI-first / no divergent code paths (`CLAUDE.md`)** — the discipline here is not "add a new CLI verb"
  (a headless CLI process has no GUI to feed live rows to, so there's nothing to make CLI-invocable that
  isn't already). The discipline is: **the GUI must bind to the same `Fact` records the CLI's `facts.json`
  already emits, not invent a GUI-only shape.** All three options below satisfy this — none of them touch
  the `Fact` record or add a GUI-specific data model; they only change *when* the GUI process gets to read
  facts that already exist in the identical shape the CLI writes.
- **UI.md — no `backdrop-filter` on live-updating surfaces.** A facts grid that fills in during an active
  scan is exactly the class of surface UI.md calls out ("log stream, running counters, progress panel") as
  requiring a solid-ish fill, not glassmorphic blur — for performance, not aesthetics. This applies
  regardless of which option below is chosen and regardless of which control (`DataGrid`, `ListBox`,
  `ItemsRepeater`) ends up rendering it.
- **Genuinely indeterminate progress (UI.md / Planning.md §13.2)** — a live row count is a REAL count of
  facts materialized so far (exactly like `ItemsProcessed` today), never framed as "X of Y" against an
  unknown total. No option below should imply a known eventual fact count.
- **The 20k-fact HTML-report ceiling is a DOM problem, not a data-volume problem — don't over-correct.**
  `docs/DEFERRED-FEATURES.md`'s "eager detail-row DOM at ~18k+ facts" ceiling is specific to the static
  HTML report materializing one `<tr>` per fact directly in the browser DOM with no virtualization. A
  native Avalonia `DataGrid`/virtualized list does NOT have that ceiling by construction (UI-virtualized
  controls only realize on-screen rows) — the real lesson to carry over is narrower: **don't marshal
  thousands of individual `Dispatcher.UIThread.Post` + `ObservableCollection.Add` calls one-by-one**, which
  is its own, unrelated UI-thread-storm risk regardless of the rendering control's virtualization.

## 5. Architectural options

### Option A — Module/analyzer-boundary event, threaded through the existing `ScanRunner` loops
Add a lightweight event (sibling to `ProgressBroadcaster`, e.g. `FactsObserved(IReadOnlyList<Fact> batch,
string sourceModuleId)`) fired from the two loop points that already exist in `ScanRunner.RunAsync` —
right after each collector's `CollectAsync` batch is added to the store, and right after each analyzer's
`AnalyzeAsync` batch is added. `LiveScanViewModel` subscribes and bulk-appends each batch to a new
`ObservableCollection<Fact>` on the UI thread (one `AddRange`-style bulk op per batch, not per-item).
- ➕ **Zero changes to any of the ~20 already-built collector/analyzer files** — the checkpoint already
  exists in `ScanRunner`'s loop structure, this only taps it. Cheapest, safest diff. Naturally batches at
  module granularity (no per-item UI-thread storm).
- ➕ Reuses the exact `Fact` shape the CLI already emits — no new data model.
- ➖ Granularity is coarse for a single-collector GUI scan: the one collector's entire result set lands as
  ONE lump at the Collection→Analysis boundary (could be thousands of rows appearing at once — needs a
  virtualized control, not per-item animation, to stay smooth), with only the *analyzer* stage giving
  genuine step-wise fill-in. Multi-collector scans (if/when the GUI wizard grows multi-select) would look
  much better under this option immediately, for free.

### Option B — True per-item collector callback (`IProgress<Fact>`-style hook on `CollectionContext`)
Add an optional callback (e.g. `context.OnFactCollected`) that a collector MAY invoke at its actual point
of discovery, in addition to (or instead of) accumulating into the list it returns. `ScanRunner` forwards
each callback invocation to the GUI (coalesced/throttled, e.g. batched every ~100 ms or every N facts, to
avoid a UI-thread storm).
- ➕ The only option offering genuine "row appears the instant it's found" fidelity, closest to
  Velociraptor's live-streaming pattern.
- ➖ **Invasive**: to get real value, each of the ~20 already-built, already-tested, already-gated
  collectors would need updating to call the new hook at its actual enumeration point instead of just
  filling a list — a nontrivial retrofit across Gateways #1–#15's collector fleet, each of which has its
  own approved gateway and passed test/review/audit gates already. Backward-compatible (old collectors
  keep working, just don't stream), but "keeps working but doesn't get the feature" for most collectors
  until each is individually revisited is a large tail of follow-up work for a GUI-only ask. Over-engineered
  for what this gateway needs right now — YAGNI against the actual current single-collector GUI wizard.

### Option C — GUI polls the store snapshot (`EphemeralFactStore.All()` / Gateway #13's `Filter`) on an interval — RECOMMENDED
Give `ScanRunner.RunAsync` an optional externally-supplied `EphemeralFactStore` (or expose a `Peek()`
accessor) instead of always constructing one locally-scoped and disposed inside the method. While
`IsRunning`, `LiveScanViewModel` polls the store on a `DispatcherTimer` (e.g. every 300–500 ms) and
**bulk-replaces** the bound `ObservableCollection<Fact>` with `store.All()` (or, later, `store.Filter(
currentQuery)` — Gateway #13's engine unchanged, just given a live target to run against).
- ➕ **Smallest real surface change**: one optional constructor/parameter on `ScanRunner`, a timer in the
  GUI — nothing in any collector, analyzer, or the `Fact`/`ICollectorModule` contracts moves at all.
- ➕ Naturally batches by construction (interval-based bulk refresh, not per-item `Add` calls) — sidesteps
  the UI-thread-storm risk without any extra coalescing logic to write or test.
- ➕ Reuses Gateway #13's `EphemeralFactStore.Filter(query)` directly and for free: swapping `All()` for
  `Filter(currentQuery)` in the same poll tick is the ENTIRE remaining work to wire the smart filter into
  the GUI later — this option is what makes that follow-up a one-line change instead of new plumbing.
- ➕ Works identically regardless of whether the GUI wizard stays single-collector or later grows
  multi-select — the store already accumulates across every module in a run either way.
- ➖ Polling, not push — a genuine new fact can lag up to one interval behind its actual collection instant
  (bounded, tunable, and irrelevant at typical single-collector-module scan durations). Requires the store
  to outlive `RunAsync`'s previously-private scope (a real but small lifetime change — the store already
  gets `Dispose()`d at the same point either way, just by the caller instead of internally).

## 5.1 Recommendation

**Adopt Option C.** It is the smallest real change — one optional store hand-off out of `ScanRunner`, a
poll timer in `LiveScanViewModel` — and it touches zero already-built, already-gated collector or analyzer
files (Option B's every-collector retrofit is disproportionate to what a GUI-only grid needs today, and
fights the "approval for one module does not carry over to the next" discipline by implicitly re-opening
~20 already-approved modules). It also directly sets up Gateway #13's deferred GUI wiring as a near-free
follow-up (swap `All()` for `Filter(query)` in the same poll tick) without doing that wiring as part of
THIS gateway's diff — keeping this gateway's scope to "the grid exists and is bound," matching how #13 was
itself scoped. Option A is the fallback if polling latency proves objectionable in practice; it is not
wrong, just a larger diff for a benefit (module-grained push vs. a 300–500 ms poll) that doesn't matter at
this tool's actual per-collector run durations.

**Recommended locked shape (for approval), matching the "Locked decisions" pattern of prior gateways once
approved:**
1. `ScanRunner.RunAsync` accepts an optional store hand-off so its lifetime can outlive one call, OR
   exposes a `Peek()`-style read accessor callable while the run is in progress — CLI callers are
   unaffected (they never provide/read it).
2. `LiveScanViewModel` adds an `ObservableCollection<Fact>` populated by a `DispatcherTimer` poll (bulk
   replace, not incremental diff, to start — simplest correct thing) while `IsRunning`.
3. The grid itself: a real data-grid control (module · sub-artifact · severity · key fields), **no
   backdrop-filter** (UI.md live-surface rule), sortable by severity as the one concession toward
   OUTRIDER's hit-first posture without building #16's dedicated banner here.
4. Gateway #13's `FactFilter`/`SmartMatch` wiring stays **explicitly deferred** to a follow-up once this
   grid exists — not part of this gateway's approval ask, per Q3 above.
5. Reused as-is by #16 if its GUI-side critical-hits surfacing wants it: the same `ObservableCollection<
   Fact>` filtered to `Severity >= High` is a different bound view over the identical collection, not a
   new mechanism — noted here for #16's own gateway to decide, not designed here.

## 5.2 Locked decisions (approved 2026-07-31)

1. **Option C adopted** as recommended §5.1.
2. `ScanRunner.RunAsync`'s `EphemeralFactStore` lifetime is handed out (or exposes a `Peek()`-style
   read accessor) so the GUI can poll during an in-progress run; CLI callers unaffected.
3. `LiveScanViewModel` gets an `ObservableCollection<Fact>`, populated by `DispatcherTimer` bulk-replace
   polling (not incremental diff) while `IsRunning` — simplest correct thing first.
4. Real data-grid control (module · sub-artifact · severity · key fields), **no `backdrop-filter`**
   (UI.md's live-surface rule), sortable by severity.
5. Gateway #13's `FactFilter`/`SmartMatch` GUI wiring stays **explicitly deferred** to a follow-up once
   this grid exists — not part of this gateway's build.
6. This grid (or a `Severity >= High`-filtered view over the same collection) is available for #16's
   GUI-side critical-hits surfacing if #16 wants it — #16's own gateway decides that, not designed here.

Build sequencing: this is queued **second** of the three 2026-07-31 gateways (#16 → #17 → #18) — #16
does not block starting this one, but the recommended overall order builds #16 first.

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
