# Gateway #16 — Critical Hits UI + Thumbnail Previews

> **Amended 2026-11-12** — Medium+ scope, uncapped `thumbs/` folder, 500 inline. See the amendment section at the end.

> **Status:** ✅ GATEWAY APPROVED — 2026-07-31, **Option B** (post-analyzer/pre-write thumbnail pass,
> A1 severity-badge fix bundled as the first deliverable). Locked decisions in §6.1 below.
> **Implementation deliberately HELD** — user has queued build order #16 → #17 → #18 and asked to
> hold all coding until told to start; do not write code from this approval alone.
>
> Inherits the locked decisions of Gateways #1–#15 and does not re-argue them: the **collectors-emit-
> facts / analyzers-score** split, **read-only + zero-footprint**, **offline-first / no CDN / single
> embedded `template.html`**, the **ephemeral in-memory store**, and the **CLI-first, GUI-as-thin-shell**
> rule. This gateway does not collect anything new — it is a **report-rendering layer** over `Fact`s the
> scan already produced, plus one small new backend step (thumbnail generation) that runs strictly
> **after** analyzers assign severity and **before** the JSON payload is written.

---

## 0. What this is (and what it is NOT)

Right now every fact — a routine OS metric and a `Severity.CriticalFde` active-encryption hit alike —
lands as one more row in the same long facts table. There is no "look here first" surface, and no
visual preview for a flagged file that happens to be an image. This gateway adds a dedicated **Critical
Hits** view that (1) filters the report down to only the highest-severity findings, and (2) renders an
actual thumbnail for any flagged file that is an image.

| Capability | Status | Relationship to this gateway |
|---|---|---|
| `Fact.Severity` (4-tier enum: Low/Medium/High/CriticalFde/CriticalIoc) | ✅ **exists in the type system** (`ForenSight.Core/Fact.cs`) | The field this view reads. Not new. |
| Analyzers that already emit High/Critical severity (Gateway #4 hash/keyword, #5 encryption/FDE, #6 live IoC) | ✅ built | The **source data**. This gateway adds no new analyzer. |
| Report severity chart reading `Fact.Severity` correctly | ❌ **NOT true today** — reads `Classification` instead (bug **A1**, see §1.2) | A **hard prerequisite** for this view — see the bundling call below. |
| Filter Search (Gateway #13) — ad-hoc, user-typed, searches ALL facts by substring/token | ✅ built | A **sibling, not this feature**: Filter Search is opt-in and general; Critical Hits is **automatic, always-on, and severity-scoped only** (High/CriticalFde/CriticalIoc). The two views can co-exist and even share DOM/badge helpers, but neither replaces the other. |
| A full "Media Explorer"-style gallery of **every** image on the target, hash-stacked, sortable, EXIF-annotated (AXIOM's actual Media Explorer scope) | ❌ **NOT this gateway** | Explicitly out of scope here — see Option C in §5. This gateway thumbnails only images attached to an **already-flagged High/Critical fact**, not every image the scan ever touched. |

### 0.1 Which existing facts actually qualify (grounds this in real data, not a hypothetical)

A thumbnail needs two things on a fact: `Severity ∈ {High, CriticalFde, CriticalIoc}` **and** a `path`
field resolving to a real image file. Checked every analyzer that assigns severity today:

| Source | Emits | Has a `path` field? | Thumbnailable? |
|---|---|---|---|
| `KeywordHashAnalyzerModule` (Gateway #4) — hash-set matches | `Severity.High`/`Medium` | ✅ `["path"] = hit.FilePath` | **Yes**, if the matched file is an image |
| `KeywordHashAnalyzerModule` — YARA hits | `Severity.High` | ✅ `["path"]` copied from the source fact | **Yes**, if image |
| `EncryptionSeverityAnalyzer` (Gateway #5) — EFS-encrypted file / encrypted archive | `Severity.High` | ✅ `["path"] = path` | **Yes** by extension, but the decode will (correctly) fail — see §4.6 |
| `EncryptionSeverityAnalyzer` — active FDE / on-disk FDE signature / running encryptor | `Severity.CriticalFde` | ❌ volume- or process-level, no single file | **No** — not a file-level finding, nothing to preview |
| `LiveIocAnalyzer` (Gateway #6) — established process/socket/persistence IoC match | `Severity.CriticalIoc`/`High` | ❌ process/connection facts, not files | **No** — not previewable, the Critical Hits row still surfaces (severity + description), just with no thumbnail slot |
| Encrypted-Content Sweep (Gateway #14, **drafted, not approved yet** — not a dependency of this gateway) | would emit `Severity.High` for format-flagged encrypted files | ✅ `path` | **Yes** by extension match, decode fails by design (it's encrypted) — same graceful-placeholder case as above |

**Takeaway:** not every Critical Hits row gets a thumbnail, and that is correct behavior, not a gap —
process/socket/volume-level findings have no single file to preview, and an encrypted file that happens
to have an image extension has no decodable image content. The view must degrade every non-image /
non-decodable row to a plain badge-only row, never a broken `<img>` or a thrown exception.

### 0.2 The A1 severity-render bug — flagged, not silently absorbed

`docs/DEFERRED-FEATURES.md` (confirmed real, "owner = future report-frontend round"): the report's
severity chart and `facts-table.js`'s classification badge both read `Fact.Classification`
(`SystemContextMetric`/`ThreatAnomaly`), **not** `Fact.Severity` — so `CriticalFde`/`CriticalIoc`/
`High`/`Medium` all currently render as a generic High/Low binary. `docs/report-data-contract.md` §Facts
still documents this as an open "known schema gap" from before `Severity` existed on `Fact` — that doc
is now stale (`Severity` shipped with Gateways #4–#6) and needs a follow-up pass regardless.

**This is not optional to fix alongside Critical Hits.** A "surface the highest-severity findings first"
view is definitionally broken if the pipeline it reads from cannot yet distinguish `CriticalFde` from
`Medium`. My recommendation (locked into Option B below, not a separate ask): **bundle the A1 fix into
this gateway's scope** as its explicit first deliverable — it is a small, contained diff (swap the badge/
chart lookup from `Classification` to `Severity` in `facts-table.js`/`dashboard.js`, and refresh the
stale contract doc), and shipping Critical Hits without it would ship a triage view that lies about
severity. If the user prefers A1 fixed as its own separate immediate patch ahead of this gateway instead
of inside it, say so at approval — either way it must land before or with this feature, never after.

## 1. Report-only vs. GUI (one line, per the task brief)

This gateway is a **static-HTML report feature** — it fits directly into the existing Vite +
`vite-plugin-singlefile` → `template.html` pipeline (new view registered in the same hash-router/sidebar
pattern as Filter Search/Scan Integrity/Dashboard) with no new injection seam beyond one optional field
per `Fact`. An Avalonia **GUI** live-scan equivalent is the same idea conceptually but is **blocked on
sibling Gateway #17 (GUI Live-Scan Facts Grid)** landing first — today's `LiveScanViewModel` only exposes
`ObservableCollection<string> LogLines`, not a `Fact` collection, the identical blocker Gateway #13's
GUI wiring already hit (`DEFERRED-FEATURES.md` line ~86). Not designing #17 here — just recording the
dependency so it isn't silently assumed away.

## 2. How tier-one tools handle it

| Tool | Critical-hits-first / thumbnail behavior | Notes |
|---|---|---|
| **Magnet OUTRIDER** | ✅ **"Critical Hits" category** (introduced v3.2) — a pre-set list of keyword/CSAM/anti-forensic/crypto/dark-web/P2P findings surfaced first; hash-set-match hits under it show a **thumbnail preview**, the matched hash, file location, and hashset source | The direct, even identically-named, precedent — see §3 |
| **Magnet AXIOM** | ✅ **Media Explorer** — a full thumbnail gallery of every image/video artifact, with size-adjustable tiles, video-hover preview (7.3+), and **Hit Stacking** (groups media sharing an MD5/SHA1/PhotoDNA match into one item) | Broader than a hits-first view — a general media-review workspace, not severity-gated. This is the AXIOM analog for Option C (§5), not the recommended option |
| **Autopsy (OSS)** | ✅ **Image Gallery module** — thumbnail/slideshow grid, grouped by folder, populated as files are hashed and EXIF-parsed; separate **EXIF Parser/Picture Analyzer** module adds geolocation/camera metadata to the blackboard | The OSS analog closest to AXIOM's Media Explorer (whole-gallery, not hits-first); confirms thumbnails are generated once (at ingest/parse time) and reused for display, not regenerated per view |
| **KAPE / Velociraptor / FTK / EnCase** | No direct "critical hits + thumbnail" analog in the collection tools themselves — KAPE/Velociraptor collect+parse (review happens downstream in EZ tools/VQL output, no gallery); FTK/EnCase have their own full media-review panes at the AXIOM/Autopsy tier, not a triage-first hits banner | Confirms this feature class belongs to the **review/report tier**, not the collector tier — consistent with building it as a report-frontend feature, matching this codebase's existing collector/report split |

**Pattern:** every tier-one tool that has this feature splits it into two tiers — a **triage-first,
severity/watchlist-scoped "critical hits" surface** (OUTRIDER) versus a **full, ungated media gallery**
(AXIOM/Autopsy). Nobody conflates the two. That maps directly onto this project's own Live-Triage-vs-
deep-review split, and confirms the ask in the task brief ("surfaces only the highest-severity findings
... for any flagged file") is the OUTRIDER tier, not the AXIOM tier.

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

OUTRIDER 3.2's "Critical Hits" feature is close enough to be treated as this gateway's blueprint, not
just an analog:

- **Named identically** to what this gateway builds — a curated, always-surfaced-first category, not a
  general search.
- **Composition:** a pre-set list spanning keyword hits, CSAM, anti-forensic tooling, cryptocurrency,
  dark-web, and P2P artifacts — i.e., OUTRIDER's "Critical" bucket is **multi-analyzer**, exactly like
  ours would be (hash/keyword + encryption/FDE + IoC all feeding one severity-scoped view), not a single
  detector's output.
- **Thumbnail placement confirmed narrower than "every hit":** thumbnails appear specifically **under
  Hash Set Matches** — file, hash, location, hashset source — not on every Critical Hits row. This
  independently confirms §0.1's finding: only file-backed hits get a preview slot; process/socket/volume-
  level hits (their equivalent of a live-system/network finding) do not, and neither should ours.
- **Live urgent-banner, not a post-scan gallery** — honest difference to flag per the task brief: OUTRIDER
  surfaces Critical Hits **during** the on-scene scan (the progress indicator turns amber the moment a
  hit lands), which is closer to a live triage alert than a report you review afterward. Our architecture
  (§4/§5) is a **post-scan, static-HTML** view because that is the fixed pipeline shape (Planning.md
  §12/§14) — the equivalent *live* experience is explicitly the GUI variant flagged in §1 as blocked on
  Gateway #17, not this gateway.
- **CSAM is in OUTRIDER's bucket, explicitly excluded from ours** — the one deliberate scope divergence
  from the blueprint, per this project's own out-of-scope directive.

Net: OUTRIDER confirms both the shape (curated severity-scoped surface, not a full gallery) and the
thumbnail scope (file-backed hits only). AXIOM's Media Explorer is the tier-above reference for a
possible *later*, separately-gated "full media gallery" feature, not this one.

## 4. Cross-cutting architecture constraints (apply to every option)

1. **Severity tiers are fixed and already exist.** Reuse the exact UI.md badge/color tokens
   (Low=slate/Medium=amber/High=rose/Critical=red) already defined for the severity chart and facts
   table — this view invents no new visual language, it is a filtered, thumbnail-augmented **restyling
   of data already on the page**.
2. **A1 must land with or before this feature** (see §0.2) — a Critical Hits view built on the currently-
   broken `Classification`-based badge logic would misclassify `CriticalFde`/`CriticalIoc` rows as
   generic High/Low, defeating the feature's entire purpose.
3. **Single-file, offline-first HTML — thumbnails MUST be base64 data URIs embedded in the injected JSON
   blob.** No separate image files can be referenced from `template.html` (UI.md §0/§10, the existing
   `report-data-contract.md` injection-token contract). This means a new optional field on the `Facts[]`
   JSON shape (e.g. `ThumbnailBase64: string | null`), populated only for the qualifying subset in §0.1 —
   not a blanket addition to every fact.
4. **Timing — thumbnail generation is a post-analyzer, pre-write pipeline stage, not a collector or a
   browser-side concern.** Verified in `ScanRunner.cs`: collectors → analyzers → `ReportGenerator.WriteAsync`
   all run in **one process, one session** — the target (if it was ever reachable) is still exactly as
   reachable at the point `ReportGenerator` serializes the JSON as it was during collection. This settles
   the timing question cleanly:
   - **Not at collection time** — collectors don't know severity yet (that's the analyzer's job,
     violating the collectors-emit-facts/analyzers-score split if a collector had to pre-guess which of
     its files might later become High/Critical and thumbnail speculatively).
   - **Not at browser-render time** — the static HTML may be opened offline, on a different machine, long
     after the target was unplugged; fetching target bytes from the rendered page would also violate
     offline-first and the read-only-target pillar outright.
   - **Correct point: after analyzers finish (severity is final), before `ReportGenerator` writes the
     JSON.** A small new stage walks the finalized `Facts` list, picks the §0.1 qualifying subset, reads
     and thumbnails each file once, and attaches the result before serialization.
5. **Read-only + honest footprint.** Reading a flagged file's bytes for thumbnailing is an **additional**
   read beyond whatever the emitting collector/analyzer already did. If it touches `atime` (no raw-volume
   route engaged for that file), it must go through the same `Footprint.Record` disclosure pattern every
   other module already uses — never a silent second read. Where the emitting module already read/hashed
   the file's bytes in-memory (e.g. `EncryptionFileTriage`'s entropy pass already holds a byte buffer),
   reusing that buffer instead of re-opening the file is both faster and strictly fewer target touches —
   worth deciding at plan time, not assumed here.
6. **Hostile-input hardening.** Every image byte is attacker/seized-media-controlled. `ImageSharp`'s
   format-sniffing (`Image.DetectFormat`/`Identify`) must run under a source-size cap and a decoded-
   dimension cap (blocks a crafted decompression-bomb-style image — e.g. a tiny PNG with an enormous
   declared canvas — from stalling report generation or exhausting memory). A decode failure (including a
   file with an image extension but non-image or encrypted content, per §0.1's encrypted-file row) must
   degrade to a placeholder/no-preview state on that fact, **never** throw and abort the whole report —
   the same fail-closed-per-item, never-fail-the-whole-batch discipline every parser in Gateway #15
   already follows.
7. **`ImageSharp` dependency — correction to the task brief's assumption.** `sixlabors.imagesharp.2.1.8.nupkg`
   is confirmed present in the offline NuGet mirror, but it is **not currently a direct dependency of any
   module** — `ForenSight.Modules.csproj` has no top-level `SixLabors.ImageSharp` `PackageReference`; the
   name only appears transitively (NPOI 2.7.1 pulls its own internal copy for `.xls` handling, per the
   csproj's own comment, and that copy is never called directly by our code). Adding `SixLabors.ImageSharp`
   as an explicit, pinned, top-level `PackageReference` is a small, low-risk, in-scope addition for this
   gateway — it is not fetching anything new (already mirrored offline) and not introducing an unvetted
   dependency, but it is new wiring, not "already used," and the plan should say so plainly.
8. **CLI-first.** The thumbnail-augmented JSON must be headlessly inspectable — a `triage scan --output`
   run against a synthetic target with a planted flagged image should show `ThumbnailBase64` populated on
   the right fact and null elsewhere, verifiable before any frontend view is wired.

## 5. Architectural options

### Option A — Thumbnail every image at collection time, regardless of eventual severity
Every file-touching collector (file-category walk, encryption triage, etc.) generates and attaches a
thumbnail to every image file it sees, before any analyzer has run.
- ➕ One place, simplest mental model.
- ➖ **Violates the collectors-emit-facts/analyzers-score split** — severity doesn't exist yet at
  collection time, so this either thumbnails images that never become High/Critical (wasted work, bloats
  the JSON with irrelevant embedded images) or forces collectors to pre-guess a severity judgment that
  isn't theirs to make. Also fights the Live-Triage-fast pillar directly: thumbnailing every image
  encountered during an on-scene 500GB pass is not "fast." Rejected.

### Option B — Post-analyzer, pre-write thumbnail pass scoped to Severity ∈ {High, CriticalFde, CriticalIoc} + image files — **RECOMMENDED**
A new small stage runs after analyzers finish (severity final) and before `ReportGenerator.WriteAsync`
serializes the payload (§4.4): filter the finalized `Facts` list to the §0.1 qualifying subset (severity
tier + a `path` field resolving to an ImageSharp-supported format), read+decode+downscale (bounded
dimensions, e.g. ≤200px longest edge) each qualifying file once, base64-embed the result as a new
optional `ThumbnailBase64` field on that fact, and non-decodable/non-image qualifying rows get `null`
(rendered as a badge-only row, no broken image). The report gets a new **Critical Hits** view (same
hash-router/sidebar pattern as Filter Search/Dashboard) listing only the qualifying facts, thumbnail
where present, reusing the fixed UI.md severity badges. Bundles the A1 fix (§0.2) as this gateway's
first deliverable, since the view is meaningless without it.
- ➕ Correct seam (only runs once severity is known — no collector/analyzer boundary violation); cheap
  (decodes only the small intersection of "high-severity" AND "image," not every image on the target —
  matches OUTRIDER's own scoped behavior per §3); fits the offline-first single-file-HTML contract
  exactly (base64, zero external references); CLI-testable headlessly before any frontend work; forces
  the A1 fix to actually happen instead of rotting further; matches the confirmed OUTRIDER blueprint
  precisely (curated severity-scoped surface + file-backed-hits-only thumbnails).
- ➖ A genuinely new pipeline stage (small, but a new seam between analyzer completion and report write);
  needs the new explicit `ImageSharp` `PackageReference` (§4.7); needs real decode-bomb hardening (§4.6) —
  contained, but not zero work.

### Option C — Full Media Explorer-style gallery (every image on the target, hash-stacked, not severity-gated)
Mirror AXIOM's actual Media Explorer / Autopsy's Image Gallery: thumbnail every image file the scan
touches regardless of severity, with hit-stacking (group by MD5/SHA1), a sortable grid, and EXIF display
as a general media-review workspace.
- ➕ Richest option; useful even when zero High/Critical hits exist; the real AXIOM/Autopsy parity tier.
- ➖ **Not what was asked for and not what OUTRIDER's Critical Hits does.** Decoding every image on a
  500GB target on-scene fights the Live-Triage-fast pillar hard (this is explicitly AXIOM/Autopsy's
  Lab-class deep-review feature, not a triage accelerant); would need EXIF extraction and hash-stacking
  logic this gateway's ask never called for (over-engineered, YAGNI against the stated scope: "surfaces
  only the highest-severity findings ... for any flagged file"). Could be a legitimate **separate, later**
  gateway (a real "Media Explorer" parity row distinct from "Critical Hits") but is out of scope here.
  Rejected for this round.

## 6. Recommendation

**Adopt Option B.** A post-analyzer, pre-report-write thumbnail pass scoped strictly to
`Severity ∈ {High, CriticalFde, CriticalIoc}` facts with a resolvable image path, embedding bounded
base64 thumbnails directly in the existing JSON injection contract, surfaced in a new report-only
**Critical Hits** view built on the same view-router/sidebar pattern already established by Filter
Search and Dashboard — with the A1 severity-badge bug fixed as this gateway's mandatory first
deliverable, since the view cannot honestly distinguish Critical from Medium until it is. This matches
OUTRIDER's own confirmed behavior (curated, multi-analyzer, severity-scoped, file-hits-only thumbnails)
more closely than any other option, stays inside the Live-Triage-fast and offline-first pillars, and
adds exactly one small new pipeline stage plus one new (already-mirrored) dependency. Option A is
rejected outright (breaks the collector/analyzer split). Option C — a full ungated media gallery — is
deferred as a possible separate future gateway, not folded into this one.

**Open scope questions to lock at approval:**
1. **A1 bundling (§0.2)** — fixed inside this gateway as its first deliverable (recommended), or as a
   separate immediate patch landed just before this gateway starts? Either is fine; silence is not.
2. **Thumbnail size/format** — proposed ≤200px longest edge, re-encoded JPEG (or PNG if the source has
   alpha) for a small embedded payload. Confirm the ceiling.
3. **Source-size cap before attempting a decode** — a proposed ceiling (e.g. skip thumbnailing, disclose,
   for any candidate file above some size) to bound worst-case Lab-mode report-generation time on a
   target with many large flagged images. Confirm the number.
4. **Byte reuse vs. re-read** — where an emitting analyzer already holds the file's bytes in memory
   (e.g. entropy scan), should the thumbnail stage receive/reuse that buffer (fewer target touches, faster)
   rather than re-opening the file independently? Recommend yes, decided at plan time per source.
5. **Live Triage vs. Lab Mode** — is Critical Hits + thumbnails available in both modes (recommended —
   it's a report-render step, not a target-facing collection pass, so the Live-Triage-fast pillar doesn't
   actually constrain it the way it constrains collectors), or Lab-only? Confirm.

## 6.1 Locked decisions (approved 2026-07-31)

1. **Option B adopted** as recommended §5/§6.
2. **A1 bundled into this gateway** as its first deliverable (user confirmed) — fix the severity
   badge/chart to read `Fact.Severity` instead of `Classification`, refresh the stale
   `report-data-contract.md` note, before/alongside building the Critical Hits view itself.
3. **Thumbnail size/format:** ≤200px longest edge, re-encoded JPEG (PNG if source has alpha), as proposed.
4. **Source-size cap before decode:** adopt the proposed ceiling as drafted at plan time — a concrete
   byte number gets fixed in the C# architecture plan, not re-litigated here.
5. **Byte reuse vs. re-read:** yes — reuse an emitting analyzer's already-in-memory buffer (e.g.
   `EncryptionFileTriage`'s entropy pass) where available, fall back to a fresh bounded read otherwise.
6. **Availability:** both Live Triage and Lab Mode (it's a report-render step, not a target-facing
   collection pass — the Live-Triage-fast pillar doesn't constrain it).

### 6.2 Added scope (user, 2026-07-31): Dashboard chart-legibility fix

Bundled into this gateway alongside the A1 fix, for the same reason (small, contained, touches the
same report-frontend files this gateway already opens). Real problem, found by the user reviewing the
Gateway #15 demo report: the Dashboard's "Facts collected per sub-artifact" chart
(`dashboard.js`/`charts.js` — `renderFactsBar`/`renderFactsSunburst`/`renderFactsTreemap`) plots every
sub-artifact from every module on one shared **linear** scale. Browser artifacts (history/downloads/
cookies/autofill/logins/search-terms) routinely produce thousands of rows per sub-artifact; most other
modules produce tens or hundreds. On a linear axis the small bars don't just look smaller, they
disappear — one category can visually consume 75%+ of the chart, making the rest look like the tool
barely collected anything else, when it isn't true.

**Locked fix:**
1. **Log-scale the chart's value axis** (the bar chart's `x` scale, since it's a horizontal bar via
   `indexAxis: "y"`) instead of linear — compresses the dynamic range so a 40-count module and a
   10,000-count module are both visibly present on the same chart. Tooltips keep showing the real
   linear count; only the axis/bar-length encoding changes. Applies to the sunburst/treemap structures
   too where an analogous area/angle compression makes sense (a treemap's rect-area-by-count already has
   this exact problem — a log-transformed weight, not raw count, as the `key` driving cell area is the
   natural equivalent fix there).
2. **No Top-N/"Other" capping — every module must remain visible on the top-level Dashboard chart**,
   explicitly rejected by the user. If full per-sub-artifact granularity is still visually busy even
   after log-scaling, aggregate to **one bar per MODULE** (not per sub-artifact) on the top-level
   Dashboard view as the fallback — every module still gets its own bar, nothing is dropped or bucketed
   away, and per-sub-artifact detail remains one click away via the existing per-module drill-down page
   (`renderModuleDashboard`, already built) which is unaffected by this change.
3. Confirm at plan time whether the module-level or sub-artifact-level view becomes the DEFAULT
   top-level Dashboard chart (both must exist and be reachable; this locks that everything is visible
   in whichever is the default, not which granularity wins by default).

Build sequencing: this is queued **first** of the three 2026-07-31 gateways (#16 → #17 → #18).

## Amendment 2026-11-12 — Medium+ scope, uncapped thumbs/ folder, 500 inline (operator decision)

An extension of this approved module, so no new gateway. Built in `ThumbnailStage.cs`,
`ReportBudget.InlineThumbnails` and `ScanRunner.cs`; contract in `docs/report-data-contract.md`.

1. **Scope:** every hit scored **Medium, High or Critical** (was High/Critical). A Medium hit is only
   opened when its file has an image extension; High/Critical keep the any-extension probe (a renamed
   image behind a hash match). Path-less facts are never touched, as before.
2. **Tile content:**
   - Image hit: a real thumbnail. Where a region is known, the report boxes it from the hit's
     `matchRegion` (source pixels) scaled by `ThumbnailSourceWidth`/`Height`. **No producer emits
     `matchRegion` yet:** OCR word boxes are parsed from tesseract's TSV and discarded today
     (`OcrSidecarRunner.ParseTsv`). Carrying them is a content-extraction + analyzer change, still open.
   - PDF hit: **no page render.** No permissively licensed rasterizer is in the dependency tree. PdfPig
     (Apache-2.0) extracts text and embedded images but does not render pages, and in-process pdfium
     was already rejected by Gateway #9 (`doc-ocr-content-extraction.md` §4, process isolation). A PDF
     hit is not opened and gets the snippet card, counted in the footprint. Options are in §A.1.
     **Superseded by §A.1.1 (built 2026-11-12):** Option A renders the page through the signed sidecar
     helper; the snippet card remains the fallback whenever it is absent or unsigned.
   - Text/document hit: no image. The report draws a snippet card from `contextSnippet`, using the new
     `snippetMatchStart`/`snippetMatchLength` (UTF-16 offsets into the snippet) to mark the match.
3. **Quality:** unchanged. 640px longest edge, JPEG (ImageSharp default q75), or PNG when the source
   can carry alpha. Same 25 MB source cap, 40 MP decode cap, first-frame-only GIF/TIFF, 10 s watchdog.
4. **Storage, both together:**
   - (a) **Inline in report.html, capped at 500**: most severe first, newest within a tier. Also bound
     by the existing 64 MB embedded-bytes budget. Base64 goes into report.html's copy only. facts.json
     and case.sqlite carry the file reference, never the bytes.
   - (b) **Every preview, uncapped, as a file** in `<output>/thumbs/<sha256(path)[:20]>.jpg|png`. The
     folder is only ever created under the operator's output folder. It is covered by SHA256SUMS.txt.
     Each preview is written once per distinct source path.
   - **Disclosed in the footprint log:** hits considered, distinct files, previews written, facts
     referencing them, failures by reason, PDF hits not rendered, worker count, and time taken. A
     second line gives inline vs. folder counts, base64 size and whether the budget stopped it early.
     Per-file read lines are as before.
5. **Live and Lab:** runs in both. Renders run in parallel on `context.CapWorkers(ProcessorCount)`.
   Each source is decoded once. Each render runs on a dedicated (LongRunning) thread under the
   watchdog, so a parallel batch cannot starve the pool into false timeouts.
6. **Target reads:** the same read-only, share-permissive open as before. mtime/ctime cannot move.
   atime may move per mount policy, which is disclosed per file, unchanged.

### A.1 PDF page render — options (not built; operator to choose)

| Option | What | Licence | Fit |
|---|---|---|---|
| **A (recommended)** | A small pdfium-based render helper we build and sign, shipped on the USB sidecar and spawned with an argument array (page number, output path in scratch/output). Highlight from PdfPig letter boxes for that page. | pdfium BSD-3 / Apache-2 | Matches the Gateway #9 process-isolation rule and the YARA/tesseract sidecar pattern. Works on all 3 OSes. Cost: we own a native build per RID. |
| B | Scanned PDFs only: use the page's embedded raster via PdfPig (code already in `OcrSidecarRunner.DecodeEmbeddedImage`). No new dependency. | Apache-2.0 | Covers image-only pages (the OCR case). Born-digital pages still get no render. Needs Core→Modules via a delegate. |
| C | macOS-only native helper (PDFKit, Swift), spawned. `sips` was ruled out: it has no page-selection option. `qlmanage` writes to QuickLook caches on the target. | Apple SDK | macOS only. Windows/Linux would still need A. |

`PDFtoImage`/in-process pdfium and poppler (GPL) are excluded by Gateway #9 and the licensing rule.

**Operator decisions (2026-11-12, after the build above):**

1. **PDF page render: Option A.** We build a small NativeAOT pdfium render helper of our own, ship it
   on the USB sidecar and spawn it with an argument array. PdfPig finds the matching page and the
   letter boxes for the match. The highlight is a semi-transparent fill, never a coloured border. A
   missing or failing helper degrades to the snippet card and is disclosed.
2. **Report size: unchanged.** Previews stay full quality inline: 640px and the 500 inline cap. The
   measured cost is about 49 MB of base64 in report.html on the 2026-11-05 sweep, accepted.

**Trust (2026-11-12):** before it runs, the helper must be pinned in the Ed25519-signed
`forensight-acquirers.manifest`, the same as AVML/ForenRam (`AcquirerManifest.VerifyDigest`). That
manifest is signed with the RELEASE private seed, which only the operator can restore
(`run-ceremony.sh --restore`). The operator chose **build now, sign later**: the code ships, and every
PDF hit stays a snippet card until the ceremony below is run.

### A.1.1 Built 2026-11-12 (Option A, unsigned until the ceremony)

| Piece | Where |
|---|---|
| Helper: NativeAOT C# console app, P/Invokes pdfium, one page per spawn | `tools/pdf-render/Program.cs`, `PdfRender.csproj` (not in `ForenSight.sln`; its own `Directory.Build.targets` shields it from the root release guard, which pins ForenSight's anchors, not this) |
| Sidecar slot builder: publishes the helper for one RID and fetches pdfium | `tools/pdf-render/build-sidecar.sh <sidecar-root> <rid>` |
| pdfium | `bblanchon/pdfium-binaries` tag **`chromium/8125`** (pdfium 158.0.8125.0), each archive pinned by SHA-256 in the script and re-checked on download. Fetched at build time only. |
| Render path | `src/ForenSight.Modules/common/PdfPageRender.cs` (`PdfPageRender.Render`) |
| Core seam | `PdfPageRenderDelegate` + `PdfRenderRequest`/`PdfRenderResult` in `ThumbnailStage.cs`; `ScanRunner.RunAsync(pdfRenderer:)`; wired identically by the CLI and the GUI |
| Tests | `Functional/PdfPageRenderTests.cs`, `ForensicIntegrity/PdfPageRenderIntegrityTests.cs` |

**How it runs.**
- **Scope.** PDF hits at Medium, High or Critical, keyed by (path, matched value).
- **Finding the match.** PdfPig, in-process, finds the page. It prefers the page where the value sits inside the hit's own `contextSnippet`, then the first page that carries the value. It boxes the matched letters, one box per text line, and merges boxes that touch.
- **Rendering.** Each distinct page is rendered once by the helper. The helper is spawned with an argument array (`<pdf> <page> <w> <h> <out.rgb>`), with CWD and TMP pinned to the work folder. It reads the PDF read-only, writes only the raw page into the work folder, and opens no socket.
- **Output.** Core encodes the JPEG into `thumbs/<sha256(path#page)[:20]>.jpg` at 640 px on the long edge. It then sets `ThumbnailFile`, `ThumbnailMime`, `ThumbnailSourceWidth`/`Height` (the page pixels) and `matchRegion`.
- **Highlight.** The report draws `matchRegion` as its usual translucent fill. Nothing is baked into the JPEG.
- **No box, or no preview.** A one-page PDF whose value is not on its text layer (a scan) still previews, without a box. On a multi-page PDF that case keeps the snippet card. A rotated page previews without a box (`ponytail:` note in the code).

**Trust, exactly as AVML/ForenRam.**
1. The helper and the pdfium library are copied from `<sidecar>/pdf-render/<os>-<arch>/` into `<output>/.forensight-pdf-render-xxxx/`. On FAT media on Linux they go to `/dev/shm` instead (`MemoryAcquirerRunner.ChooseWorkDir`).
2. The **copies** are hashed. Each must pass `AcquirerManifest.VerifyDigest("pdf-render/<slot>/<file>", sha256)`.
3. Any refusal means nothing executes and every PDF hit keeps the snippet card. The footprint says `PDF render helper not in signed manifest: N PDF hits shown as snippets`.
4. A helper that is absent says `helper not provisioned`.
5. The work folder is purged, and the purge is disclosed.

There is no bypass flag. The only test seam is the injectable verifier, the same shape as `MemoryAcquirerRunner`'s. The tests sign a manifest with the committed DEV release seed.

**Hostile input.**
- 256 MB PDF cap, in both the helper and the caller.
- The PdfPig search runs on a dedicated thread under a 10 s watchdog.
- Each helper spawn gets 15 s, then its tree is killed (ProcessRunner).
- pdfium is loaded only from beside the helper (`NativeLibrary.SetDllImportResolver`), never from a system search path.
- One bad PDF loses only its own preview.

**Measured (2026-11-12, macOS arm64, 4P+4E, Server GC like the CLI).** On the 2026-11-05 sweep's 399 PDF hits (393 file/value pairs, 158 PDFs):
- **10.6–12.0 s** added with the dev-signed helper, which is ~0.35% of that 51.5-minute sweep.
- 383 of 399 hits got a page preview, and 367 got a box.
- 15 had no text-layer match on a multi-page PDF; 1 file was gone.
- 273 distinct pages were rendered.
- The unsigned (shipping) state adds 0.1 s: two hashes and a refusal.
- Degree of parallelism is half the workers, because each worker drives both a PdfPig parse and a helper process. Full width was slower: 13.1 s, against 9.8 s at 4.
- The first build blocked pool threads on spawns and took 53 s with false timeouts, so the path is async end to end.

**Licensing.**
- pdfium is BSD-3-Clause, and Chromium's third-party code inside it is listed in `licenses/`. The distribution is MIT (Benoît Blanchon).
- The helper is a separate process, so no copyleft question arises. None of the bundled texts is GPL/LGPL in effect: ICU's GPL mentions cover autoconf build scripts, not the library, and FreeType is taken under its FTL option.
- See `THIRD-PARTY-NOTICES.md` §5.7.

### A.1.2 Operator signing ceremony (only the operator can run this; it needs the RELEASE seed)

Run this in your own terminal. The `age` passphrase is never typed by an agent. Do it whenever the helper or the pdfium pin changes. NativeAOT output is not guaranteed to be bit-identical across machines or SDKs, so **sign the exact bytes you ship**.

1. **Build the four slots** into the repo's (gitignored) `sidecar/`, each on its own OS:
   - On the Mac:
     ```bash
     tools/pdf-render/build-sidecar.sh sidecar osx-arm64
     tools/pdf-render/build-sidecar.sh sidecar osx-x64
     ```
   - On the Linux VM: `tools/pdf-render/build-sidecar.sh sidecar linux-x64`.
   - On Windows (Git Bash): `tools/pdf-render/build-sidecar.sh sidecar win-x64`.

   Copy the Linux and Windows `sidecar/pdf-render/<slot>/` folders back to the Mac.
2. **Stage one acquirers folder.** `resign-acquirers` pins `<dir>/<name>` for every name in `LicenseService.AcquirerBinaryNames`, including `pdf-render/<slot>/<file>`. Absent names are silently not pinned, so check the printed list.
   ```bash
   S=/Volumes/exFAT/ceremony-acquirers; rm -rf "$S"; mkdir -p "$S"
   cp sidecar/acquirers/* "$S"/ && cp -R sidecar/pdf-render "$S"/
   ```
3. **Restore the release seed:** `./run-ceremony.sh --restore`, which writes `restored-anchors/production-release-provisioning.json`.
4. **Re-sign the PRODUCTION manifest**, replacing `assets/release-anchors/forensight-acquirers.manifest` and `.sig`:
   ```bash
   dotnet run --project src/ForenSight.Cli -c Debug -- license resign-acquirers \
     --provisioning restored-anchors/production-release-provisioning.json --acquirers-dir "$S" --out-dir assets/release-anchors
   ```
   The printed "Pinned:" list must hold all 12 names: `avml`, `avml-aarch64`, `forenram_x64.exe`, `forenram_arm64.exe`, and the 8 `pdf-render/…` names.
5. **Re-sign the DEV manifest** over the same folder with the committed dev seed:
   ```bash
   dotnet run --project src/ForenSight.Cli -c Debug -- license resign-acquirers \
     --provisioning tests/ForenSight.Tests/Resources/dev-release-provisioning.json --acquirers-dir "$S" --out-dir src/ForenSight.Modules/Resources
   ```
   This keeps the manifest JSON byte-identical in dev and production, the `DenylistExempt` invariant `ReleaseAnchorGuardPinTests` relies on. Check it with `cmp assets/release-anchors/forensight-acquirers.manifest src/ForenSight.Modules/Resources/forensight-acquirers.manifest`, which must print nothing. Also check that the four existing acquirer digests in the new JSON equal the old ones: `git diff` on the manifest must show only additions.
6. **Update the `Directory.Build.targets` pins.** These are the only two anchors that change; `license-pubkey.bin`, `release-pubkey.bin` and `entitlements.bin` stay as they are.
   - `forensight-acquirers.manifest`: set **both** `DevSha256` and `ReleaseSha256` to `shasum -a 256 src/ForenSight.Modules/Resources/forensight-acquirers.manifest`.
   - `forensight-acquirers.manifest.sig`: set `DevSha256` to `shasum -a 256 src/ForenSight.Modules/Resources/forensight-acquirers.manifest.sig`, and `ReleaseSha256` to `shasum -a 256 assets/release-anchors/forensight-acquirers.manifest.sig`.
7. **Run the tests:**
   ```bash
   dotnet test tests/ForenSight.Tests -c Release --filter "FullyQualifiedName~ReleaseAnchorGuard|FullyQualifiedName~Licensing|FullyQualifiedName~RamAcquisition|FullyQualifiedName~PdfPageRender"
   ```
   Then commit the dev manifest, the `.sig`, `assets/release-anchors/` and the pins **before** step 8, because step 8's undo is a `git checkout`.
8. **Verify production for real.**
   1. Run `./run-ceremony.sh --install-anchors`.
   2. Run `dotnet publish src/ForenSight.Cli -c Release -r osx-arm64 -o /Volumes/exFAT/pub-check`.
   3. Scan a folder holding a PDF with a known PII value: `--module crossplatform.contentextraction --lab --content-extraction --target <folder>`, with `--sidecar` at the signed `sidecar/` and the usual `--case-number`/`--license`.
   4. `footprint.json` must show `cleared to exec` for both `pdf-render/macos-arm64/…` files and `PDF page previews: N of N`.
   5. Then run `git checkout src/ForenSight.Modules/Resources/`.
9. **Clean up:** `rm -rf restored-anchors "$S"`. They are plaintext seeds and staging copies. Ship `sidecar/pdf-render/` from the same bytes that were signed.

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
