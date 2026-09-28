# Chapter 7 — The HTML report: one offline file, built from a JavaScript toolchain

Everything ForenSight collects ends up in front of a person as `report.html`. That file has to open
by double-click on an air-gapped examiner's laptop, show a dashboard within a second, stay usable
with hundreds of thousands of rows behind it, print as a sensible evidence exhibit, and never let a
hostile string from the seized machine run code in the examiner's browser. It is built with a
modern web toolchain (Vite, Tailwind, Chart.js), yet it must never make a network request. This
chapter is about how those demands fit together. It is also about the ways the report failed
without any error showing. On 16 August 2026 the team found that **every report ever generated
had shipped with its whole "Dark Glass" design switched off**: 315 glass cards drawn flat, in every
browser, because a CSS minifier had quietly dropped one property. No test had noticed. The
chapter explains why that happened and why a report can pass its tests while the thing you look at
is broken.

## Learning goals

After this chapter you can:

- Explain what a bundler does (module graph, tree-shaking, minification, asset inlining) and why
  ForenSight bundles everything into **one** HTML file.
- Describe the "data island" pattern: how C# injects a JSON payload into a prebuilt template, and
  why the payload is gzip + base64 inside `<script type="application/json">`.
- Reason about report scale: time-to-first-paint, per-module islands, the 5,000-row
  per-sub-artifact budget, pagination against virtualisation, and lazy view construction.
- Name the XSS sinks in a browser and show how ForenSight blocks them twice, at injection time and
  at render time.
- Write a `@media print` stylesheet that turns a dark glass UI into a readable paper exhibit, and
  explain why print is a separate *product* rather than just a stylesheet.
- Spot the class of bug where "the build succeeded, the tests passed, the feature is dead".

## Prerequisites

- [Chapter 2 — Architecture](02-architecture.md) for the collector → store → analyzer → report
  pipeline and the `Fact` model.
- [Chapter 5 — Signal vs noise](05-signal-vs-noise.md) for why some rows never reach the report.
- [Chapter 6 — Analyzers](06-analyzers-pii-hashes-yara.md) for where `Severity` comes from.
- It helps to have skimmed [Chapter 11 — Forensic integrity & security](11-forensic-integrity-and-security.md)
  on hostile input.

---

## 1. Theory, from zero

### 1.1 What a web page is made of

A browser loads an HTML document. The document names other resources: stylesheets (CSS), scripts
(JavaScript), fonts, images. Normally each is a separate file fetched over HTTP, possibly from
another server such as a CDN (Content Delivery Network, a third-party host for common libraries
like Chart.js or Google Fonts).

ForenSight cannot fetch anything. The report is opened from a USB stick or a case folder via a
`file://` URL, often on a machine with no network at all, and **any** outbound request from an
evidence document is a forensic and operational problem: it leaks that the case exists, and it
fails silently offline. So the rule in `UI.md` §0 and §10 is absolute: no CDN, no Google Fonts, no
external request of any kind. Every byte the report needs has to be *inside* `report.html`.

### 1.2 Why a toolchain at all?

You could write a single HTML file by hand with inline `<style>` and `<script>`. That works for a
page. It does not work for ~30 JavaScript modules, a charting library, a utility-CSS framework and
six font files. You want to write normal source (many files, `import` statements, npm packages)
and have a tool produce the single file. That tool is a **bundler**.

A bundler does four jobs:

1. **Builds the module graph.** Starting from an entry point (`index.html` → `src/main.js`), it
   follows every `import` and collects every module reachable from it.
2. **Tree-shakes.** "Tree-shaking" means dropping exports nobody imports. It works because ES
   modules (`import`/`export`) are *static*: the bundler can see which names are used without
   running the code. Chart.js is designed for this. It ships controllers, elements, scales and
   plugins as separate exports, and you `register` only the ones you use.
3. **Transforms and minifies.** Rewrites modern syntax for the target browsers, strips whitespace,
   shortens names. CSS goes through a minifier too, and **the minifier decides which vendor
   prefixes to keep based on the target browsers you declare**. Remember this. It is the root of
   the glass bug.
4. **Handles assets.** Images and fonts referenced from CSS/JS are either copied as separate files
   with hashed names, or **inlined** as `data:` URIs (base64 text embedded directly in the CSS/JS)
   if they are under a size limit (`assetsInlineLimit` in Vite).

```
index.html ──> main.js ──> modules/*.js ──> chart.js (only registered parts)
     │              └──> style.css ──> tailwindcss (generated utilities)
     │                           └──> fonts.css ──> *.woff2  (→ data: URIs)
     ▼
  [Vite build] ──> dist/index.html  (one file: <style>…</style><script>…</script>)
```

**Vite** is the bundler used here. In development it serves native ES modules. For production it
uses a Rollup-style bundler (Vite 8, the version in `package.json`, uses Rolldown). **vite-plugin-singlefile**
is a small plugin that sets Vite's options so that *everything* gets inlined: an effectively
unlimited `assetsInlineLimit`, no CSS code-splitting, all JS chunks merged. It then writes the
resulting CSS and JS straight into the HTML. The output is one file you can double-click.

### 1.3 Utility CSS and "purging"

**Tailwind CSS** is a utility-first framework. Instead of writing a `.card-header` rule, you write
`class="text-[12px] text-text-muted uppercase"` in your markup, and Tailwind generates exactly those
rules. The full set of possible utilities is effectively infinite, so Tailwind has to decide which
to emit. Older versions had a "purge" step: generate everything, then delete what your files don't
mention. Since v3 Tailwind uses a **just-in-time (JIT)** engine that generates only the classes it
finds. **Tailwind v4** (the version here, `^4.3.2`) detects sources automatically. It scans your
project files **as plain text** for tokens that look like class names, skipping `.gitignore`d paths
and binary files. Two consequences:

- A class name you build dynamically (`"bg-" + tier`) is invisible to the scanner and never
  generated. Write full class names literally (`severity-high`), or keep a static lookup table.
- Design tokens can live in CSS. v4's `@theme { --color-accent-cyan: #06b6d4; }` both defines a CSS
  custom property *and* makes `text-accent-cyan`/`bg-accent-cyan` utilities exist.

### 1.4 Data islands: separating the app from the data

The report is two things: an **application** (layout, charts, tables, filtering) that is the same
for every scan, and **data** (the facts) that is different every time. Rebuilding the JavaScript
per scan would drag Node.js into the forensic binary, which ForenSight refuses (the .NET build does
not depend on npm). So the application is built **once**, checked in as a template, and the data is
**injected** at report time.

The standard way to embed data in HTML without executing it is a **data island**:

```html
<script id="forensight-data" type="application/json">{ …json… }</script>
```

A `<script>` whose `type` is not a JavaScript MIME type is never executed. The browser keeps its
text content, and your code reads it with `document.getElementById(...).textContent` and
`JSON.parse`. That is safer than the obvious alternative, `window.__DATA__ = {…}` inside a real
script, because there the data *is* code, and one escaping mistake becomes code execution.

It is still not automatically safe. The HTML parser ends a `<script>` element at the first
`</script>` it meets, **whatever the type**. If a value in your JSON contains the literal
`</script><script>alert(1)</script>`, the island closes early and the rest runs as a real script.
Hence the defences in section 1.6.

### 1.5 Time-to-first-paint and why size is latency

A browser cannot run `JSON.parse` on half a string. It needs the whole text, parses it all, and
only then can your code render. So **the size of the island is directly the delay before anything
appears**. Three standard levers, each used in ForenSight:

- **Make it smaller.** Compact JSON (no indentation), then compress. Browsers ship a native
  `DecompressionStream('gzip')`, so gzip can be undone with no library. The compressed bytes then
  have to be turned into text to sit in HTML; base64 does that at a 4/3 size cost.
- **Split it.** Several islands: a tiny "shell" the first screen needs, then chunks decoded only
  when the user navigates to them. This is *progressive hydration* in miniature.
- **Bound it.** Decide a budget for what the document carries at all, and keep the complete
  record somewhere else.

After parse, the second cost is **DOM size**. Every table row is several DOM nodes, and building
200,000 of them before the first paint freezes the tab. The two standard fixes are **pagination**
(build only the current page of rows) and **virtualisation** (a scroll container that builds only
the rows currently in view and recycles them as you scroll). Virtualisation is smoother but more
complex, and it interacts badly with printing (you cannot print rows that don't exist) and with
the browser's own find-in-page.

### 1.6 XSS: where untrusted strings become code

**Cross-site scripting (XSS)** is untrusted text ending up somewhere the browser interprets it as
code or markup. In a forensic report *every* field is untrusted. An SSID, a filename, a browser
history title, a registry value: the suspect controls them all, and a sophisticated suspect might
plant `<img src=x onerror=…>` as a filename precisely to attack the examiner.

The dangerous browser APIs ("sinks") are the ones that parse HTML: `innerHTML`, `outerHTML`,
`insertAdjacentHTML`, `document.write`, and attribute-level ones like `href="javascript:…"` or
`on*` handlers. The safe APIs create text: `document.createTextNode`, `textContent`,
`setAttribute` for non-URL, non-handler attributes. OWASP's DOM-XSS cheat sheet sums it up: put
untrusted data only into safe sinks, and encode for the context when you can't.

There are two separate injection points in this design, and each needs its own defence:

1. **Server-side injection**: C# writing the payload into the HTML file. The risk is breaking out
   of the `<script>` island.
2. **Client-side rendering**: JavaScript turning a fact into DOM. The risk is an HTML sink.

A third, easy to forget: **exports**. A CSV opened in Excel treats a cell starting with `=`, `+`,
`-` or `@` as a formula (OWASP "CSV Injection"). An evidence export must not become a way to attack
the next person who opens it.

### 1.7 Glassmorphism and what it costs

"Glassmorphism" is a translucent, frosted-panel look: a semi-transparent background plus
`backdrop-filter: blur(10px)`, which blurs whatever is *behind* the element. Two facts matter:

- **It is expensive.** The browser has to render what's behind, blur it, and composite it, and it
  has to redo that whenever the content behind or the element itself changes. On static chrome
  that is cheap because it is done once. On a surface that updates many times a second it is
  continuous GPU work. `UI.md` therefore limits blur to static chrome.
- **It creates a stacking context.** Any `backdrop-filter` other than `none` makes the element a
  new *stacking context* (MDN). `z-index` values inside it only order things *within* it. A
  dropdown with `z-index: 30` inside a blurred top bar cannot rise above content outside the bar
  unless the bar itself is raised. ForenSight hit exactly this bug (section 5).

Historically Safari needed `-webkit-backdrop-filter`. Today the unprefixed property is standard in
Chromium, Firefox and Safari. A build that keeps *only* the prefixed form is invisible to Chromium
and Firefox, which leads straight to the August bug.

### 1.8 Print CSS

`@media print { … }` rules apply only when printing or "Save as PDF". Browsers also apply their
own print behaviour: they usually **drop background colours and images** to save ink, unless the
page sets `print-color-adjust: exact`. Print has no hover, no scroll containers, no JavaScript
interaction after layout. Page breaks are controlled with `break-before`/`break-after`/
`break-inside`. The events `beforeprint`/`afterprint` let JavaScript prepare the document (for
example, build views that were never opened) and restore it afterwards.

Some print lessons only show up on paper:

- Dark themes are unreadable when photocopied and waste toner. Invert to light for print.
- An on-screen ellipsis (`text-overflow: ellipsis`) silently hides evidence text on paper. Undo it.
- A single-page-app that shows "one view at a time" must print **all** views, or the exhibit omits
  whatever wasn't open.

### 1.9 Advanced: the payload as an evidentiary object

At the advanced end the report stops being a web page and becomes a legal exhibit. That brings
requirements web developers don't usually meet:

- **Omission must be stated, counted and verifiable.** If the document trims rows, it must say how
  many, and point at a complete record whose integrity can be checked, for example by a SHA-256
  hash recorded in the document itself.
- **Two representations of one measurement will eventually disagree.** A precomputed count and a
  count derived from rows *will* drift unless one is derived from the other in the same code path.
- **"Empty" is a result.** In most apps a blank panel that failed to load is a cosmetic bug. In a
  forensic report a blank panel reads as "the module found nothing", which is a *false finding*.
  Failure has to be loud and distinguishable from absence.
- **Determinism.** Print should render the same thing whatever toggles the viewer clicked, so two
  printouts of one report agree.

---

## 2. In ForenSight: the practical story

### 2.1 The shape that was chosen

`Planning.md` §12 settled on a static HTML report built with Vite + Tailwind (precompiled) +
vendored Chart.js, bundled by `vite-plugin-singlefile` into one `template.html`, embedded in the
.NET assembly and filled with a JSON blob at generation time. The alternatives it rejected: a
viewer app you install (what Magnet AXIOM's Portable Case does), a local web server (a localhost
API surface on an evidence machine), or a PDF generator (no interactivity, no filtering).

The source lives in `src/report-template/`. `package.json` pins `vite ^8.1.4`, `tailwindcss` and
`@tailwindcss/vite ^4.3.2`, `vite-plugin-singlefile ^2.3.3`, `chart.js ^4.5.1` and
`chartjs-chart-treemap ^4.2.0`. `npm run build` produces `dist/template.html`, and a human copies it
to `src/ForenSight.Core/Resources/template.html`, which **is checked in**. That checked-in copy is
the real build input. `ForenSight.Core.csproj` embeds it as a resource, so building the .NET
solution never needs Node. The cost is that the checked-in file can go stale against its source,
which is why several C# tests grep the built template for strings that must be there (section 3).

Today's `template.html` is **557,401 bytes**. Inside it are **six** `data:font/woff2;base64` URIs
(IBM Plex Sans and Mono, weights 400/500/600) and **one** `data:image/png;base64` (the logo). The
only `https://` string in the whole file is `https://tailwindcss.com`, inside Tailwind's licence
comment. It is text, not a request. The literal token `__FORENSIGHT_DATA_JSON__` occurs exactly
once.

### 2.2 Fonts: self-hosted, and verified

`UI.md` §2 calls for IBM Plex Sans and IBM Plex Mono (v2.1 replaced Inter and JetBrains Mono, so
`CLAUDE.md`'s mention of Inter/JetBrains Mono is out of date). The `.woff2` files sit in
`src/report-template/src/fonts/`, copied from the `@fontsource` packages as raw bytes, and are
declared with `@font-face` in `fonts.css`. Vite inlines them as base64.

`UI.md` §2 and §10 carry a warning: *"a declared-but-never-loaded font was a real bug in a prior
build."* If you declare `font-family: "Inter"` without shipping the font, the browser silently
falls back to a system font. Nothing errors and nothing looks broken, but the design is wrong and
the monospace digits in hashes may change width. The repository doesn't record which commit had
that bug (it predates the current git history's detailed messages), so treat it as a lesson taken
from `UI.md` rather than an investigated incident. The defence built in: the un-injected template
renders a "preview" card with a sample line in each face (`"IBM Plex Sans — the quick brown fox…"`,
`"IBM Plex Mono — SHA256 a3f9…c02e · 192.168.1.1 · 0O1lI"`), so opening `dist/template.html` is
itself the visual font check. `0O1lI` is there on purpose: those glyphs look alike in bad fonts.

### 2.3 The day the glass died (commit `e4490ac`, 16 Aug 2026)

The source CSS declared both properties on `.glass-card`:

```css
-webkit-backdrop-filter: blur(10px);
backdrop-filter: blur(10px);
```

Vite's **default CSS target** is old enough that the minifier treated the pair as redundant and
kept only `-webkit-backdrop-filter`. Modern Chromium no longer accepts the prefixed form
(`CSS.supports('-webkit-backdrop-filter','blur(10px)') === false`), and Firefox never did. So, in
the commit's words, *"All 315 glass cards rendered flat, in every browser."* The fix names modern
targets in `vite.config.js` (`cssTarget: ["chrome111", "edge111", "firefox121", "safari15"]`), so
the minifier emits the standard property, and `safari15` keeps the `-webkit-` alias too. It was
then verified headlessly: *"79/79 blur on screen and 0 in print."*

Every test passed throughout, because no test measured computed style in a real browser. The
lesson is the same one the Real-Host Verification Gate teaches for collectors (see
[Chapter 12](12-testing-and-verification.md)): **the build output is the product. Check the
product, not the source.**

### 2.4 How big reports actually got

The numbers here come from `docs/PLAN-REPORT-SCALE.md`, `docs/report-data-contract.md` and the
doc comments in `ReportBudget.cs` and `ReportGenerator.cs`.

**Incident rpt-7 (Windows VM, 2026-08-16).** A full-system scan produced **203,411 facts** and a
**177 MB `report.html`** that the browser offered to kill and that headless Edge could not render
in ten minutes. **200,000** of those facts came from one sub-artifact, the `$MFT` deleted-entry
walk. That produced **Gateway #19's report volume budget**: at most **5,000 facts per
sub-artifact** in the HTML (`ReportBudget.DefaultPerSubArtifactCap = 5_000`), while `facts.json`
beside it stays complete.

**The macOS Lab Mode report measured for the scale plan:**

| Part | Bytes |
|---|---|
| `report.html` total | 97,409,591 (93 MB) |
| App shell (HTML/CSS/JS, Tailwind, Chart.js, fonts) | 548,714 (0.56%) |
| Data island | 96,860,877 (99.4%) |
| — `Facts[]` (62,845 facts, of 1,510,562 in `facts.json`) | 74,901,689 |
| — `FootprintEntries[]` (32,647 entries, no budget) | 15,873,507 |
| `facts.json` (complete) | 1,235,823,019 (1.18 GB) |

The shell was never the problem. Two findings drove the design:

1. **Footprint entries had no budget.** 27,155 of the 32,647 entries (83%) were one line
   repeated: `"OCR (tesseract): spawned '<path>' (pid <n>)"`. That breaks the Forensic Relevance
   Standard's §2c (one act is one row) as well as costing size. `FootprintBudget` now keeps
   first + last + one count-only summary per `(module, kind, normalized template)` group past
   **50** repetitions. Measured on that log, a cap of 50 carries **656 entries across 229
   groups**.
2. **Parse time cannot be fixed by frontend laziness.** Lazy views and pagination already existed,
   but none of it matters until `JSON.parse` has finished a 97 MB string.

Other measured details: repeated field-key names were **12.6%** of `Facts[]` (9,473,962 bytes;
497 distinct keys, 10.9 fields per fact on average). `text_content` was the biggest field at
22.4 MB. That is 5,000 documents each close to the 20,000-character per-file cap, a *consequence*
of the budget rather than a bug. Thumbnails were 63 images totalling 1,079,021 bytes, far below
their 64 MB budget.

### 2.5 The plan and what was built

The scale plan offered three options:

- **A — compression + footprint budget.** Gzip the island, base64 it, decode with
  `DecompressionStream`. Budget footprint entries.
- **B — A plus per-module islands.** One tiny shell island, one island per module, each decoded
  lazily on first navigation.
- **C — a companion database** (SQLite of every fact) next to the report. Deferred, because it
  would be a new artifact family needing its own Gateway Review. Its cheap sub-item, making
  `facts.json` JSON Lines, was taken.

The recommendation was "A now, B next, C deferred". A and B are both in the code today. The plan's
header still says "PLANNED, NOT APPROVED", so **the code and the contract doc are the source of
truth, not the plan's status line**. Measured results, from the contract and the generator:

- Gzip: the **96,860,877-byte** island became **11,923,929** bytes gzipped and **15,898,572**
  base64, a **6.09×** reduction. `CompressionLevel.SmallestSize` gave 15,552,360 bytes in
  **2,658 ms** against `Optimal`'s **945 ms**: 2.2% smaller for 2.8× the time, so `Optimal` won.
- Compact JSON: an earlier pass found the pretty-printed blob was 22,988,439 bytes against
  17,771,166 compact. **22.7%** of the file was whitespace no one reads.
- Split: on a real macOS Live report (**9,756 facts**) the shell island is **17,888** base64 bytes
  against **264,144** for four module islands, and the Dashboard paints **26–38 ms** after
  navigation start.
- Releasing the decoded island text: the page held both the parsed objects *and* the source string.
  Emptying the `<script>` after decoding saved **18.8 MB of ~55 MB** on a real macOS report.

**Virtualised tables were considered and rejected.** The scale plan says it plainly: "Pagination
at 250 rows is enough; a virtualized/windowed table is not warranted." `facts-table.js` builds DOM
only for the current 250-row page (`PAGE_SIZE = 250`), and `view-lifecycle.js` releases a hidden
view's DOM and Chart.js instances when you leave it. The real per-view cost the plan found was
upstream of rendering: building a lowercase search string for *every* matched row, including
`text_content`, on the first open of the view.

### 2.6 The budget is a policy, not a truncation

`ReportBudget` spends its 5,000 slots in a deliberate order, and each rule came from a real
failure:

1. **Findings first.** Every fact scored Medium+ or Critical gets first claim, most severe and
   newest first. The cap was once *not* absolute for findings. After a real sweep rendered an
   **8,102-row "PII Hit" table** under a 5,000 cap, the operator decided on 2026-09-13 that the cap
   applies to everything, with findings simply spending it first.
2. **Fair share across sources.** One Browsing History table held Chrome (50), Brave (6,306) and
   Safari (10,000) in that order. First-come-first-served gave all 5,000 slots to Chrome and Brave,
   so **every Safari row vanished** behind a banner that only said "5,000 of 16,356".
   `AllocateFairShare` now splits the budget by source, and `FactTruncation.PerSource` reports the
   split.
3. **Noise-classified rows last.**

Honest counting got its own fix. `SubArtifactStat` carries both `Count` (rows in this exhibit) and
`CompleteCount` (rows actually collected). Summing `Count` once told an operator **51,270** facts on
a scan that collected **345,803**.

### 2.7 Print became three products

Printing everything failed on two fronts. A real 4,045-fact report printed as **1,324 dark pages**
(the reason the print palette inverts to light), and a full Linux sweep of ~58,000 facts
(`report-data-contract.md` cites 57,989; the `print-modes.js` comment cites 57,566 from a different
run) would be around **1,700 pages**. Nobody reads that, and it rendered so slowly the first
attempt was abandoned. `print-modes.js` therefore offers:

- **summary** (default): every view's headline, no row tables. It *cites* `facts.json` by fact
  count and SHA-256 (`FactsFileFactCount`, `FactsFileSha256`) instead of reproducing it.
- **current**: the view on screen, every row that matches its filters, with the filters stated.
- **complete**: every view, every row, with a page estimate shown first
  (`ROWS_PER_PRINTED_PAGE = 34`).

The reasoning, in the file's own words: *"An omission that is stated, counted and hash-anchored is
evidentially sound; 1,500 pages that nobody reads is ceremony, not evidence."*

### 2.8 Thumbnails of hits (Gateway #16)

The Critical Hits view shows a thumbnail when a High/Critical fact points at an image. The work is
split:

- **Backend** (`ThumbnailStage.cs`, after analyzers, before writing): opens the file read-only,
  refuses sources over **25 MB** before decoding, reads the header and refuses canvases over
  **40,000,000 px** (a decompression-bomb guard: a few-KB PNG can declare 60000×60000), decodes
  only the first frame, resizes to **≤200 px** on the long edge, and **re-encodes** as JPEG, or PNG
  when the source may carry alpha. The report never embeds the suspect's original bytes, only a
  freshly encoded thumbnail. Total embedded thumbnails are capped at **64 MB** per scan, degrading
  to badge-only rows once exhausted, and that degradation is disclosed.
- **Frontend** (`critical-hits.js`): renders `<img>` only if both `ThumbnailBase64` and
  `ThumbnailMime` are present (the pair is *absent*, never null, otherwise). A thumbnail that fails
  to decode removes its own button rather than showing a broken image. Clicking opens a native
  `<dialog>` lightbox, so Escape, focus trapping and backdrop-click come from the platform.

---

## 3. In the code

### 3.1 The build config — `src/report-template/vite.config.js:11-27`

```js
export default defineConfig({
  plugins: [tailwindcss(), viteSingleFile()],
  build: {
    outDir: "dist",
    sourcemap: false,
    // ...Vite's DEFAULT css target ... DROPPED the standard property ...
    cssTarget: ["chrome111", "edge111", "firefox121", "safari15"],
  },
});
```

Two plugins do all the work. `tailwindcss()` scans sources and generates the CSS. `viteSingleFile()`
forces full inlining. `sourcemap: false` keeps source maps (which would contain the original
source) out of the shipped file. `cssTarget` is the one-line fix for the glass bug, and its comment
records why. The `build` script in `package.json` then renames `dist/index.html` to
`dist/template.html`.

### 3.2 The data island in the template — `src/report-template/index.html:18`

```html
<script id="forensight-data" type="application/json">__FORENSIGHT_DATA_JSON__</script>
```

The `<noscript>` below it says the report needs JavaScript and that it makes no external requests.
`<meta name="referrer" content="no-referrer" />` (line 6) is belt-and-braces: even if a link were
ever followed, no referrer would leak the report's path.

### 3.3 Injection — `src/ForenSight.Core/ReportGenerator.cs:167-219`

```csharp
var tokenCount = template.Split(DataToken).Length - 1;
if (tokenCount != 1)
    throw new InvalidOperationException(...);
...
var injected = new System.Text.StringBuilder();
injected.Append(GzipBase64(Serialize(shell)));
for (var i = 0; i < byModule.Count; i++)
{
    injected.Append("</script>\n<script id=\"").Append(islands[i].ElementId)
        .Append("\" type=\"application/json\">")
        .Append(GzipBase64(Serialize(byModule[i].Value)));
}
var html = template.Replace(DataToken, injected.ToString());
```

Line by line:

- **The token-count check (172-176)** fails loudly if the template is stale (0 tokens: injection
  would silently do nothing) or if the token was duplicated (2+: two data blobs). The frontend
  deliberately never writes the token string in its own JS (`data.js:10-16` explains why): a second
  copy in the bundle would be replaced too.
- **One substitution point, several islands.** The token sits inside the first `<script>`. The
  injected text closes it and opens one island per module. The template's own trailing `</script>`
  closes the last. **Every `<` in the injected text is the generator's own.** The payloads are
  base64, whose alphabet `[A-Za-z0-9+/=]` cannot contain `<`, `>`, `&`, `'` or `"`.
- **Module order is first-seen order** (178-191), which is collection order. That is the order the
  sidebar and charts narrate in.

The encoder, `ReportGenerator.cs:160-161`:

```csharp
private static readonly JsonSerializerOptions CompactOptions =
    new(ForenSightJsonContext.Default.Options) { WriteIndented = false };
```

It is *cloned* from the source-generated context's options rather than declared fresh. The
default `JavaScriptEncoder` escapes `<` as `<`. That is the *first* belt against breakout, and
cloning carries it over by construction. The contract doc warns: **do not switch to
`UnsafeRelaxedJsonEscaping`** here.

And the wrapper, `ReportGenerator.cs:289-295`:

```csharp
private static string GzipBase64(byte[] utf8Json)
{
    using var compressed = new MemoryStream(utf8Json.Length / 4);
    using (var gzip = new GZipStream(compressed, CompressionLevel.Optimal, leaveOpen: true))
        gzip.Write(utf8Json);
    return Convert.ToBase64String(compressed.GetBuffer(), 0, (int)compressed.Length);
}
```

`SerializeToUtf8Bytes` (line 224) is used instead of `Serialize` because gzip wants bytes, and a
97 MB JSON *string* would be ~194 MB of UTF-16 re-encoded to UTF-8 anyway. The inner `using`
block matters: `GZipStream` writes its footer only when disposed, so the stream must be closed
before the buffer is read.

### 3.4 Decoding with built-in APIs — `src/report-template/src/modules/data.js:42-60`

```js
async function decodeIsland(elementId) {
  const node = document.getElementById(elementId);
  if (!node) throw new Error(`report data island '${elementId}' is missing`);
  const raw = node.textContent?.trim();
  if (!raw) throw new Error(`report data island '${elementId}' is empty`);
  const bytes = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  const parsed = JSON.parse(await new Response(stream).text());
  node.textContent = "";
  return parsed;
}
```

`atob` turns base64 into a binary string, `Uint8Array.from` into bytes, `Blob.stream()` into a
stream, `DecompressionStream` un-gzips it, and `Response.text()` collects UTF-8 text. All of these
are built-in and work under `file://`. No decompression library is needed.
`node.textContent = ""` is the 18.8 MB memory saving from section 2.5.

Failure handling is asymmetric on purpose. The **shell** decode (`decodeInjectedData`, 62-71)
catches and returns `null`, so the report shows the "Template preview — no data injected" state.
That is also what an un-injected template or a browser without `DecompressionStream` produces,
because the token isn't valid base64 and `atob` throws. A **module** island that fails rethrows,
and `lazy-views.js` renders a red card: *"This view is NOT empty — it is unread."* Section 1.9's
"empty is a result" rule is enforced in code.

`readInjectedData` (30-35) memoises the *promise*, and does it before the island is emptied. A
second call must not find an empty `<script>` and wrongly show the preview state over a good
report.

### 3.5 The one DOM chokepoint — `src/report-template/src/modules/dom.js:6-33`

```js
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value == null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "dataset") { ... }
    else if (key.startsWith("on") && typeof value === "function") {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key.startsWith("on")) {
      continue;
    } ...
  }
  ...
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
```

Every piece of UI goes through `el`. Strings become **text nodes**, never markup. An `on*`
attribute is accepted only as a *function* (wired by `addEventListener`). An `on*` key with a
string value is silently dropped, so data can never become an inline handler. This is the
render-time belt. `ReportGeneratorTests.Embedded_template_contains_no_innerHtml_style_sinks`
(`tests/ForenSight.Tests/Functional/ReportGeneratorTests.cs:312-325`) greps the *built* template
and fails if `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write` appears anywhere,
including in third-party code.

One remaining attribute sink is worth reading closely: `critical-hits.js:28-30` builds
`data:${ThumbnailMime};base64,${ThumbnailBase64}` and sets it as an `<img src>`. An `<img>` never
executes script from a `data:` URL, and the MIME is set by `ThumbnailStage`, not by a collector. A
stricter design would still check the MIME against `{"image/jpeg","image/png"}` in the frontend
before use, so the safety doesn't depend on a backend invariant.

### 3.6 The breakout tests — `ReportGeneratorTests.cs:359-401`

```csharp
const string payloadValue = "</script><img src=x onerror=\"alert('" + canary + "')\">";
...
Assert.DoesNotContain(canary, html, StringComparison.Ordinal);
```

The first test puts an XSS payload with a unique canary into a fact and asserts that the canary
appears **nowhere in the raw bytes of `report.html`**, then decodes the island and asserts the
value round-trips **unchanged** (the report redacts nothing). The second asserts that every
island's raw text contains no `<` at all (base64 belt) *and* that the decoded JSON contains no
literal `<` (encoder belt). Checking both belts separately means that removing either one fails a
test.

### 3.7 CSV export — `src/report-template/src/modules/export.js:70-75`

```js
function csvCell(value) {
  let s = value == null ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (/[",\n\r]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}
```

This is RFC 4180 quoting plus OWASP's formula-injection defence (a leading apostrophe). CSV and
JSON exports also mask credential-shaped fields (`CREDENTIAL_KEY_PATTERN =
/password|passphrase|secret|key\b/i`, `data.js:142`). The **on-screen report masks nothing**. That
is a locked product decision: the examiner must see every value.

### 3.8 Tree-shaken Chart.js — `src/report-template/src/modules/charts.js:1-40`

`charts.js` imports `Chart` plus exactly the controllers, elements and scales it uses (bar, line,
doughnut, polar area, the category/linear/log/radial scales, tooltip, legend, title) and the
treemap plugin, then calls `Chart.register(...)` once. That is Chart.js's documented tree-shaking
pattern. `import Chart from "chart.js/auto"` would pull in everything.

### 3.9 Tokens and print — `src/report-template/src/style.css`

Tokens are declared once in Tailwind v4's `@theme` block (lines 10-43). `--color-accent-cyan:
#06b6d4` gives both a CSS variable and `text-accent-cyan`/`bg-accent-cyan` utilities.

The glass card (lines 101-107) is exactly `UI.md` §3. Its comment notes that the report "has no
live-updating surfaces", so blur is safe on every card here. The static-chrome rule is a GUI
concern, not a report one.

The print palette (62-83) lives on plain `:root`, **not** inside `@media print`. Chart.js draws to
a `<canvas>` using colours it reads with `getComputedStyle`, and a variable defined only inside a
print media query is invisible to JavaScript while the screen query is active. So `theme.js` reads
`--print-color-*` by name for print canvases. The `@media print` block (602 onwards) re-points
every screen token at its print twin in one place (607-625). Other key lines:

```css
* { -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }
.glass-card { background: var(--color-bg-surface) !important;
  -webkit-backdrop-filter: none !important; backdrop-filter: none !important; ... }
.view.view-hidden { display: block !important; }
.view + .view { break-before: page; }
.chart-screen-only { display: none !important; }
.chart-print-only { display: block !important; }
```

That is, in order: keep the severity tints on paper, flatten the glass, show every view in DOM
(sidebar) order with a page break between views, and always print each chart's *default*
structure so the kebab-menu toggles can't change the printed exhibit. Further down, `.truncate`
gets `overflow-wrap: anywhere`, because a URL has no spaces and would otherwise run off the page.
The cyan accent becomes `#0e7490` for print: the screen cyan measures about 2.3:1 contrast on
white, and the comment calls this the "same hue, darkened for paper — not a new brand color".

### 3.10 Lazy views — `src/report-template/src/modules/lazy-views.js:17-32`

```js
const BUILDS_PER_IDLE_SLOT = 1;
const NAVIGATION_QUIET_MS = 400;
```

Each non-default view registers a builder. The router builds a view on first navigation.
`requestIdleCallback` fills the rest one view per idle slot, and a `beforeprint` handler flushes
whatever is left. Both numbers came from measured problems: three builds per slot made the
"background" work block clicks, and without the 400 ms quiet period an idle build started between
two quick sidebar clicks.

---

## 4. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Bundler | Tool that follows imports and produces a small set of output files | Vite, `vite.config.js` |
| Tree-shaking | Removing exports nothing imports | Chart.js `register` in `charts.js` |
| Minifier | Rewrites CSS/JS smaller; may drop "redundant" prefixed properties | The `cssTarget` glass bug |
| CSS target | The browsers the minifier assumes; controls prefixing | `cssTarget` in `vite.config.js` |
| Inlining / `data:` URI | Embedding a file's bytes as base64 text inside CSS/HTML | Six woff2 fonts, the logo, thumbnails |
| vite-plugin-singlefile | Vite plugin that inlines all JS/CSS/assets into one HTML | Produces `template.html` |
| JIT / content detection | Tailwind generating only the classes found in your sources | `@import "tailwindcss"` in `style.css` |
| `@theme` | Tailwind v4 block defining design tokens as CSS variables and utilities | `style.css:10-43` |
| Data island | Non-executing `<script type="application/json">` holding data | `#forensight-data`, `#forensight-data-mN` |
| Injection token | Placeholder string replaced by the generator | `__FORENSIGHT_DATA_JSON__` |
| Shell island | Small island with metadata, counts and the island manifest | `ReportShell` → `#forensight-data` |
| `DecompressionStream` | Built-in browser API to un-gzip a stream | `data.js:50` |
| Time-to-first-paint | Delay until the user sees anything | 26–38 ms for the Dashboard on a 9,756-fact report |
| Report volume budget | Cap on rows carried into the HTML | `ReportBudget`, 5,000 per sub-artifact |
| Evidentiary floor | Findings get the budget first | `ReportBudget.cs:29-33` |
| Fair share | Budget split across a table's sources | `AllocateFairShare` |
| Pagination vs virtualisation | Build one page of rows vs build only visible rows while scrolling | `PAGE_SIZE = 250`; virtualisation rejected |
| XSS sink | API that parses a string as HTML/JS | `innerHTML` etc., banned by test |
| CSV injection | Spreadsheet treating `=…` cells as formulas | `csvCell` in `export.js` |
| Stacking context | A layer within which `z-index` is scoped; `backdrop-filter` creates one | The Export-menu-behind-content bug |
| `print-color-adjust: exact` | Ask the browser to print backgrounds as designed | `style.css:630` |
| `beforeprint` | Event fired before printing; lets JS finish the document | Lazy view flush, `print-modes.js` |

---

## 5. What we could have done differently

**A viewer app instead of a document.** Magnet AXIOM's Portable Case ships a viewer and a case
database. Autopsy keeps a SQLite case DB and generates reports from it. KAPE writes CSV for Eric
Zimmerman's Timeline Explorer. Velociraptor's offline collector writes a ZIP of JSONL. Every one of
them separates *the store* from *the view*. ForenSight arrived at the same split (`facts.json`
complete as JSONL + `report.html` bounded), but only after incident rpt-7. Next time, design the
bounded exhibit and the complete record as two artifacts from day one, and budget the exhibit
before the first large scan.

**Columnar or dictionary encoding.** Field keys were 12.6% of the facts payload. A `columns[]` +
`rows[][]` encoding per module would remove that, but gzip already collapses most of the
repetition, and the change would touch every frontend reader. The plan declined it as not worth it
yet. That was the right call.

**Virtualised tables.** They give smooth scrolling through 5,000 rows, but make print, find-in-page
and accessibility harder. With a 5,000 cap and 250-row pages the gain is small. If the cap is ever
lifted, revisit.

**A Content Security Policy.** The built template has no CSP `<meta>` tag. A policy such as
`default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline';
font-src data:` would turn "we make no network requests" from a promise into a browser-enforced
rule. Inline scripts would need `'unsafe-inline'` or hashes, which single-file bundling makes
awkward but workable (hashes can be computed at build time). This is the most valuable piece of
hardening still missing.

**Checking in the built artifact.** It keeps Node out of the .NET build, which is a real gain, but
it means the template can go stale against its source. Staleness tests catch specific strings,
not everything. The alternative is a CI job that runs `npm ci && npm run build` and diffs the
result against the checked-in file. Given the CI budget (release tag only, see
[Chapter 14](14-build-packaging-release.md)), a local pre-commit check is the cheaper version.

**Prefer a computed-style check to a source check.** The glass bug would have been caught by one
headless-browser assertion (`getComputedStyle(card).backdropFilter !== 'none'`). A small Playwright
smoke test over a sample report (the fonts load, glass computes, no console errors, print emulation
has no blur) would guard many "the product is dead but the build is green" bugs at once.

---

## 6. Common mistakes & how we caught them

1. **Glass silently dropped by the minifier** (`e4490ac`). 315 flat cards in every report. It was
   caught by looking at the real report and confirmed headlessly with computed style. Fixed with
   `cssTarget`.
2. **Export menu drawn behind content, and its print items did nothing** (`152a62b`). The
   dropdown's `z-index: 30` was scoped to the top bar's stacking context, created by its
   `backdrop-filter`. Fixed by raising the bar itself. In the same commit, "Summary exhibit" and
   "Complete record" threw `TypeError: t is not a function` because `renderTopbar` never forwarded
   `flushAllViews`. Nothing surfaced the error because it happened inside a click handler.
   `print-modes` now refuses *loudly*. It was found "by driving the real menu in a browser rather
   than reading the code".
3. **An undeclared module hid real evidence.** `crossplatform.contentextraction` shipped **4,586
   facts** with no `ModulesRun` entry, so the sidebar never showed them. `resolveModules`
   (`data.js:125-132`) now unions declared modules with any module that has facts.
4. **The dashboard counted the exhibit, not the scan.** 51,270 against a real 345,803. Fixed with
   `CompleteCount`.
5. **Safari's 10,000 rows vanished** under first-come budget allocation. Fixed with fair share and
   per-source disclosure.
6. **Eager DOM building froze the tab** at 42k+ facts (`main.js:78-86`). Fixed with lazy views plus
   a `beforeprint` flush.
7. **Documentation drift.** `report-data-contract.md` still says the frontend "masks any field named
   `password` behind a reveal control". The code and a test
   (`Embedded_template_masks_credentials_only_in_exports_never_on_screen`) say the screen masks
   nothing and only exports mask. `PLAN-REPORT-SCALE.md` still says "NOT APPROVED" though A and B
   shipped, and `CLAUDE.md` still names Inter/JetBrains Mono. When prose and a test disagree, trust
   the test, then fix the prose.

---

## 7. Self-check

1. Why can't the report load Chart.js from a CDN, even though every browser caches it?
   <details><summary>Answer</summary>It is opened offline from <code>file://</code>, often on air-gapped machines; any outbound request both fails and leaks that the case exists. UI.md §0/§10 ban all network requests.</details>
2. What does tree-shaking need from a library to work?
   <details><summary>Answer</summary>Static ES module exports that can be imported separately, so the bundler can see what is unused without running code. Chart.js provides this and requires <code>Chart.register</code> of the parts you use.</details>
3. Why is a `<script type="application/json">` not executed, and why is it still not automatically safe?
   <details><summary>Answer</summary>Browsers only execute scripts with a JavaScript MIME type. But the HTML parser ends any script element at the first literal <code>&lt;/script&gt;</code>, so data containing that string can break out.</details>
4. Name the two independent belts against island breakout.
   <details><summary>Answer</summary>The default System.Text.Json encoder escapes <code>&lt;</code> as <code><</code>; and the payload is base64, whose alphabet cannot contain <code>&lt;</code> at all.</details>
5. Why did the generator assert the token appears exactly once?
   <details><summary>Answer</summary>Zero means a stale template where injection silently does nothing; two or more means duplicated islands. Both must fail loudly.</details>
6. On the measured macOS report, what fraction of `report.html` was the app shell, and what does that imply?
   <details><summary>Answer</summary>0.56% (548,714 of 97,409,591 bytes). Optimising JS/CSS was pointless; every lever had to target the data island.</details>
7. Why does compressing the island not by itself fix time-to-first-paint on a huge report?
   <details><summary>Answer</summary>The browser still has to decode and parse the entire payload before rendering anything. Splitting into a small shell island plus lazily decoded module islands is what lets the dashboard paint first.</details>
8. Why was `CompressionLevel.Optimal` chosen over `SmallestSize`?
   <details><summary>Answer</summary>SmallestSize was only 2.2% smaller (15,552,360 vs 15,898,572 bytes) but took 2.8× as long (2,658 ms vs 945 ms).</details>
9. Why does a failed module island render a red notice instead of an empty view?
   <details><summary>Answer</summary>An empty view is a legitimate forensic result ("found nothing"); a silently blank failed view would be read as a false negative finding.</details>
10. Why do print colour tokens live on `:root` rather than inside `@media print`?
    <details><summary>Answer</summary>Chart.js draws on canvas with colours read via getComputedStyle; values defined only inside a print media query are invisible to JS while the screen query is active.</details>
11. How did a `z-index: 30` dropdown end up behind content?
    <details><summary>Answer</summary>Its parent top bar had <code>backdrop-filter</code>, which creates a stacking context; the dropdown's z-index only ordered it inside the bar, and the bar itself had no z-index, so later content painted over it.</details>
12. Why is "summary" the default print mode, and what makes it defensible?
    <details><summary>Answer</summary>A full print runs to ~1,300–1,700 pages that no one reads. The summary states what it omits and cites the complete facts.json by fact count and SHA-256, so the omission is counted and verifiable.</details>
13. What two guards run before a thumbnail is decoded, and why both?
    <details><summary>Answer</summary>A 25 MB source-size cap (cheap, pre-read) and a 40-megapixel declared-canvas cap from the header (stops decompression bombs: small files that declare huge canvases).</details>
14. The budget once exempted findings. What changed and why?
    <details><summary>Answer</summary>An 8,102-row PII Hit table rendered under a 5,000 cap because every row was a finding. The cap became absolute (2026-09-13), with findings spending it first, most severe and newest first.</details>

---

## 8. Hands-on exercises

1. **Build and inspect the template.** `cd src/report-template && npm ci && npm run build`. Open
   `dist/template.html` directly in a browser: you should see the "Template preview" card, with
   both Plex faces rendered. Then count inlined assets:
   `grep -o "data:[a-z/0-9+-]*;base64" dist/template.html | sort | uniq -c`. Do not copy it into
   `Resources/` unless you changed source on purpose.
2. **Prove the glass fix.** In the browser console of a real report, run
   `getComputedStyle(document.querySelector('.glass-card')).backdropFilter`. Then comment out
   `cssTarget` in a scratch copy of the config, rebuild, and look at the minified CSS for
   `backdrop-filter`. Revert.
3. **Measure your own report's islands.** Pick a report you generated on a test VM (never real case
   data). Extract each `<script id="forensight-data…">` body, base64-decode, gunzip, and print its
   byte size and fact count. Compare the shell island to the module islands.
4. **Try to break out.** Write an xUnit test like `Attacker_controlled_field_cannot_appear_literally_in_the_report_bytes`,
   but put the payload in a **field key** instead of a value, and in `SubArtifact`. Does it still
   pass? Explain why.
5. **Print emulation.** In Chrome DevTools, Rendering → "Emulate CSS media type: print". Check that
   glass is flat, every view shows, and the charts switch to their print canvases. Then try
   `print-modes`' "complete" option on a small report and compare the page estimate with the
   actual page count.
6. **Draft a CSP.** Add a `<meta http-equiv="Content-Security-Policy">` to a scratch copy of the
   built template and find the smallest policy under which the report still renders. List every
   directive you needed and why.

---

## 9. Further reading

- [Vite — Building for production](https://vite.dev/guide/build) — what `vite build` does and how
  targets and inlining are configured.
- [vite-plugin-singlefile README](https://github.com/richardtallent/vite-plugin-singlefile) — the
  exact config overrides the plugin applies, and its caveats.
- [Tailwind CSS — Detecting classes in source files](https://tailwindcss.com/docs/detecting-classes-in-source-files)
  — why dynamic class names vanish, and `@source`.
- [Tailwind CSS v4.0 announcement](https://tailwindcss.com/blog/tailwindcss-v4) — CSS-first config
  and `@theme` tokens.
- [Chart.js — Integration](https://www.chartjs.org/docs/latest/getting-started/integration.html) —
  tree-shaking and `Chart.register`.
- [MDN — DecompressionStream](https://developer.mozilla.org/en-US/docs/Web/API/DecompressionStream/DecompressionStream)
  — the native gzip decoder the report relies on.
- [OWASP — DOM based XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html)
  — safe vs unsafe sinks, the model behind `dom.js`.
- [OWASP — CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection) — why `csvCell`
  prefixes formulas.
- [MDN — Stacking context](https://developer.mozilla.org/en-US/docs/Web/CSS/CSS_positioned_layout/Understanding_z-index/Stacking_context)
  — the rule behind the Export-menu bug.
- [web.dev — Create OS-style backgrounds with backdrop-filter](https://web.dev/articles/backdrop-filter)
  — how the glass effect works and what it costs.
- [MDN — Printing](https://developer.mozilla.org/en-US/docs/Web/CSS/Guides/Media_queries/Printing)
  and [print-color-adjust](https://developer.mozilla.org/en-US/docs/Web/CSS/print-color-adjust) —
  print media, page breaks, and keeping backgrounds.
- [Velociraptor — Offline collections](https://docs.velociraptor.app/docs/deployment/offline_collections/)
  — an industry precedent for "complete record as JSONL, view elsewhere".
