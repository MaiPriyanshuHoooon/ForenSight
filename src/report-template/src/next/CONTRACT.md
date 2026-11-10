# Report "next" — build contract (branch `ui/apple-redesign`)

The new report UI, built from the approved mockups in `design/apple-redesign/` onto the REAL data contract
(`docs/report-data-contract.md`). The old UI (`src/report-template/src/main.js`) stays untouched and keeps shipping
until the operator switches over. Three agents build this in parallel; this file is the seam between them.

## Build
- Entry `src/report-template/next.html` (copy of `index.html`: same `__FORENSIGHT_DATA_JSON__` token, loads `/src/next/main.js`).
- Config `src/report-template/vite.next.config.js` — same plugins as `vite.config.js` (import and reuse the sink guard, don't copy it), `input: next.html`, `outDir: dist-next`, output renamed to `dist-next/template.html`.
- `npm run build:next` builds it. `dist-next/` gets gitignored like `dist/`.
- **No innerHTML / outerHTML / insertAdjacentHTML anywhere** — the build fails on it. The mockups use innerHTML; port them to `el()` from `src/modules/dom.js` (or `document.createElementNS` for SVG).
- Offline only: no fetch, no CDN, fonts self-hosted (reuse `src/fonts.css`).

## Reuse, don't rewrite (old modules under `src/modules/`)
Data: `data.js` (`readInjectedData`, `readModuleFacts`, `regroupShell`, `resolveModules`, `indexFromStats`, `collectColumns`, `pickFilterFields`, `pickTimestampField`), `field-labels.js`, `theme.js` `severityTier`, `dom.js` (time-zone formatting, `fmtN`, `highlight`), `sub-artifact-briefs.json`, `thesaurus.json`.
Logic: `verdict-hero.js parseVerdict`, `insight-story.js buildStory`, `machine-conclusions.js buildConclusions`, `correlation.js parseFinding`, `correlation-flow.js buildChain/kindOf`, `filter-search.js` matching, phone data helpers. Import their pure functions; build new DOM. If a function you need is tangled with DOM, extract it into a pure export in the old file (behaviour-preserving) rather than duplicating it.
Main.js's data plumbing (document-hit reshape, Triage Verdict removal from the index, lazy islands, island-failure card) must behave identically — read `main.js` and port it.

## Ownership (one owner per file — never edit another agent's files; ask the main session instead)
| Agent | Owns |
|---|---|
| **A — shell** | `next.html`, `vite.next.config.js`, `package.json` script, `src/next/main.js`, `src/next/app.js`, `src/next/router.js`, `src/next/styles/**` (foundation + 5 themes), `src/next/shell/**` (sidebar, toolbar, ⌘K search, theme picker, export menu, print), `src/next/screens/dashboard.js`, `story.js`, `machine.js`, `activity.js`, `tools/ui-next/build-compare.sh`, `tools/ui-next/compare.html` |
| **B — artifact pages** | `src/next/views/**`: `page.js` (sub-artifact page), `table.js` (the modern table every sub-artifact falls back to), `drawer.js` (record drawer/sheet), the 18 archetype views, `views/registry.js` |
| **C — evidence screens** | `src/next/screens/correlation.js`, `critical.js` (Critical hits), `malware.js`, `integrity.js` (Scan integrity + footprint log), `search.js` (Filter search), `device.js` (phone device card + phone views) |

Shared CSS: put view-specific CSS beside the view (`views/*.css`, `screens/*.css`); only A edits `styles/`. Use the CSS variables A defines (copy names from `design/apple-redesign/foundation.css` — A keeps those names so B and C can start immediately).

## The `app` object (A creates it, everyone receives it)
```js
app = {
  shell,            // decoded shell island (ScanMetadata, FootprintEntries, Truncations, ModuleIslands)
  meta,             // shell.ScanMetadata
  modules,          // resolveModules(...) output: [{ Id, DisplayName, IncompleteReason, NotRun, IsAnalyzer, ... }]
  index,            // Map moduleId -> Map subArtifact -> { count, completeCount, low, medium, high, critical }
  facts(moduleId),  // Promise<Fact[]> — memoized island decode (after main.js-equivalent reshape)
  allFacts(),       // Promise<Fact[]> — every island, Triage Verdict excluded
  verdict(),        // Promise<Fact|null> — the Triage Verdict fact
  go(route),        // navigate: '#/dashboard', '#/m/<moduleId>/<subArtifact>', '#/correlation', ...
  openRecord(fact, { title, siblings }),  // B's drawer.js, re-exported by A
  isPhone,          // EvidenceSource.Kind !== 'Computer'
}
```
Screens export `mount(host, app)`; return an optional `{ unmount() }`. A's router calls them.
B exports from `views/page.js`: `mountSubArtifact(host, app, moduleId, subArtifact)`.

## Design rules
- **The apple-design skill (`~/.claude/skills/apple-design/SKILL.md`) governs.** Read it first. The mockups are the visual target: `design/apple-redesign/top/*.html`, `artifacts/*.html`, `ARCHETYPES.md`, `archetype-map.json`, PNGs in `design/apple-redesign/png/`.
- Themes (operator choice 2026-11-10): **ForenSight Blue (default)**, **Horizon**, **Spruce**, **Ember**, **Case File** (light — must be fully legible, no hard-coded dark wells). Tokens come from `theme-blue.css`, `theme-more.css` (horizon/spruce/ember), `theme-paper.css`. No hard-coded colours in views — chart colours read CSS variables so they follow the theme.
- Severity: four tiers, fixed colours in every theme. Critical splits into encryption (solid pill, lock) vs live indicator (outlined, target).
- What the mockups lacked and the old UI has — **all must exist**: the charts (facts per module, severity mix, footprint timeline), the correlation **flow strip** / chain graph, filters on every view, column search, sort, export (CSV/JSON/print), time-zone toggle, truncation disclosures, "module ran but collected nothing" states, incomplete/not-run warnings, island-failure card.
- Viz interaction standard: every graph card has zoom in/out/reset/expand, dragged nodes stay put, hover tooltips, click opens details, filters.
- A second view must earn its place: if an archetype view renders the same rows as a plain list on real data, use the table.
- Module names: the registry's `DisplayName` stays the label of a module. Grouping the sidebar by investigator question (User activity · Files · Web & comms · Persistence & execution · System · Findings) is allowed and encouraged — derive it from `archetype-map.json` / sub-artifact, not from a hard-coded id→name table.
- One-line code comments. Footprint/report wording stays exhaustive.

## Data and verification
Real scans, already prepared on the external SSD (do not copy them into the repo):
`/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/data/{mac-live,mac-lab,windows-vm,windows-laptop,linux,iphone,android}.html`
Inject into your build: `python3 tools/ui-next/reinject.py <data.html> src/report-template/dist-next/template.html <out.html>` — write outputs to `/Volumes/exFAT/ForenSight-runs/2026-11-10-ui-next/new/`.
Render: `swift design/apple-redesign/render.swift "<out.html>#/route" <png> 1440 0` and LOOK at every PNG with Read. Check JS errors with the probe pattern (a WKUserScript capturing `error`/`unhandledrejection`) — zero errors on all 7 datasets.
Never use `open` or launch any GUI app. Never `git commit` — the main session commits.
