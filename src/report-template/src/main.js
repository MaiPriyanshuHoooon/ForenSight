import "./style.css";
import { el, clear, slug, setDisplayTimeZone } from "./modules/dom.js";
import { readInjectedData, readModuleFacts, moduleFactsNow, groupFacts, resolveModules, indexFromStats, indexFromFacts, summarizeIndex } from "./modules/data.js";
import { renderTopbar } from "./modules/topbar.js";
import { renderSidebar } from "./modules/sidebar.js";
import { renderDashboard, renderModuleDashboard } from "./modules/dashboard.js";
import { renderModulesOverview } from "./modules/modules-overview.js";
import { renderSubModuleView, expandTablesForPrint, restoreTablesAfterPrint } from "./modules/facts-table.js";
import { renderScanIntegrity } from "./modules/scan-integrity.js";
import { renderFilterSearch } from "./modules/filter-search.js";
import { renderCriticalHits } from "./modules/critical-hits.js";
import { renderMalwareDetection } from "./modules/malware-detection.js";
import { renderCorrelation, CORRELATION_MODULE } from "./modules/correlation.js";
import { renderMachineSummary } from "./modules/correlation-machine.js";
import { isPhoneReport, renderDeviceSummary } from "./modules/phone.js";
import { isRamManifestSubArtifact, renderRamManifestView } from "./modules/ram-manifest.js";
import { isCarvedRecoverySubArtifact, renderCarvedFilesView } from "./modules/carved-files.js";
import { PHONE_VIEWS, hasPhoneViz, mountPhoneView } from "./modules/phone-views.js";
import { drawForPrint } from "./modules/phone-viz-kit.js";
import "./modules/phone-viz.css";
import "./modules/insight.css";
import "./modules/alt-views/alt-views.css";
import "./modules/alt-views/chat.css";
import "./modules/alt-views/alt-views-batch-b.css";
import "./modules/alt-views/alt-views-batch-c.css";
import { INSIGHT_VIEWS, mountStory, mountUserActivity } from "./modules/insight-views.js";
import { mountVerdictHero } from "./modules/verdict-hero.js";
import { CONTENT_MODULE_ID, splitDocumentViews, splitPairIds, resolveTruncation } from "./modules/document-split.js";
import { initRouter } from "./modules/router.js";
import { drawPrintCharts } from "./modules/kebab.js";
import { createLazyViewBuilder } from "./modules/lazy-views.js";
// Same asset topbar.js renders, so the bundle inlines one copy for both uses.
import logoUrl from "./assets/forensight-mark.png";

function renderTemplatePreviewState(root) {
  clear(root);
  const swatch = (label, cls) => el("div", { class: "flex items-center gap-2" }, [el("span", { class: `w-3 h-3 rounded-full ${cls}` }), el("span", { class: "text-[12px] text-text-secondary" }, label)]);

  root.appendChild(
    el("div", { class: "min-h-screen flex items-center justify-center p-6" }, [
      el("div", { class: "glass-card max-w-xl w-full p-8 space-y-5" }, [
        el("div", { class: "flex items-center gap-3" }, [
          el("span", { class: "w-2.5 h-2.5 rounded-full bg-warning-amber" }),
          el("h1", { class: "text-[18px] font-semibold text-text-primary" }, "Template preview — no data injected"),
        ]),
        el(
          "p",
          { class: "text-[13px] text-text-secondary leading-relaxed" },
          "This is the raw ForenSight report build. The forensight-data script tag still contains its " +
            "un-injected placeholder (or no valid JSON), so there is no scan to render. When core-backend " +
            "generates a real report it replaces that placeholder with the scan payload described in " +
            "docs/report-data-contract.md, and this screen is replaced by the full report."
        ),
        el("div", { class: "grid grid-cols-2 gap-3 pt-2" }, [
          swatch("Low / informational", "bg-low-slate"),
          swatch("Medium", "bg-warning-amber"),
          swatch("High", "bg-high-rose"),
          swatch("Critical", "bg-critical-red"),
        ]),
        el("div", { class: "pt-3 border-t border-border-rest space-y-1" }, [
          el("p", { class: "font-sans text-[15px] text-text-primary" }, "Inter — the quick brown fox jumps over 0123456789"),
          el("p", { class: "mono text-[13px] text-text-secondary" }, "Inter, tabular figures — SHA256 a3f9…c02e · 192.168.1.1 · 0O1lI"),
        ]),
      ]),
    ])
  );
}

/** A report that has data and could not render it must say exactly that, loudly. The preview
 * state above is not a substitute: it states there is no data, which on a real report is false. */
function renderFatalState(root, error) {
  clear(root);
  root.appendChild(
    el("div", { class: "min-h-screen flex items-center justify-center p-6" }, [
      el("div", { class: "glass-card max-w-xl w-full p-8 space-y-4" }, [
        el("h1", { class: "text-[18px] font-semibold text-high-rose" }, "This report could not be rendered"),
        el("p", { class: "text-[13px] text-text-secondary leading-relaxed" },
          "The scan data is present in this file but the report failed to build from it, so nothing " +
          "below can be read as a finding — not even an absence of one. The complete, untrimmed record " +
          "is in facts.json beside this report."),
        el("p", { class: "mono text-[12px] text-text-muted break-all" }, String(error?.message ?? error)),
      ]),
    ])
  );
}

/** Creates one hidden `<section class="view">` per view — Dashboard (Level 1), one per parent
 * module's dashboard (Level 2), one per sub-artifact (Level 3), Critical Hits, Filter Search, and
 * Scan Integrity — in exactly sidebar order (print relies on this DOM order to render every view
 * sequentially, UI.md §7 v2.1 print-completeness rule, so it must stay in sync with sidebar.js's
 * own module/sub-artifact walk).
 *
 * Only Dashboard's CONTENT is built here, synchronously — it's the default landing view and is
 * already cheap (a few stat tiles and chart cards, no per-fact rows). Every other view's content
 * is registered with `lazyViews` instead of built immediately: at 42k+ facts, eagerly building
 * every sub-artifact table (a visible row AND a hidden detail row per fact, times every
 * sub-artifact, times every module) was hundreds of thousands of DOM nodes created before the
 * page could even paint — long enough for the browser to offer to kill the tab. `lazyViews`
 * builds a view's content the first time it's actually navigated to (see initRouter below) and
 * fills the rest in during idle time, with `beforeprint` as the escape hatch that guarantees
 * every view is complete for a printed exhibit even if the operator never opened it on screen.
 *
 * The section list itself comes from `viewIndex` — the shell island's precomputed per-sub-artifact
 * counts — so the whole skeleton exists before a single facts island is decoded. Each registration
 * declares which modules' islands it needs (`whenModules`); lazyViews awaits those before running
 * the builder, and says so on screen if one will not decode. */
function buildViews(contentPane, lazyViews, { modules, shown, viewIndex, subArtifactsOf, readAllFacts, whenModules, footprintEntries, scanMetadata, truncations, summary, footprintCount, elevationCount }) {
  const viewIds = new Set(["dashboard", "correlation", "machine-summary", "modules-overview", "critical-hits", "malware-detection", "filter-search", "scan-integrity"]);
  // Every cross-module view reads the whole exhibit, so it waits on every island.
  const whenAll = whenModules(modules.map((m) => m.Id));
  // The Triage Verdict fact rides in the correlation island only as transport; it is read here and nowhere else.
  const hasCorrelation = modules.some((m) => m.Id === CORRELATION_MODULE);
  const whenVerdict = hasCorrelation ? whenModules([CORRELATION_MODULE]) : () => true;
  const verdictFact = () => (moduleFactsNow(CORRELATION_MODULE) ?? []).find((f) => f.SubArtifact === "Triage Verdict") ?? null;

  const dashboardView = el("section", { id: "view-dashboard", class: "view" });
  contentPane.appendChild(dashboardView);

  // Correlation: the engine's findings plus the machine summary; reads every island (Programs, Endpoints, cited rows).
  const correlationView = el("section", { id: "view-correlation", class: "view" });
  contentPane.appendChild(correlationView);
  lazyViews.register("correlation", () => renderCorrelation(correlationView, { facts: readAllFacts(), modules, truncations, scanMetadata }), whenAll);

  if (!isPhoneReport(scanMetadata)) {
    // Computer scans: Story (story + data movement) and User Activity sit beside Dashboard and Correlation.
    const storyView = el("section", { id: "view-story", class: "view" });
    contentPane.appendChild(storyView);
    viewIds.add("story");
    lazyViews.register("story", () => mountStory(storyView, readAllFacts(), verdictFact()), whenAll);
    const activityView = el("section", { id: "view-user-activity", class: "view" });
    contentPane.appendChild(activityView);
    viewIds.add("user-activity");
    lazyViews.register("user-activity", () => mountUserActivity(activityView, readAllFacts()), whenAll);
  }

  if (isPhoneReport(scanMetadata)) {
    // A phone has no machine summary; the Device summary takes its place
    // (Gateways #26/#27, docs/mobile/mockup-report-communications.png).
    viewIds.delete("machine-summary");
    viewIds.add("device");
    const deviceView = el("section", { id: "view-device", class: "view" });
    contentPane.appendChild(deviceView);
    lazyViews.register("device", () => renderDeviceSummary(deviceView, { scanMetadata, facts: readAllFacts(), footprintEntries }), whenAll);
  } else {
    // Machine Summary: Programs and Network endpoints for the whole machine, right after Correlation.
    const machineView = el("section", { id: "view-machine-summary", class: "view" });
    contentPane.appendChild(machineView);
    lazyViews.register("machine-summary", () => renderMachineSummary(machineView, { facts: readAllFacts(), modules, truncations }), whenAll);
  }

  // Phone visualisations: only when the scan holds mobile calls or messages; hidden on computer scans.
  if (hasPhoneViz(viewIndex)) {
    for (const [id, , render] of PHONE_VIEWS) {
      viewIds.add(id);
      const section = el("section", { id: `view-${id}`, class: "view" });
      contentPane.appendChild(section);
      lazyViews.register(id, () => mountPhoneView(section, render, readAllFacts()), whenAll);
    }
  }

  // Level 1b — Modules overview: module tiles, then every module's summary
  // charts stacked below. Sits right after Dashboard in DOM/print order,
  // ahead of the per-module dashboards it summarizes.
  const modulesOverviewView = el("section", { id: "view-modules-overview", class: "view" });
  contentPane.appendChild(modulesOverviewView);
  lazyViews.register(
    "modules-overview",
    // Every module the operator selected gets a tile, including one that found nothing.
    () => renderModulesOverview(modulesOverviewView, { modules: shown, factsByModule: new Map(shown.map((m) => [m.Id, subArtifactsOf(m.Id)])) }),
    whenAll
  );

  shown.forEach((mod) => {
    // A module with no facts still gets its Level-2 view, which says why it is empty.
    const subArtifacts = viewIndex.get(mod.Id) ?? new Map();
    const moduleSlug = slug(mod.Id);
    const whenMine = whenModules([mod.Id]);

    // Level 2 — module dashboard, aggregating all of this module's sub-artifacts.
    const moduleViewId = `module-${moduleSlug}`;
    viewIds.add(moduleViewId);
    const moduleSection = el("section", { id: `view-${moduleViewId}`, class: "view" });
    contentPane.appendChild(moduleSection);
    lazyViews.register(moduleViewId, () => renderModuleDashboard(moduleSection, { module: mod, subArtifacts: subArtifactsOf(mod.Id) }), whenMine);

    // Level 3 — one view per sub-artifact. This is where the DOM cost actually lives.
    for (const sub of subArtifacts.keys()) {
      const viewId = `sub-${moduleSlug}-${slug(sub)}`;
      viewIds.add(viewId);
      const section = el("section", { id: `view-${viewId}`, class: "view" });
      contentPane.appendChild(section);
      // The RAM Capture Manifest is one structured record (fixed fields), not a bag of
      // same-schema facts, so it gets a dedicated detail card instead of the generic
      // column-table view. Every other sub-artifact goes through the generic renderer.
      lazyViews.register(
        viewId,
        () => {
          const list = subArtifactsOf(mod.Id).get(sub) ?? [];
          if (isCarvedRecoverySubArtifact(mod.Id, sub))
            return renderCarvedFilesView(section, { moduleName: mod.DisplayName, subArtifact: sub, facts: list });
          return isRamManifestSubArtifact(mod.Id, sub)
            ? renderRamManifestView(section, { moduleName: mod.DisplayName, subArtifact: sub, facts: list })
            : renderSubModuleView(section, {
                moduleName: mod.DisplayName,
                subArtifact: sub,
                facts: list,
                moduleId: mod.Id,
                siblings: (name) => subArtifactsOf(mod.Id).get(name) ?? [],
                allFacts: () => (whenAll() === true ? readAllFacts() : [...subArtifactsOf(mod.Id).values()].flat()),
                whenAll,
                truncationOf: (moduleId, name) => resolveTruncation(moduleId, name, truncations),
                // Gateway #19: present only when the report's volume budget trimmed THIS table --
                // view-aware, see resolveTruncation, so a split view never inherits another view's banner.
                truncation: resolveTruncation(mod.Id, sub, truncations),
              });
        },
        whenMine
      );
    }
  });

  // Critical Hits — a top-level view (like Filter Search/Scan Integrity):
  // always-on, automatic, severity-scoped, sits just ahead of the opt-in
  // Filter Search in both sidebar and print order.
  const criticalHitsView = el("section", { id: "view-critical-hits", class: "view" });
  contentPane.appendChild(criticalHitsView);
  lazyViews.register("critical-hits", () => renderCriticalHits(criticalHitsView, { facts: readAllFacts() }), whenAll);

  // Malware Detection — the pipeline's own view. Its findings are collected by File Types and the
  // keyword/hash analyzer and stay filed under both; this view gathers them so "did you find
  // malware?" has one place to look instead of three.
  const malwareView = el("section", { id: "view-malware-detection", class: "view" });
  contentPane.appendChild(malwareView);
  lazyViews.register("malware-detection", () => renderMalwareDetection(malwareView, { facts: readAllFacts(), footprintEntries }), whenAll);

  // Global Filter Search, a top-level view (like Scan Integrity).
  const filterSearchView = el("section", { id: "view-filter-search", class: "view" });
  contentPane.appendChild(filterSearchView);
  lazyViews.register("filter-search", () => renderFilterSearch(filterSearchView, { facts: readAllFacts(), modules }), whenAll);

  const integrityView = el("section", { id: "view-scan-integrity", class: "view" });
  contentPane.appendChild(integrityView);
  // No island needed: the footprint log rides in the shell island beside the metadata.
  lazyViews.register("scan-integrity", () => renderScanIntegrity(integrityView, { scanMetadata, footprintEntries }));

  renderDashboard(dashboardView, {
    scanMetadata, summary, footprintCount, elevationCount,
    // Computer scans lead with the triage verdict; it fills in once the correlation island has decoded.
    onHero: isPhoneReport(scanMetadata) ? null : (hero) => Promise.resolve(whenVerdict()).then(() => mountVerdictHero(hero, verdictFact(), truncations)).catch(() => {}),
  });

  // All views start hidden; the router (below) unhides exactly one. Class-
  // based, not the `hidden` attribute — see router.js's apply() for why.
  contentPane.querySelectorAll(".view").forEach((v) => {
    v.classList.add("view-hidden");
    v.setAttribute("aria-hidden", "true");
  });

  return viewIds;
}

async function renderReport(root, shell) {
  clear(root);
  const footprintEntries = Array.isArray(shell.FootprintEntries) ? shell.FootprintEntries : [];
  const scanMetadata = shell.ScanMetadata ?? {};
  // Opens in the investigator-chosen zone before any view renders; an id the browser does not know leaves it in UTC.
  if (scanMetadata.DisplayTimeZone) setDisplayTimeZone(scanMetadata.DisplayTimeZone, scanMetadata.ScanStartUtc);
  // Gateway #19: one entry per sub-artifact the report's volume budget trimmed. Absent on any scan
  // small enough not to hit the cap, which is the common case.
  const truncations = Array.isArray(shell.Truncations) ? shell.Truncations : [];
  const stats = Array.isArray(scanMetadata.SubArtifactStats) ? scanMetadata.SubArtifactStats : [];

  // The document reshape runs over exactly the modules that need each other, and nothing else —
  // the other islands stay untouched until a view asks for them. It runs HERE rather than on first
  // open (docs/PLAN-REPORT-SCALE.md Phase 2) because it changes which sub-artifacts exist, and the
  // sidebar, the view sections and the Dashboard's breakdown are all built from that; deferring it
  // would mean a sidebar that silently rewrites itself the first time one of these modules is
  // opened, which is worse than the boot cost it saves.
  const pairIds = splitPairIds(stats);
  const splitGroups = new Map();
  if (pairIds.length > 0) {
    try {
      const pairFacts = (await Promise.all(pairIds.map(readModuleFacts))).flat();
      const grouped = groupFacts(pairFacts);
      splitDocumentViews(pairFacts, grouped);
      for (const id of pairIds) splitGroups.set(id, grouped.get(id) ?? new Map());
    } catch {
      // One unreadable island must not cost the whole report. Without the reshape those modules
      // keep their collected sub-artifacts, which is the honest un-regrouped shape; opening either
      // one then hits the same rejected island and says so on screen (lazy-views.js).
      splitGroups.clear();
    }
  }

  const rawIndex = indexFromStats(stats);
  // The verdict is a Dashboard hero, not a correlation record: no count, no table, no sub-artifact anywhere.
  rawIndex.get(CORRELATION_MODULE)?.delete("Triage Verdict");
  const viewIndex = new Map();
  for (const [moduleId, subs] of rawIndex) viewIndex.set(moduleId, splitGroups.has(moduleId) ? indexFromFacts(splitGroups.get(moduleId)) : subs);
  for (const [moduleId, subs] of viewIndex) if (subs.size === 0) viewIndex.delete(moduleId);

  const modules = resolveModules(scanMetadata, rawIndex);
  // The correlation records stay loaded for the Correlation view but are not a module anywhere else.
  const shown = modules.filter((m) => m.Id !== CORRELATION_MODULE);
  const summary = summarizeIndex(rawIndex, viewIndex, shown);
  const elevationCount = footprintEntries.filter((e) => e.Kind === "Elevation").length;

  // A module's facts, grouped sub-artifact -> Fact[], built once its island is resident. Callers
  // are all lazy view builders, which lazyViews only runs after `whenModules` has resolved.
  const grouping = new Map();
  function subArtifactsOf(moduleId) {
    if (splitGroups.has(moduleId)) return splitGroups.get(moduleId);
    let subs = grouping.get(moduleId);
    if (!subs) {
      subs = groupFacts(moduleFactsNow(moduleId) ?? []).get(moduleId) ?? new Map();
      grouping.set(moduleId, subs);
    }
    return subs;
  }
  // Every fact in the exhibit, in island order — what `payload.Facts` used to be. Deliberately the
  // RAW arrays, pre-split: the cross-module views and the exports have always read every fact as
  // collected, not the display regrouping.
  let allFacts;
  const readAllFacts = () => (allFacts ??= modules.flatMap((m) => moduleFactsNow(m.Id) ?? []).filter((f) => f.SubArtifact !== "Triage Verdict"));
  // A view's data dependency: `true` once every island it needs is resident (so a beforeprint
  // flush can build it synchronously), otherwise the promise that makes them resident.
  const whenModules = (ids) => () => (ids.every((id) => moduleFactsNow(id) !== undefined) ? true : Promise.all(ids.map(readModuleFacts)));
  const loadPayload = async () => ({
    ScanMetadata: scanMetadata,
    Facts: (await Promise.all(modules.map((m) => readModuleFacts(m.Id)))).flat(),
    FootprintEntries: footprintEntries,
    Truncations: truncations,
  });

  // §4 app shell: top app bar full-width, sidebar + content pane below it.
  const shellEl = el("div", { class: "h-screen flex flex-col" });
  const body = el("div", { id: "shell", class: "flex" });
  const sidebar = el("aside", { id: "sidebar", class: "glass-card" });
  // v2.5.1: top padding restored to HALF the original p-6/lg:p-8 (v2.5 had
  // removed it entirely — user review wanted a little breathing room back,
  // just not the full original amount). Side/bottom padding unchanged.
  const contentPane = el("main", { id: "content-pane", tabindex: "-1", class: "flex-1 overflow-y-auto px-6 pb-6 pt-3 lg:px-8 lg:pb-8 lg:pt-4" });

  const skipLink = el("a", { href: "#content-pane", class: "skip-link" }, "Skip to report content");

  root.appendChild(skipLink);
  root.appendChild(shellEl);

  // Created before the topbar because the Export menu's print modes need to be able to build any
  // still-unbuilt view; the topbar itself must still be appended to `shell` ahead of `body`.
  const lazyViews = createLazyViewBuilder();

  renderTopbar(shellEl, { scanMetadata, loadPayload, factCount: summary.totalFacts, flushAllViews: () => lazyViews.flushAllAsync() });
  body.appendChild(sidebar);
  body.appendChild(contentPane);
  shellEl.appendChild(body);

  const viewIds = buildViews(contentPane, lazyViews, {
    modules,
    shown,
    viewIndex,
    subArtifactsOf,
    readAllFacts,
    whenModules,
    truncations,
    footprintEntries,
    scanMetadata,
    summary,
    footprintCount: footprintEntries.length,
    elevationCount,
  });

  const { setActiveView } = renderSidebar(sidebar, { modules: shown, viewIndex, rawIndex, phone: isPhoneReport(scanMetadata), phoneViews: hasPhoneViz(viewIndex) ? PHONE_VIEWS : [], insightViews: isPhoneReport(scanMetadata) ? [] : INSIGHT_VIEWS });

  // View-switching, not scroll anchors (§4): the router shows exactly one
  // `.view` and keeps the sidebar's active-link styling in sync. #hash deep
  // links work because it reads location.hash on load, same as any click.
  // `ensureBuilt` runs before a view is unhidden, so navigating anywhere —
  // including straight to a deep #hash link on load — builds it on demand
  // rather than requiring the eager up-front pass this replaced.
  initRouter({ viewIds, defaultViewId: "dashboard", onChange: setActiveView, ensureBuilt: lazyViews.ensureBuilt });

  // Background fill: once the page has painted and the operator can already
  // interact with it, use idle time to build the views nobody has clicked
  // into yet — and, now, to decode the islands they read — so print (or just
  // clicking around later) rarely has anything left to build on demand.
  lazyViews.idleFill();

  // The print-completeness guarantee the eager build used to provide for
  // free: `beforeprint` fires for BOTH the report's own Export → PDF button
  // (which calls window.print() in export.js) and a native Ctrl+P, so this
  // covers every path to print, not just the one button.
  // Order matters: flushAll() BUILDS any view not yet constructed, and only once a view exists do
  // its tables register their print flushers — so expanding the tables must come second, in the
  // same handler. (A per-table `beforeprint` listener could not work: listeners added while the
  // event is already dispatching do not fire for that dispatch, so a view built here would print
  // only its first page.)
  window.addEventListener("beforeprint", () => {
    // A print started from the Export menu has already prepared itself for its chosen mode
    // (print-modes.js sets data-print-mode first), so leave it alone. Anything else — a native
    // Ctrl+P, the browser's own print command — arrives with no mode set, and MUST still get the
    // full-record guarantee: only the current page's rows are in the DOM now, so without this a
    // native print would silently emit 250 rows of a 10,000-row artifact and look complete.
    if (document.documentElement.dataset.printMode) return;
    lazyViews.flushAll();
    expandTablesForPrint();
    // Third and last, for the same reason the other two are ordered: cards registered by views
    // built one line above must be drained here, and a card cannot register its own listener
    // mid-dispatch.
    drawPrintCharts();
    drawForPrint();
  });
  window.addEventListener("afterprint", () => restoreTablesAfterPrint());
}

/** Browser-tab icon. Set from JS rather than declared in index.html because the singlefile build
 * only guarantees inlining for assets reached through the JS/CSS graph — a `<link rel="icon">`
 * pointing at an emitted file would ship the report with an external reference it can never
 * resolve on an air-gapped machine, which is exactly what UI.md §0/§10 forbid. Runs for the
 * template-preview state too, so an un-injected build still looks like ForenSight. */
function setFavicon() {
  const link = document.createElement("link");
  link.rel = "icon";
  link.type = "image/png";
  link.href = logoUrl;
  document.head.appendChild(link);
}

// Async because the data island is gzip+base64 and DecompressionStream is a streaming API
// (docs/report-data-contract.md). The await is threaded, never fire-and-forget: a floating promise
// here would paint the empty shell and look like a legitimately empty scan.
async function boot() {
  setFavicon();
  const root = document.getElementById("app");
  const shell = await readInjectedData();
  if (!shell) {
    renderTemplatePreviewState(root);
    return;
  }
  try {
    await renderReport(root, shell);
  } catch (error) {
    // Never the template-preview state here — that says "no data injected", which would be a lie
    // about a report that has data and failed to render it.
    renderFatalState(root, error);
  }
}

document.addEventListener("DOMContentLoaded", boot);
