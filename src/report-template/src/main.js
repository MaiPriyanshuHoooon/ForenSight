import "./style.css";
import { el, clear, slug } from "./modules/dom.js";
import { readInjectedData, groupFacts, resolveModules } from "./modules/data.js";
import { renderTopbar } from "./modules/topbar.js";
import { renderSidebar } from "./modules/sidebar.js";
import { renderDashboard, renderModuleDashboard } from "./modules/dashboard.js";
import { renderModulesOverview } from "./modules/modules-overview.js";
import { renderSubModuleView, expandTablesForPrint, restoreTablesAfterPrint } from "./modules/facts-table.js";
import { renderScanIntegrity } from "./modules/scan-integrity.js";
import { renderFilterSearch } from "./modules/filter-search.js";
import { renderCriticalHits } from "./modules/critical-hits.js";
import { renderMalwareDetection } from "./modules/malware-detection.js";
import { isRamManifestSubArtifact, renderRamManifestView } from "./modules/ram-manifest.js";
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
          el("p", { class: "font-sans text-[15px] text-text-primary" }, "IBM Plex Sans — the quick brown fox jumps over 0123456789"),
          el("p", { class: "mono text-[13px] text-text-secondary" }, "IBM Plex Mono — SHA256 a3f9…c02e · 192.168.1.1 · 0O1lI"),
        ]),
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
 * every view is complete for a printed exhibit even if the operator never opened it on screen. */
function buildViews(contentPane, lazyViews, { modules, factsByModule, facts, footprintEntries, scanMetadata, truncations, totalFacts, subArtifactCount, footprintCount, elevationCount }) {
  const viewIds = new Set(["dashboard", "modules-overview", "critical-hits", "malware-detection", "filter-search", "scan-integrity"]);

  const dashboardView = el("section", { id: "view-dashboard", class: "view" });
  contentPane.appendChild(dashboardView);

  // Level 1b — Modules overview: module tiles, then every module's summary
  // charts stacked below. Sits right after Dashboard in DOM/print order,
  // ahead of the per-module dashboards it summarizes.
  const modulesOverviewView = el("section", { id: "view-modules-overview", class: "view" });
  contentPane.appendChild(modulesOverviewView);
  lazyViews.register("modules-overview", () => renderModulesOverview(modulesOverviewView, { modules, factsByModule }));

  modules.forEach((mod) => {
    const subArtifacts = factsByModule.get(mod.Id);
    if (!subArtifacts) return;
    const moduleSlug = slug(mod.Id);

    // Level 2 — module dashboard, aggregating all of this module's sub-artifacts.
    const moduleViewId = `module-${moduleSlug}`;
    viewIds.add(moduleViewId);
    const moduleSection = el("section", { id: `view-${moduleViewId}`, class: "view" });
    contentPane.appendChild(moduleSection);
    lazyViews.register(moduleViewId, () => renderModuleDashboard(moduleSection, { module: mod, subArtifacts }));

    // Level 3 — one view per sub-artifact. This is where the DOM cost actually lives.
    for (const [sub, list] of subArtifacts.entries()) {
      const viewId = `sub-${moduleSlug}-${slug(sub)}`;
      viewIds.add(viewId);
      const section = el("section", { id: `view-${viewId}`, class: "view" });
      contentPane.appendChild(section);
      // The RAM Capture Manifest is one structured record (fixed fields), not a bag of
      // same-schema facts, so it gets a dedicated detail card instead of the generic
      // column-table view. Every other sub-artifact goes through the generic renderer.
      lazyViews.register(viewId, () =>
        isRamManifestSubArtifact(mod.Id, sub)
          ? renderRamManifestView(section, { moduleName: mod.DisplayName, subArtifact: sub, facts: list })
          : renderSubModuleView(section, {
              moduleName: mod.DisplayName,
              subArtifact: sub,
              facts: list,
              // Gateway #19: present only when the report's volume budget trimmed THIS table.
              truncation: truncations.find((t) => t.ModuleId === mod.Id && t.SubArtifact === sub) ?? null,
            })
      );
    }
  });

  // Critical Hits — a top-level view (like Filter Search/Scan Integrity):
  // always-on, automatic, severity-scoped, sits just ahead of the opt-in
  // Filter Search in both sidebar and print order.
  const criticalHitsView = el("section", { id: "view-critical-hits", class: "view" });
  contentPane.appendChild(criticalHitsView);
  lazyViews.register("critical-hits", () => renderCriticalHits(criticalHitsView, { facts }));

  // Malware Detection — the pipeline's own view. Its findings are collected by File Types and the
  // keyword/hash analyzer and stay filed under both; this view gathers them so "did you find
  // malware?" has one place to look instead of three.
  const malwareView = el("section", { id: "view-malware-detection", class: "view" });
  contentPane.appendChild(malwareView);
  lazyViews.register("malware-detection", () => renderMalwareDetection(malwareView, { facts, footprintEntries }));

  // Global Filter Search, a top-level view (like Scan Integrity).
  const filterSearchView = el("section", { id: "view-filter-search", class: "view" });
  contentPane.appendChild(filterSearchView);
  lazyViews.register("filter-search", () => renderFilterSearch(filterSearchView, { facts, modules }));

  const integrityView = el("section", { id: "view-scan-integrity", class: "view" });
  contentPane.appendChild(integrityView);
  lazyViews.register("scan-integrity", () => renderScanIntegrity(integrityView, { scanMetadata, footprintEntries }));

  renderDashboard(dashboardView, { modules, factsByModule, facts, scanMetadata, totalFacts, subArtifactCount, footprintCount, elevationCount });

  // All views start hidden; the router (below) unhides exactly one. Class-
  // based, not the `hidden` attribute — see router.js's apply() for why.
  contentPane.querySelectorAll(".view").forEach((v) => {
    v.classList.add("view-hidden");
    v.setAttribute("aria-hidden", "true");
  });

  return viewIds;
}

const CONTENT_MODULE_ID = "crossplatform.contentextraction";

/**
 * Reshapes the Document Text module into the two views an investigator actually reads, and stops the
 * same finding being reported in two places.
 *
 * The module collects one fact per file it opened. On its own that is a body dump: a row per file,
 * most of them carrying text nobody will read. What matters splits cleanly in two:
 *
 *   - "Document Extraction" — every entity/PII/keyword/regex hit that landed IN an extracted
 *     document body. This is the findings view, and it inherits the whole generic table for free:
 *     full-text search, filter chips on entity type and confidence tier, date range, paging, print
 *     and CSV/JSON export.
 *   - "Files With No Findings" — the coverage record. A file that could NOT be read (encrypted,
 *     corrupt, over a size cap), one whose body is binary rather than text, or one that was read
 *     successfully and matched nothing. "Where did the tool look and come up empty" is evidence in
 *     its own right: a password-protected document is a concealment signal, and an examiner asked
 *     "did you examine this file?" needs the answer to be recorded.
 *
 * Every file the module opened lands in exactly one of the two, so the coverage record stays
 * complete without the flat body list sitting beside it repeating both.
 *
 * The promoted hits are also REMOVED from the analyzer sub-artifact they came from. They used to
 * appear twice — once here and once under "PII Hit"/"Keyword Hit"/"Regex Hit" — so an investigator
 * reading the analyzer view saw document findings mixed in with hits from everywhere else and had no
 * way to tell them apart. Now the analyzer views carry what was found ANYWHERE ELSE on the system,
 * and this module carries what was found inside documents. Nothing is dropped from facts.json;
 * this is display grouping only, and each fact keeps its own ModuleId.
 */
function splitDocumentViews(facts, factsByModule) {
  const contentSubs = factsByModule.get(CONTENT_MODULE_ID);
  if (!contentSubs) return;

  const contentFacts = [...contentSubs.values()].flat();
  const contentPaths = new Set(contentFacts.map((f) => f.Fields?.path).filter(Boolean));

  const hits = facts.filter((f) => {
    const fields = f.Fields ?? {};
    return fields.matchKind && fields.path && contentPaths.has(fields.path);
  });
  const pathsWithHits = new Set(hits.map((f) => f.Fields.path));

  // The analyzer keeps only what it found outside the extracted documents.
  const promoted = new Set(hits);
  for (const [moduleId, subs] of factsByModule) {
    if (moduleId === CONTENT_MODULE_ID) continue;
    for (const [sub, list] of [...subs]) {
      const remaining = list.filter((f) => !promoted.has(f));
      if (remaining.length === list.length) continue;
      if (remaining.length === 0) subs.delete(sub);
      else subs.set(sub, remaining);
    }
    if (subs.size === 0) factsByModule.delete(moduleId);
  }

  // A file with no hit on it, whatever the reason — unreadable, binary, or simply nothing matched.
  const noFindings = contentFacts.filter((f) => !pathsWithHits.has(f.Fields?.path));

  contentSubs.clear();
  if (hits.length > 0) contentSubs.set("Document Extraction", hits);
  if (noFindings.length > 0) contentSubs.set("Files With No Findings", noFindings);
  if (contentSubs.size === 0) factsByModule.delete(CONTENT_MODULE_ID);
}

function renderReport(root, payload) {
  clear(root);
  const facts = Array.isArray(payload.Facts) ? payload.Facts : [];
  const footprintEntries = Array.isArray(payload.FootprintEntries) ? payload.FootprintEntries : [];
  const scanMetadata = payload.ScanMetadata ?? {};
  // Gateway #19: one entry per sub-artifact the report's volume budget trimmed. Absent on any scan
  // small enough not to hit the cap, which is the common case.
  const truncations = Array.isArray(payload.Truncations) ? payload.Truncations : [];

  const factsByModule = groupFacts(facts);
  splitDocumentViews(facts, factsByModule);
  const modules = resolveModules(scanMetadata, factsByModule);
  const subArtifactCount = [...factsByModule.values()].reduce((n, m) => n + m.size, 0);
  const elevationCount = footprintEntries.filter((e) => e.Kind === "Elevation").length;

  // §4 app shell: top app bar full-width, sidebar + content pane below it.
  const shell = el("div", { class: "h-screen flex flex-col" });
  const body = el("div", { id: "shell", class: "flex" });
  const sidebar = el("aside", { id: "sidebar", class: "glass-card" });
  // v2.5.1: top padding restored to HALF the original p-6/lg:p-8 (v2.5 had
  // removed it entirely — user review wanted a little breathing room back,
  // just not the full original amount). Side/bottom padding unchanged.
  const contentPane = el("main", { id: "content-pane", tabindex: "-1", class: "flex-1 overflow-y-auto px-6 pb-6 pt-3 lg:px-8 lg:pb-8 lg:pt-4" });

  const skipLink = el("a", { href: "#content-pane", class: "skip-link" }, "Skip to report content");

  root.appendChild(skipLink);
  root.appendChild(shell);

  // Created before the topbar because the Export menu's print modes need to be able to build any
  // still-unbuilt view; the topbar itself must still be appended to `shell` ahead of `body`.
  const lazyViews = createLazyViewBuilder();

  renderTopbar(shell, { scanMetadata, payload, facts, flushAllViews: () => lazyViews.flushAll() });
  body.appendChild(sidebar);
  body.appendChild(contentPane);
  shell.appendChild(body);

  const viewIds = buildViews(contentPane, lazyViews, {
    modules,
    factsByModule,
    truncations,
    facts,
    footprintEntries,
    scanMetadata,
    totalFacts: facts.length,
    subArtifactCount,
    footprintCount: footprintEntries.length,
    elevationCount,
  });

  const { setActiveView } = renderSidebar(sidebar, { modules, factsByModule });

  // View-switching, not scroll anchors (§4): the router shows exactly one
  // `.view` and keeps the sidebar's active-link styling in sync. #hash deep
  // links work because it reads location.hash on load, same as any click.
  // `ensureBuilt` runs before a view is unhidden, so navigating anywhere —
  // including straight to a deep #hash link on load — builds it on demand
  // rather than requiring the eager up-front pass this replaced.
  initRouter({ viewIds, defaultViewId: "dashboard", onChange: setActiveView, ensureBuilt: lazyViews.ensureBuilt });

  // Background fill: once the page has painted and the operator can already
  // interact with it, use idle time to build the views nobody has clicked
  // into yet, so print (or just clicking around later) rarely has anything
  // left to build on demand.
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
  const payload = await readInjectedData();
  if (!payload) {
    renderTemplatePreviewState(root);
    return;
  }
  renderReport(root, payload);
}

document.addEventListener("DOMContentLoaded", boot);
