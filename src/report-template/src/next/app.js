// The `app` object every next-UI screen receives. Data plumbing ported from main.js: document-hit reshape, verdict transport, lazy islands.
// Beyond the contract: rawIndex, shown (modules minus correlation records), summary, truncations, footprint, subs(moduleId) -> Map<sub, Fact[]> in view grouping,
// subFacts(moduleId, sub), truncationOf(moduleId, sub), theme/zone helpers live in shell/.
import { setDisplayTimeZone } from "../modules/dom.js";
import { readModuleFacts, moduleFactsNow, overflowOf, overflowCounts, readCountedRows, searchOverflow, exportOverflow, groupFacts, resolveModules, indexFromStats, indexFromFacts, summarizeIndex } from "../modules/data.js";
import { CONTENT_MODULE_ID, splitDocumentViews, splitPairIds, resolveTruncation } from "../modules/document-split.js";
import { CORRELATION_MODULE } from "../modules/correlation.js";
import { buildCards } from "./screens/correlation-cards.js";
import { isPhoneReport } from "../modules/phone.js";
import { setModuleNames, moduleLabel } from "./shell/names.js";
import { MERGED_HIT_SUBS, mergeHits, galleryTiles, setEmailCanon } from "./screens/gallery-model.js";

// B owns views/drawer.js; load it on demand so a missing file cannot break the build.
const drawerMods = import.meta.glob("./views/drawer.js");

const yieldMain = () => new Promise((r) => { const c = new MessageChannel(); c.port1.onmessage = () => { c.port1.close(); r(); }; c.port2.postMessage(0); });

export async function createApp(shell, hooks = {}) {
  const footprint = Array.isArray(shell.FootprintEntries) ? shell.FootprintEntries : [];
  const meta = shell.ScanMetadata ?? {};
  if (meta.DisplayTimeZone) setDisplayTimeZone(meta.DisplayTimeZone, meta.ScanStartUtc);
  const truncations = Array.isArray(shell.Truncations) ? shell.Truncations : [];
  const stats = Array.isArray(meta.SubArtifactStats) ? meta.SubArtifactStats : [];

  // the reshape runs over exactly the modules that need each other; an unreadable island degrades to the un-regrouped shape
  const pairIds = splitPairIds(stats);
  const splitGroups = new Map();
  if (pairIds.length > 0) {
    try {
      const pairFacts = (await Promise.all(pairIds.map(readModuleFacts))).flat();
      const grouped = groupFacts(pairFacts);
      splitDocumentViews(pairFacts, grouped);
      for (const id of pairIds) splitGroups.set(id, grouped.get(id) ?? new Map());
    } catch {
      splitGroups.clear();
    }
  }

  const rawIndex = indexFromStats(stats);
  rawIndex.get(CORRELATION_MODULE)?.delete("Triage Verdict");
  const index = new Map();
  for (const [moduleId, subs] of rawIndex) index.set(moduleId, splitGroups.has(moduleId) ? indexFromFacts(splitGroups.get(moduleId)) : subs);
  // the two document views count their zipped rows as well
  for (const [sub, b] of index.get(CONTENT_MODULE_ID) ?? []) if (splitGroups.size) { const n = overflowOf(CONTENT_MODULE_ID, sub).reduce((a, p) => a + p.count, 0); b.count += n; b.low += n; }
  for (const [moduleId, subs] of index) if (subs.size === 0) index.delete(moduleId);

  // startup counts are raw hits (rows are merged per value only once the module loads), so the nav says so
  for (const [sub, b] of rawIndex.get("analyzers.keywordhash") ?? []) if (MERGED_HIT_SUBS.has(sub)) b.rawHits = true;
  const modules = resolveModules(meta, rawIndex);
  const shown = modules.filter((m) => m.Id !== CORRELATION_MODULE);
  setModuleNames(modules);
  let summary = summarizeIndex(rawIndex, index, shown);

  const grouping = new Map();
  const loaded = new Map();
  // a module's island decoded once; rejects (never a silent empty) when the island is corrupt
  const load = (moduleId) => {
    if (!loaded.has(moduleId)) loaded.set(moduleId, readModuleFacts(moduleId).then(() => {
      if (splitGroups.has(moduleId)) return splitGroups.get(moduleId);
      if (!grouping.has(moduleId)) grouping.set(moduleId, groupFacts(moduleFactsNow(moduleId) ?? []).get(moduleId) ?? new Map());
      return grouping.get(moduleId);
    }).then((g) => {
      // display-level merge: the same value from several sources is one row in the PII, Keyword and Regex tables (facts.json stays per source)
      if (moduleId !== "analyzers.keywordhash") return g;
      setEmailCanon([...MERGED_HIT_SUBS].flatMap((sub) => g.get(sub) ?? []));
      for (const sub of MERGED_HIT_SUBS) if (g.has(sub)) g.set(sub, mergeHits(g.get(sub)));
      return g;
    }));
    return loaded.get(moduleId);
  };
  // one count everywhere: a merged hit type is counted from the same merged rows its table lists, so the nav, charts and Evidence Map agree with the page
  if ([...(index.get("analyzers.keywordhash")?.keys() ?? [])].some((sub) => MERGED_HIT_SUBS.has(sub))) {
    try {
      const g = await load("analyzers.keywordhash"), subs = new Map(index.get("analyzers.keywordhash"));
      for (const sub of MERGED_HIT_SUBS) if (subs.has(sub) && g.has(sub) && !overflowOf("analyzers.keywordhash", sub).length) { const { rawHits, ...old } = subs.get(sub), b = { ...old, ...indexFromFacts(new Map([[sub, g.get(sub)]])).get(sub) }; subs.set(sub, b); }
      index.set("analyzers.keywordhash", subs); summary = summarizeIndex(rawIndex, index, shown);
    } catch { /* an unreadable island keeps the raw counts */ }
  }
  let start, all, pics, cards;
  const app = {
    shell, meta, modules, shown, index, rawIndex, summary, truncations, footprint,
    isPhone: isPhoneReport(meta),
    hooks,
    // the module's facts in view grouping (post document split)
    async facts(moduleId) { return [...(await load(moduleId)).values()].flat(); },
    async subs(moduleId) { return load(moduleId); },
    async subFacts(moduleId, sub) { return (await load(moduleId)).get(sub) ?? []; },
    // one artifact type exactly as collected, before the display merge of equal values
    async rawSub(moduleId, sub) { return (await readModuleFacts(moduleId)).filter((f) => f.SubArtifact === sub); },
    // the artifacts loaded at the start, raw as collected, Triage Verdict excluded; Search reads the rest itself
    startFacts() {
      return (start ??= (async () => { const l = []; for (const m of modules) { l.push(await readModuleFacts(m.Id)); await yieldMain(); } return l.flat().filter((f) => f.SubArtifact !== "Triage Verdict"); })()); // one island per task, so paint and input run between decodes
    },
    // the same plus every further row of the types a screen counts, so totals, chats and the Timeline are complete
    allFacts() {
      return (all ??= Promise.all([app.startFacts(), readCountedRows()]).then(([a, b]) => (b.length ? a.concat(b) : a)));
    },
    // the Correlated Findings page's own card count, shared by every screen that quotes it
    cardCount() { return (cards ??= app.allFacts().then((fs) => buildCards(fs).findings.length)); },
    // every picture that carries a matched value, merged per picture and value; memoized, shared by the Gallery screen and the sidebar entry
    pictures() {
      return (pics ??= app.allFacts().then((fs) => galleryTiles(fs, moduleLabel)));
    },
    // the artifacts loaded at the start, Triage Verdict included: the first piece of a whole-report export
    async verbatimFacts() { return (await Promise.all(modules.map((m) => readModuleFacts(m.Id)))).flat(); },
    async verdict() {
      if (!modules.some((m) => m.Id === CORRELATION_MODULE)) return null;
      return (await readModuleFacts(CORRELATION_MODULE)).find((f) => f.SubArtifact === "Triage Verdict") ?? null;
    },
    overflowOf, overflowCounts, searchRest: searchOverflow, exportRest: exportOverflow,
    truncationOf: (moduleId, sub) => resolveTruncation(moduleId, sub, truncations),
    go(route) { if (location.hash === route) window.dispatchEvent(new HashChangeEvent("hashchange")); else location.hash = route; },
    async openRecord(fact, opts) {
      const m = drawerMods["./views/drawer.js"] && (await drawerMods["./views/drawer.js"]());
      if (m?.openRecord) return m.openRecord(app, fact, opts);
    },
  };
  return app;
}
