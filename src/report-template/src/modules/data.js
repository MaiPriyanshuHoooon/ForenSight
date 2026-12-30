// Normalizes the injected report payload — a shell island plus one facts island per module
// (docs/manual/12-data-formats.md) — into the groupings the UI renders. No
// scoring/judgment happens here — same collector/analyzer separation the
// backend follows (Planning.md §2.4): this is purely a reshape for display.

import { severityTier } from "./theme.js";
import REPORT_GROUPS from "./report-groups.json";
import { unpack } from "./scan-core.js";
import { scanParts } from "./scan.js";
import { CONTENT_MODULE_ID } from "./document-split.js";

const DATA_ELEMENT_ID = "forensight-data";

// Deliberately does NOT compare against the literal placeholder-token string
// here: that string must appear exactly ONCE in the built template.html (the
// data-island's own content), because the C# generator does a plain
// `string.Replace` of every occurrence — a second literal copy in the JS
// bundle would itself get clobbered by injection. Un-injected templates are
// instead detected the same way a corrupt payload would be: the token isn't
// base64, so atob below throws and we fall through to the preview state.

/** Reads + parses the SHELL island. ASYNC: islands are gzip+base64 (see
 * docs/manual/12-data-formats.md) and DecompressionStream is a streaming API.
 * Resolves to null if the token was never replaced (this is a raw template
 * preview) or the content doesn't decode/parse — callers must render the
 * "no data injected" state in that case, never a broken page.
 *
 * The shell carries NO facts: the header block (with its precomputed per-sub-artifact counts),
 * the footprint log, truncations, and a manifest naming one island per module. Facts arrive
 * through `readModuleFacts` below, one module at a time, on first request. */
let injectedShell;
let islandIdsByModule = new Map(); // a large module is split over several islands
let overflowParts = []; // rows past the start-up limit, decoded only when the operator loads them

export function readInjectedData() {
  // Memoized as the PROMISE, and BEFORE the release below, not as an optimization: once the island
  // is emptied a second read would find nothing and render the "no data injected" preview over a
  // perfectly good report. Caching makes the release safe for any future caller, not just today's.
  return (injectedShell ??= decodeInjectedData());
}

// gzip+base64, undone with built-in Web APIs only — atob/Blob/DecompressionStream/Response are all
// local, file://-safe and involve no network (UI.md §0/§10). THROWS on any failure rather than
// returning null: only the shell decode is allowed to degrade into the template-preview state; a
// module island that fails must reach a caller that can say so out loud, because a view rendered
// empty is indistinguishable from a module that legitimately collected nothing.
async function decodeIsland(elementId) {
  const node = document.getElementById(elementId);
  if (!node) throw new Error(`report data '${elementId}' is missing`);
  const raw = node.textContent?.trim();
  if (!raw) throw new Error(`report data '${elementId}' is empty`);
  // An un-injected template fails at atob (the token isn't base64) and lands in the same catch a
  // corrupt payload would.
  const parsed = JSON.parse(await unpack(raw));

  // Release the raw island text. The page held TWO copies of the whole payload for its entire
  // life — the parsed object graph AND the source string still sitting in the DOM — and nothing
  // ever read the string again. Measured on a real macOS report: 18.8 MB of the ~55 MB the page
  // cost, and it scales with the payload — a 12x report held ~200 MB of dead string.
  // Emptied rather than removed so the element stays where the data contract says it is.
  node.textContent = "";
  return parsed;
}

/** The report module a (collector module, sub-artifact) pair is shown under, or null to keep the collector module. Display only: facts.json keeps the real ModuleId. */
export function reportModuleOf(moduleId, sub) {
  return REPORT_GROUPS.map[moduleId]?.[sub] ?? null;
}

// parent report module id -> the collector module ids whose islands feed it (empty for a module that is not a regroup target)
let sourcesByModule = new Map();
const regroupedReal = new Set();

/** Re-files the shell's module list, counts and truncations under the report groups; the islands are regrouped on decode. */
export function regroupShell(parsed) {
  sourcesByModule = new Map();
  regroupedReal.clear();
  const md = parsed.ScanMetadata;
  const stats = Array.isArray(md?.SubArtifactStats) ? md.SubArtifactStats : [];
  const ownLeft = new Set();
  for (const s of stats) {
    const g = reportModuleOf(s.ModuleId, s.SubArtifact);
    if (!g) { ownLeft.add(s.ModuleId); continue; }
    regroupedReal.add(s.ModuleId);
    if (!sourcesByModule.has(g)) sourcesByModule.set(g, new Set());
    sourcesByModule.get(g).add(s.ModuleId);
    s.CollectorModuleId = s.ModuleId;
    s.ModuleId = g;
  }
  for (const t of Array.isArray(parsed.Truncations) ? parsed.Truncations : []) {
    const g = reportModuleOf(t.ModuleId, t.SubArtifact);
    if (g) t.ModuleId = g;
  }
  for (const [g, from] of sourcesByModule) sourcesByModule.set(g, [...from]);
  if (!Array.isArray(md?.ModulesRun)) return;
  md.ModulesRunCollectors = md.ModulesRun;   // the licensed collector list, for Scan Integrity
  md.ModulesRun = md.ModulesRun.flatMap((m) => {
    if (!regroupedReal.has(m.Id)) return [m];
    const parents = Object.keys(REPORT_GROUPS.parents).filter((g) => sourcesByModule.get(g)?.includes(m.Id)).map((g) => ({ ...m, Id: g, CollectorModuleId: m.Id, DisplayName: REPORT_GROUPS.parents[g] }));
    return ownLeft.has(m.Id) ? [m, ...parents] : parents;
  });
}

// retired analyzers never shown in the report (older payloads still carry them)
const HIDDEN_MODULES = new Set(["analyzers.posture"]);

async function decodeInjectedData() {
  try {
    const parsed = await decodeIsland(DATA_ELEMENT_ID);
    if (!parsed || typeof parsed !== "object") return null;
    islandIdsByModule = new Map();
    for (const m of parsed.ModuleIslands ?? []) if (!HIDDEN_MODULES.has(m.ModuleId)) (islandIdsByModule.get(m.ModuleId) ?? islandIdsByModule.set(m.ModuleId, []).get(m.ModuleId)).push(m.ElementId);
    overflowParts = (parsed.OverflowParts ?? []).filter((p) => !HIDDEN_MODULES.has(p.ModuleId)).map((p) => ({ ...p, RealId: p.ModuleId, ModuleId: reportModuleOf(p.ModuleId, p.SubArtifact) ?? p.ModuleId }));
    const md = parsed.ScanMetadata; if (Array.isArray(md?.ModulesRun)) md.ModulesRun = md.ModulesRun.filter((m) => !HIDDEN_MODULES.has(m.Id));
    if (Array.isArray(parsed.FootprintEntries)) parsed.FootprintEntries = parsed.FootprintEntries.filter((e) => !HIDDEN_MODULES.has(e.ModuleId));
    regroupShell(parsed);
    return parsed;
  } catch {
    return null;
  }
}

// One collector island's facts, memoized as the PROMISE (same reason the shell is) plus the regrouped
// ModuleId already stamped on each fact (the real one is kept as CollectorModuleId).
const realPromises = new Map();
function readRealIsland(realId) {
  let p = realPromises.get(realId);
  if (!p) {
    p = (async () => { // one island at a time, so the page can paint between blocks
      const lists = [];
      for (const id of islandIdsByModule.get(realId) ?? []) { const l = await decodeIsland(id); if (Array.isArray(l)) lists.push(l); }
      return lists.length === 1 ? lists[0] : lists.flat();
    })();
    p = p.then((facts) => {
      if (regroupedReal.has(realId))
        for (const f of facts) {
          const g = reportModuleOf(realId, f.SubArtifact);
          if (g) { f.CollectorModuleId = realId; f.ModuleId = g; }
        }
      return facts;
    });
    realPromises.set(realId, p);
  }
  return p;
}

// One module's facts, memoized as the PROMISE plus its RESOLVED value,
// which is what lets `beforeprint` — a handler that cannot await anything — still build a view
// whose island has already landed.
const moduleFactsPromises = new Map();
const moduleFactsResolved = new Map();

/** Decodes one module's facts on first request. Rejects if an island will not decode. */
export function readModuleFacts(moduleId) {
  let promise = moduleFactsPromises.get(moduleId);
  if (!promise) {
    // A module that ran and collected nothing has no island at all — that is an empty list, not a
    // failure, and the report must not shout about it.
    const regrouped = sourcesByModule.has(moduleId) || regroupedReal.has(moduleId);
    promise = Promise.all((sourcesByModule.get(moduleId) ?? [moduleId]).map(readRealIsland))
      .then((lists) => (regrouped ? lists.flat().filter((f) => f.ModuleId === moduleId) : lists.flat()));
    promise = promise.then((facts) => {
      moduleFactsResolved.set(moduleId, facts);
      return facts;
    });
    moduleFactsPromises.set(moduleId, promise);
  }
  return promise;
}

// Artifact types whose rows are counted or placed in time by a screen (chats, calls, browsing, app use), so those screens need every row, not only the first ones.
// The file-system logs are left out on purpose: they are the largest types and no screen adds them up from their rows.
const COUNTED = new Set(["Messages", "WhatsApp Messages", "Call Log", "WhatsApp Calls", "WhatsApp Group Summary", "WhatsApp Group Events", "Contacts", "Contact Interactions", "Accounts", "Media", "Photos", "App Usage", "Process Activity",
  "Browsing History", "Search Terms", "Downloads", "Download Provenance (Quarantine)", "Trash", "Recycle Bin", "Installed Applications", "Prefetch", "UserAssist", "Shell Command History", "Process Execution", "Network Connections", "USB Device History",
  "Auth / Logons (journald)", "Auth / Logons (wtmp/btmp/utmp)", "Saved Wi-Fi Networks", "iPhone Wi-Fi Networks", "Android Wi-Fi Networks"]);
const OPENED = /LNK|Jump ?List|^Recent Files \(XBEL\)$|^Recent Items \(MRU\)$/i;   // the opened-file lists, as insight-kit.js reads them
const counted = (p) => COUNTED.has(p.SubArtifact) || OPENED.test(p.SubArtifact) || p.RealId.startsWith("analyzers.");

/** Every row of the counted types past the start-up limit, read once in the background; empty for most reports. */
let countedRows;
export function readCountedRows() {
  return (countedRows ??= scanParts(overflowParts.filter(counted), { op: "rows", count: true }).then((l) => l.flatMap((r) => r.rows ?? [])));
}

/** The zipped parts an artifact page can load, in order. A document match is stored under its analyser and shown under Document Extraction too. */
export function overflowOf(moduleId, sub) {
  const mine = moduleId === CONTENT_MODULE_ID && sub === "Document Extraction" ? (p) => p.View === "document"
    : moduleId === CONTENT_MODULE_ID && sub === "Files With No Findings" ? (p) => p.ModuleId === moduleId && p.View === "no-findings"
    : (p) => p.ModuleId === moduleId && p.SubArtifact === sub;
  return overflowParts.filter(mine).map((p) => ({ count: p.Count, load: async (onRows) => { const [r] = await scanParts([p], { op: "rows" }, { onRows }); return { rows: r.rows ?? [], bytes: r.bytes }; } }));
}

/** Artifacts per module held in the zipped parts: Map<moduleId, n>. */
export function overflowCounts() { const m = new Map(); for (const p of overflowParts) m.set(p.ModuleId, (m.get(p.ModuleId) ?? 0) + p.Count); return m; }

/** Looks for the search terms in every zipped part; onPart({ mod, n, hits }, artifactsSearched) as each one finishes. */
export function searchOverflow(sets, limit, onPart, signal) {
  let done = 0;
  return Promise.all(overflowParts.map((p) => scanParts([p], { op: "search", sets, limit }, { signal, onPart: (r) => { done += p.Count; onPart({ mod: p.ModuleId, n: r.n, hits: r.hits }, done); } })));
}

/** Every zipped part as CSV or JSON text, for the whole-report export. */
export const exportOverflow = (op, onProgress) => scanParts(overflowParts, { op }, { onPart: (_, done) => onProgress(done) });

/** This module's facts if its island is already decoded, else undefined. Synchronous on purpose. */
export function moduleFactsNow(moduleId) {
  return moduleFactsResolved.get(moduleId);
}

/** Groups facts by ModuleId → SubArtifact, preserving first-seen order
 * (the order collectors ran their sub-artifacts in, not an alphabetical
 * resort — order can itself be meaningful for triage narration). */
export function groupFacts(facts) {
  const byModule = new Map();
  for (const fact of facts) {
    if (!byModule.has(fact.ModuleId)) byModule.set(fact.ModuleId, new Map());
    const bySubArtifact = byModule.get(fact.ModuleId);
    if (!bySubArtifact.has(fact.SubArtifact)) bySubArtifact.set(fact.SubArtifact, []);
    bySubArtifact.get(fact.SubArtifact).push(fact);
  }
  return byModule;
}

/** Resolves the modules the sidebar should render: the declared
 * ScanMetadata.ModulesRun list (so a module that ran but produced zero facts
 * still shows up), UNION any ModuleId that has facts/stats but was never
 * declared — a backend bookkeeping gap must never hide real evidence
 * (`crossplatform.contentextraction` shipping 4,586 facts with no
 * ModulesRun entry was exactly this bug). Declared modules keep their
 * declared order; undeclared ones are appended, named from the ModuleId
 * itself since stats carry no DisplayName. */
// Post-pass stages that are not registered modules, so ModulesRun never names them.
const UNDECLARED_LABELS = { "analyzers.correlation": "Correlated Findings" };

/** The one module count: collectors and analysers that ran (not "Not run"), the same figure on the Dashboard and Scan Integrity. */
export const modulesRan = (meta) => (Array.isArray(meta?.ModulesRunCollectors) ? meta.ModulesRunCollectors : Array.isArray(meta?.ModulesRun) ? meta.ModulesRun : []).filter((m) => !m.NotRun).length;

export function resolveModules(scanMetadata, factsByModule) {
  // A zero-finding analyzer is dropped: operators select collectors, not analyzers, so only collectors get the empty-module treatment.
  const declared = (Array.isArray(scanMetadata?.ModulesRun) ? scanMetadata.ModulesRun : []).filter((m) => !m.IsAnalyzer || factsByModule.has(m.Id));
  const declaredIds = new Set(declared.map((m) => m.Id));
  const undeclared = [...factsByModule.keys()]
    .filter((id) => !declaredIds.has(id) && !HIDDEN_MODULES.has(id))
    .map((id) => ({ Id: id, DisplayName: UNDECLARED_LABELS[id] ?? id }));
  return [...declared, ...undeclared];
}

// Product policy: ForenSight shows every value it collects, in cleartext, on
// screen AND in the CSV/JSON exports — nothing is masked anywhere. An
// investigator must see every field, credentials included. (The old
// CREDENTIAL_KEY_PATTERN export mask was removed when that policy was adopted.)






/** Every field key that appears on any of `facts`, in first-seen
 * (field-declaration) order — the same walk facts-table.js's column headers
 * and every categorical-field picker below need, so it lives in one place. */
export function collectColumns(facts) {
  const columns = [];
  const seen = new Set();
  const hasValue = new Set();
  for (const fact of facts) {
    let prev = null;
    for (const [key, value] of Object.entries(fact.Fields ?? {})) {
      // A key first seen on a later row slots in after its predecessor in that row, not at the far right.
      if (!seen.has(key)) {
        seen.add(key);
        columns.splice(prev === null ? 0 : columns.indexOf(prev) + 1, 0, key);
      }
      prev = key;
      if (value != null && value !== "") hasValue.add(key);
    }
  }
  // CLAUDE.md §4C: "Suppress columns that are predominantly empty/NULL/N-A." A column that is empty
  // on EVERY row of a view answers none of the five triage questions and costs horizontal space the
  // columns that do answer them need. Measured on the W11 real-host sweep: Document Content carried
  // `sha256`, `hex_preview`, `container_path`, `container_depth`, `page_count` and `ocr_confidence`
  // as columns that were null on every single row of some views.
  // ENTIRELY-empty only, deliberately, not "mostly": a hash or a timestamp present on one row in a
  // thousand is exactly the row an examiner is looking for, and §4C's own carve-out for chain of
  // custody means a populated hash column is never dropped.
  return columns.filter((c) => hasValue.has(c));
}













const FOOTPRINT_KIND_ORDER = ["CliChild", "Elevation", "TargetMount", "Network", "Other"];

export function countFootprintByKind(entries) {
  const counts = new Map(FOOTPRINT_KIND_ORDER.map((k) => [k, 0]));
  for (const entry of entries) counts.set(entry.Kind, (counts.get(entry.Kind) ?? 0) + 1);
  return FOOTPRINT_KIND_ORDER.map((kind) => [kind, counts.get(kind) ?? 0]);
}

/** Elapsed minutes from scan start for each footprint entry, clamped to >= 0
 * — used for the timeline scatter's x position. */
export function footprintElapsedMinutes(entries, scanStartUtc) {
  const startMs = new Date(scanStartUtc).getTime();
  return entries.map((entry) => {
    const t = new Date(entry.TimestampUtc).getTime();
    const elapsed = Number.isFinite(startMs) && Number.isFinite(t) ? Math.max(0, (t - startMs) / 60000) : 0;
    return { ...entry, elapsedMinutes: elapsed };
  });
}

/** Plain names for the Scan Activity kinds. */
export const FP_KIND = { CliChild: "Programs Started", Elevation: "Administrator Access", TargetMount: "Drive Mounted", Network: "Network Use", Other: "Other Actions" };
export const fpKindName = (k) => (Object.hasOwn(FP_KIND, k) ? FP_KIND[k] : String(k));

const capWords = (t) => t;   // one short line; the cell wraps, nothing is cut
/** One short line for a Scan Activity entry; the full text stays in the entry. Handles the "[performed once ...]" prefix and the "Component: ..." lead-in. */
export function fpSummary(e) {
  const d = String(e?.Detail ?? "").replace(/^\[performed once[^\]]*\]\s*/i, "").replace(/\s*\[performed once[^\]]*\]\s*$/i, "").replace(/\s+/g, " ").trim();
  const m = /^([^:]{1,40}):\s+(.*)$/.exec(d), label = m?.[1] ?? "", rest = m?.[2] ?? d;
  if (e?.Kind === "CliChild") {
    const sp = /spawned '([^']+)'/.exec(rest);
    if (sp) { const cmd = sp[1], exe = (/^(.+?\.exe)\b/i.exec(cmd)?.[1] ?? cmd.split(/\s+/)[0]).split(/[\\/]/).pop(); return capWords(`Started ${exe}${label ? ` (${label})` : ""}`); }
  }
  const tail = (p) => p.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || p;
  const short = rest.replace(/'([^']*[\\/][^']*)'/g, (_, p) => `'${tail(p)}'`).replace(/(?:[A-Za-z]:[\\/]|\/)(?:[^\s'\\/;,]+[\\/])+[^\s'\\/;,]*/g, tail);
  const first = short.split(/\.\s|;|\s\u2014\s|\s-\s/)[0].replace(/\.$/, "").trim();
  return capWords(label ? `${label}: ${first}` : first);
}

/** Cumulative footprint-entry count over elapsed time, for the "cumulative
 * stepped line" chart structure (UI.md §8, footprint-timeline pairing). Entry
 * order is scan-chronological already (data contract — never re-sorted), so a
 * running count is just an index+1 at each entry's elapsed-minute position. */
export function footprintCumulative(elapsedEntries) {
  return elapsedEntries.map((entry, i) => ({ x: entry.elapsedMinutes, y: i + 1 }));
}




/** One `{count, low, medium, high, critical}` bucket per (module, sub-artifact), keyed
 * module -> sub-artifact, built from the shell island's precomputed counts. Module and
 * sub-artifact order is the array's own, which is collection order. */
export function indexFromStats(stats) {
  const index = new Map();
  for (const s of stats ?? []) {
    if (!index.has(s.ModuleId)) index.set(s.ModuleId, new Map());
    index.get(s.ModuleId).set(s.SubArtifact, {
      count: s.Count ?? 0, low: s.Low ?? 0, medium: s.Medium ?? 0, high: s.High ?? 0, critical: s.Critical ?? 0,
      // Facts produced before the report's volume budget trimmed this sub-artifact — falls back to
      // `count` on an older report generated before this field existed, so the "collected" figure
      // degrades to the exhibit figure rather than lying by omission.
      completeCount: s.CompleteCount ?? s.Count ?? 0,
    });
  }
  return index;
}

/** The same index shape, tallied from real facts — for the modules whose grouping the document
 * split reshapes, where the precomputed counts describe the pre-split arrangement. */
export function indexFromFacts(subArtifacts) {
  const out = new Map();
  for (const [sub, list] of subArtifacts) {
    const bucket = { count: list.length, low: 0, medium: 0, high: 0, critical: 0 };
    for (const fact of list) bucket[severityTier(fact)] += 1;
    out.set(sub, bucket);
  }
  return out;
}

/** Everything renderDashboard and the sidebar need, without decoding a single module island.
 *
 * `rawIndex` is the payload as collected; `viewIndex` is it after the document-hit reshape
 * (main.js's splitDocumentViews), which moves findings between modules for display. Only the
 * "collected" headline reads `rawIndex`. Every chart series reads `viewIndex`, per (module,
 * sub-artifact) pair — the same numbers the sidebar badges show — so no chart can disagree with
 * the sidebar or with another chart. A sub-artifact name used by two modules is labelled
 * "Sub (Module)" so the two never merge into one bar or share one colour key. */
export function summarizeIndex(rawIndex, viewIndex, modules) {
  let totalCollected = 0;
  for (const subs of rawIndex.values()) for (const b of subs.values()) totalCollected += b.completeCount ?? b.count;

  const nameUses = new Map();
  for (const mod of modules) for (const sub of viewIndex.get(mod.Id)?.keys() ?? []) nameUses.set(sub, (nameUses.get(sub) ?? 0) + 1);
  const labelOf = (sub, mod) => (nameUses.get(sub) > 1 ? `${sub} (${mod.DisplayName})` : sub);

  const moduleTotals = [];
  const present = [];
  const subArtifactRows = [];
  const tiers = { low: 0, medium: 0, high: 0, critical: 0 };
  let totalFacts = 0;
  let subArtifactCount = 0;
  for (const mod of modules) {
    const subs = viewIndex.get(mod.Id);
    if (!subs) continue;
    subArtifactCount += subs.size;
    let n = 0;
    const t = { low: 0, medium: 0, high: 0, critical: 0 };
    for (const [sub, b] of subs) {
      if (sub === "Document Extraction") continue; // the same matches are counted under their analyzer
      n += b.count;
      for (const k of Object.keys(t)) t[k] += b[k];
      subArtifactRows.push({ module: mod.DisplayName, subArtifact: labelOf(sub, mod), count: b.count });
    }
    totalFacts += n;
    for (const k of Object.keys(t)) tiers[k] += t[k];
    if (n > 0) moduleTotals.push([mod.DisplayName, n]);
    if (t.low + t.medium + t.high + t.critical > 0) present.push([mod.DisplayName, t]);
  }

  return {
    totalFacts,
    totalCollected,
    subArtifactCount,
    moduleTotals,
    subArtifactRows,
    factsCounts: subArtifactRows.map((r) => [r.subArtifact, r.count]).sort((a, b) => b[1] - a[1]),
    severityCounts: [["Low", tiers.low], ["Medium", tiers.medium], ["High", tiers.high], ["Critical", tiers.critical]],
    severityByModule: {
      moduleLabels: present.map(([label]) => label),
      seriesByTier: {
        Low: present.map(([, t]) => t.low),
        Medium: present.map(([, t]) => t.medium),
        High: present.map(([, t]) => t.high),
        Critical: present.map(([, t]) => t.critical),
      },
    },
  };
}
