// Normalizes the injected report payload — a shell island plus one facts island per module
// (docs/report-data-contract.md) — into the groupings the UI renders. No
// scoring/judgment happens here — same collector/analyzer separation the
// backend follows (Planning.md §2.4): this is purely a reshape for display.

import { severityTier } from "./theme.js";
import { fieldLabelFor } from "./field-labels.js";
import REPORT_GROUPS from "./report-groups.json";

const DATA_ELEMENT_ID = "forensight-data";

// Deliberately does NOT compare against the literal placeholder-token string
// here: that string must appear exactly ONCE in the built template.html (the
// data-island's own content), because the C# generator does a plain
// `string.Replace` of every occurrence — a second literal copy in the JS
// bundle would itself get clobbered by injection. Un-injected templates are
// instead detected the same way a corrupt payload would be: the token isn't
// base64, so atob below throws and we fall through to the preview state.

/** Reads + parses the SHELL island. ASYNC: islands are gzip+base64 (see
 * docs/report-data-contract.md) and DecompressionStream is a streaming API.
 * Resolves to null if the token was never replaced (this is a raw template
 * preview) or the content doesn't decode/parse — callers must render the
 * "no data injected" state in that case, never a broken page.
 *
 * The shell carries NO facts: the header block (with its precomputed per-sub-artifact counts),
 * the footprint log, truncations, and a manifest naming one island per module. Facts arrive
 * through `readModuleFacts` below, one module at a time, on first request. */
let injectedShell;
let islandIdByModule = new Map();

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
  if (!node) throw new Error(`report data island '${elementId}' is missing`);
  const raw = node.textContent?.trim();
  if (!raw) throw new Error(`report data island '${elementId}' is empty`);
  // An un-injected template fails at atob (the token isn't base64) and lands in the same catch a
  // corrupt payload would.
  const bytes = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  const parsed = JSON.parse(await new Response(stream).text());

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

async function decodeInjectedData() {
  try {
    const parsed = await decodeIsland(DATA_ELEMENT_ID);
    if (!parsed || typeof parsed !== "object") return null;
    islandIdByModule = new Map((parsed.ModuleIslands ?? []).map((m) => [m.ModuleId, m.ElementId]));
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
    const elementId = islandIdByModule.get(realId);
    p = elementId ? decodeIsland(elementId).then((facts) => (Array.isArray(facts) ? facts : [])) : Promise.resolve([]);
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
const UNDECLARED_LABELS = { "analyzers.correlation": "Correlation records" };

export function resolveModules(scanMetadata, factsByModule) {
  // A zero-finding analyzer is dropped: operators select collectors, not analyzers, so only collectors get the empty-module treatment.
  const declared = (Array.isArray(scanMetadata?.ModulesRun) ? scanMetadata.ModulesRun : []).filter((m) => !m.IsAnalyzer || factsByModule.has(m.Id));
  const declaredIds = new Set(declared.map((m) => m.Id));
  const undeclared = [...factsByModule.keys()]
    .filter((id) => !declaredIds.has(id))
    .map((id) => ({ Id: id, DisplayName: UNDECLARED_LABELS[id] ?? id }));
  return [...declared, ...undeclared];
}

// Product policy (locked): the on-screen report masks NOTHING — an
// investigator must see every field, including extracted document content
// and PII, in cleartext. Only the two EXPORT paths (CSV/JSON in export.js)
// mask CREDENTIAL-shaped fields (Wi-Fi/recovery passwords etc.) — never
// text_content, never PII. This pattern is therefore "credential", not
// "sensitive": it drives export.js's masking and this file's own
// categorical-field picker (a password/secret column is never a sane chart
// category), and nothing else — facts-table.js has no masking left to share it with.
export const CREDENTIAL_KEY_PATTERN = /password|passphrase|secret|key\b/i;

// Diagnostic fields describe how the TOOL behaved, not what the evidence is. They made poor filter
// chips: `extraction_error` has few distinct values so it always qualified as a "category" and took
// a filter slot, while the field an investigator actually filters by — how the text was obtained —
// was pushed out. Excluded from categorical picking only; still a table column, still exported,
// still in facts.json.
// `noise_class`/`noise_reason` join the list for a different reason than the rest: they are not
// diagnostics but classifier plumbing, and the table already has a DEDICATED control for them (the
// "Show N system-noise fact(s)" checkbox). Offering them as chips as well spent a filter slot
// duplicating that checkbox and pushed out `extraction_method` — the field that separates OCR'd,
// probabilistic text from text parsed losslessly out of a document.
const DIAGNOSTIC_KEY_PATTERN = /^(extraction_error|truncated|body_trimmed_reason|container_depth|probabilistic_transcription|sensitive|noise_class|noise_reason)$/i;

// Fields worth offering as a filter even when they carry more distinct values than the generic
// low-cardinality rule allows. `extraction_method` is the clearest case: a real scan produced 11
// distinct methods (plaintext, ocr-tesseract, pdfpig, ooxml-zip-xml, …), so the 8-value ceiling
// excluded exactly the field that separates OCR'd text — probabilistic, court-relevant — from text
// parsed losslessly out of a document. `format` behaves the same way.
// `source_root` is the PATH facet, labelled "path" in the bar: the document root a file was found
// under ("Downloads", "Desktop"). `path` itself cannot be the facet — it is unique per fact, so it
// never qualifies as a category — and `directory` is no better in practice: a real sweep of one
// user produced several hundred distinct directories, and a chip row of several hundred long
// absolute paths is clutter, not a control. The root is the cut an investigator actually makes.
// `entity_hits` is the "only show files something matched in" cut; `checksumValid` splits a
// deterministically-validated identifier (a Verhoeff-valid Aadhaar, a Luhn-valid card) from one
// matched on shape alone, which is the difference between a lead and a confirmed value.
// The Live System block: a process table's real cuts are who owns the process and whether its image
// path came from the kernel or from a spoofable argv[0]; a socket table's are the protocol, the
// owning command and the connection state. All of them have enough distinct values on a real host
// (a Mac showed ~40 distinct owning commands) that the generic 8-value ceiling dropped every one of
// them and left those two views with an empty filter bar.
// `record_type` is the field collectors already use to mark two different record shapes sharing one
// sub-artifact (firewall state vs. allowed app, cloud account vs. file census) — see the sub-panel
// split in facts-table.js, which reads the same field.
// A field listed here is offered as a facet up to HIGH_VALUE_FIELD_MAX_DISTINCT values (and as its
// top N beyond that) instead of the tight generic ceiling. Without it a genuinely useful facet is
// silently dropped and the view renders with NO filter bar at all: the OS Install Log has exactly
// one natural cut — which process wrote the line — and its 16 distinct processes sat just over the
// generic ceiling of 8, so the busiest log in the report had nothing to filter by.
// `sourceModuleId` joins this list for the PII/Keyword/Regex Hit views specifically: a cross-module
// analyzer finding routinely spans a dozen-plus source modules (4,297 PII hits across many modules on
// a real scan), well past the generic 8-value ceiling. `redundantProvenanceIn` (facts-table.js) still
// drops it from the table/chart entirely when it's constant in a scoped view (e.g. Document
// Extraction, which is by construction one source) — this only makes it ELIGIBLE as a facet when it
// actually varies; `qualifyingCategoricalFields`'s own `counts.size < 2` check already excludes it
// otherwise, same as any other field.
const HIGH_VALUE_FILTER_FIELDS = new Set(["source_root", "extraction_method", "entity_hits", "format", "content_class", "entityType", "checksumValid", "listName", "matchKind", "confidenceTier", "user", "is_path_verified", "protocol", "owner_command", "state", "type", "record_type", "manufacturer", "discovery_method", "process", "shell", "file_type", "domain", "generation", "service", "auth_value", "stream", "app", "risk", "interaction", "scope", "sourceModuleId"]);

/** Filter-bar label for a field whose own name would read wrong as a control. Display only — the
 * underlying field, the table column and every export are untouched. */
export const FILTER_FIELD_LABELS = {
  source_root: "path",
  entity_hits: "entity hits",
  entityType: "entity",
  checksumValid: "checksum validated",
  sourceModuleId: "Source Module",
};
/** Order the capped facet bar offers high-value fields in, most useful cut first. Anything not
 * listed keeps its field-declaration order behind those that are. */
const FILTER_FIELD_PRIORITY = ["extraction_method", "source_root", "entity_hits", "content_class", "format"];

const HIGH_VALUE_FIELD_MAX_DISTINCT = 24;

// A facet with more distinct values than this is offered as its TOP N BY COUNT rather than dropped.
// `directory` is the field that forced it: on a fixture it has four values and qualifies outright,
// but a real sweep of one user's Desktop produced several hundred, so the ceiling above silently
// removed exactly the facet an investigator asked for. Rendering all of them is not an option — a
// wall of several hundred chips is not a control — so the busiest folders become chips and the rest
// stay reachable through search. The chip row states the count it is not showing; a filter that
// quietly covers part of the data would be worse than no filter.
const TOP_VALUE_CHIPS = 15;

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

/** Every non-sensitive, low-cardinality field on `facts` that's a genuine
 * category rather than free text or an identifier — 2-8 distinct non-empty
 * values, where not every value is unique (excludes IDs/hashes/timestamps).
 * Shared by the component-strip mini-chart picker (needs exactly the first
 * match) and the sub-module filter bar (UI.md §4 v2.4 item 7 — "if the
 * module exposes a profile-like second categorical field cheaply, include
 * it": needs up to three). Field-declaration order, first-qualifying-first. */
/** A value that looks like a filesystem path, and its parent directory. Used to rescue a column
 * that can never be a facet because every row's value is unique — a full path always is — by
 * faceting on the folder instead. Same idea the document sweep already uses via the collector-
 * stamped `source_root`, done generically here so a view whose collector never stamped one still
 * gets the cut: for the firewall's allowed-app list, "which directories hold binaries allowed
 * through the firewall" is the question, and /usr/libexec vs. a user's Downloads folder is the
 * answer worth seeing. */
function parentDirectoryOf(value) {
  if (typeof value !== "string" || value.length < 2) return null;
  const cut = Math.max(value.lastIndexOf("/"), value.lastIndexOf("\\"));
  if (cut < 1) return null;
  return value.slice(0, cut);
}

/** The FILE TYPE a row is about, taken from whichever of `file_name`/`path` the fact carries.
 *
 * Asked for by an operator working the deleted-files table: the first cut an examiner makes on a
 * recovered-file list is "show me the documents" or "show me the executables", and nothing in the
 * table offered it. `file_name` cannot be a facet on its own (85 distinct extensions across 4,496
 * deleted records, but thousands of distinct NAMES), and the `(directory)` facet below only rescues
 * columns that are unique per row — so this one had to be derived explicitly.
 *
 * Lower-cased, and only from a real extension: a leading dot ('.bashrc' is a name, not a type) and a
 * segment longer than 12 characters or containing a separator are both rejected, so a dotted folder
 * name in a path cannot masquerade as a file type. */
function fileExtensionOf(fact) {
  const raw = fact.Fields?.file_name ?? fact.Fields?.path ?? fact.Fields?.original_path;
  if (typeof raw !== "string" || raw.length < 3) return null;
  const cut = Math.max(raw.lastIndexOf("/"), raw.lastIndexOf("\\"));
  const name = cut >= 0 ? raw.slice(cut + 1) : raw;
  const dot = name.lastIndexOf(".");
  if (dot < 1 || dot === name.length - 1) return null;
  const ext = name.slice(dot + 1);
  if (ext.length > 12 || /[\\/\s]/.test(ext)) return null;
  return "." + ext.toLowerCase();
}

/** Tallies one accessor over `facts`, returning null unless the result is a usable facet. */
function tally(facts, valueOf, ceiling) {
  const counts = new Map();
  let nonEmpty = 0;
  for (const fact of facts) {
    const value = valueOf(fact);
    if (value == null || value === "") continue;
    nonEmpty += 1;
    counts.set(value, (counts.get(value) ?? 0) + 1);
  }
  return { counts, nonEmpty, ceiling };
}

export function qualifyingCategoricalFields(facts, max = Infinity) {
  const out = [];
  // File type leads, ahead of every named high-value field, because on any table that lists files it
  // is the first cut an examiner makes. Top-N by count when there are more types than chips fit —
  // the same treatment `directory` already gets, and the chip row states what it is not showing.
  const byExtension = tally(facts, fileExtensionOf, HIGH_VALUE_FIELD_MAX_DISTINCT);
  if (byExtension.counts.size >= 2 && byExtension.counts.size < byExtension.nonEmpty) {
    const sorted = [...byExtension.counts.entries()].sort((a, b) => b[1] - a[1]);
    out.push(byExtension.counts.size <= HIGH_VALUE_FIELD_MAX_DISTINCT
      ? { field: "file_name", label: "file type", readValue: fileExtensionOf, counts: sorted }
      : { field: "file_name", label: "file type", readValue: fileExtensionOf,
          counts: sorted.slice(0, TOP_VALUE_CHIPS), allCounts: sorted, omitted: byExtension.counts.size - TOP_VALUE_CHIPS });
  }
  // Named high-value fields are offered first, ahead of whatever generically qualifies, so a scan
  // whose facts happen to carry some other low-cardinality column cannot crowd out the field the
  // investigator came to filter by.
  const ordered = [...collectColumns(facts)].sort((a, b) => {
    const rank = (k) => (HIGH_VALUE_FILTER_FIELDS.has(k) ? 1 : 0);
    if (rank(a) !== rank(b)) return rank(b) - rank(a);
    // Within the high-value set, an explicit order rather than the order the collector happens to
    // declare its fields in. The facet bar is capped, so field-declaration order silently decided
    // which cuts an investigator got: on Document Content, `format` is declared before
    // `extraction_method` and took the slot, leaving no way to separate OCR'd images from text
    // parsed straight out of a document. HOW the text was obtained is the more useful cut, and it is
    // the one an operator asked for by name.
    const pa = FILTER_FIELD_PRIORITY.indexOf(a);
    const pb = FILTER_FIELD_PRIORITY.indexOf(b);
    if (pa !== pb) return (pa < 0 ? Infinity : pa) - (pb < 0 ? Infinity : pb);
    return 0;
  });
  for (const col of ordered) {
    if (out.length >= max) break;
    if (CREDENTIAL_KEY_PATTERN.test(col)) continue;
    if (DIAGNOSTIC_KEY_PATTERN.test(col)) continue;
    const counts = new Map();
    let nonEmpty = 0;
    for (const fact of facts) {
      const value = fact.Fields?.[col];
      if (value == null || value === "") continue;
      nonEmpty += 1;
      counts.set(value, (counts.get(value) ?? 0) + 1);
    }
    const highValue = HIGH_VALUE_FILTER_FIELDS.has(col);
    const ceiling = highValue ? HIGH_VALUE_FIELD_MAX_DISTINCT : 8;

    // Unique-per-fact and path-shaped: the column itself can never be a facet, but its parent
    // directory can be. Offered under a derived label so the reader knows what is being cut on.
    if (counts.size >= nonEmpty && nonEmpty > 1) {
      const derived = tally(facts, (f) => parentDirectoryOf(f.Fields?.[col]), ceiling);
      if (derived.counts.size >= 2 && derived.counts.size <= ceiling && derived.counts.size < derived.nonEmpty) {
        out.push({
          field: col,
          label: `${col.replace(/_/g, " ")} (directory)`,
          readValue: (f) => parentDirectoryOf(f.Fields?.[col]),
          counts: [...derived.counts.entries()].sort((a, b) => b[1] - a[1]),
        });
      }
      continue;
    }
    if (counts.size < 2) continue;

    const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    if (counts.size <= ceiling) {
      out.push({ field: col, counts: sorted });
    } else if (highValue) {
      out.push({ field: col, counts: sorted.slice(0, TOP_VALUE_CHIPS), allCounts: sorted, omitted: counts.size - TOP_VALUE_CHIPS });
    }
  }
  return out;
}

/** How a pick reads a value off a fact — a plain field lookup unless the pick is a derived one.
 *
 * The derived accessor is deliberately NOT called `valueOf`. Every plain object inherits
 * `Object.prototype.valueOf`, so `pick.valueOf ?? fallback` never reaches the fallback: it returns
 * the inherited method, which then throws "Cannot convert undefined or null to object" the moment
 * it is called detached from its receiver. That took out `applyFilters` for every non-derived
 * facet, which is to say almost every filter chip in the report — the chip's `aria-pressed` flipped
 * and the table silently never re-rendered, because the exception aborted the handler. */
export function pickValueOf(pick) {
  return pick.readValue ?? ((fact) => fact.Fields?.[pick.field]);
}

/** The pick's filter-bar/chart label. */
export function pickLabel(pick) {
  return pick.label ?? FILTER_FIELD_LABELS[pick.field] ?? (/[A-Z]/.test(pick.field) ? fieldLabelFor(pick.field) : pick.field.replace(/_/g, " "));
}

// A value short enough to be a setting rather than a path, an identifier or a body of text — the
// single-record posture chart below is only meaningful over words like enabled/disabled/off.
const MAX_SETTING_VALUE_LENGTH = 24;

/** A chart for a panel where no field qualifies as a facet — so that a view is never chart-less
 * merely because its data is uniform or holds one record. Chart ONLY: it deliberately produces no
 * filter chips, because a chip that selects every row filters nothing.
 *
 *  * One record (a settings row — the firewall's global state, an encryption posture) → the
 *    frequency of its own short values ACROSS its fields: "3 protections off, 2 on".
 *  * Several records that all share one value in a column (every firewall-allowed app carries the
 *    same permission) → that column, stating what they agree on and how many agree.
 */
export function fallbackChartPick(facts, dropColumns = []) {
  if (facts.length === 0) return null;

  if (facts.length === 1) {
    const counts = new Map();
    for (const [key, value] of Object.entries(facts[0].Fields ?? {})) {
      if (value == null || value === "" || value.length > MAX_SETTING_VALUE_LENGTH) continue;
      if (dropColumns.includes(key)) continue;
      if (CREDENTIAL_KEY_PATTERN.test(key) || DIAGNOSTIC_KEY_PATTERN.test(key)) continue;
      if (TIMESTAMP_KEY_PATTERN.test(key) || value.includes("/") || value.includes("\\")) continue;
      counts.set(value, (counts.get(value) ?? 0) + 1);
    }
    if (counts.size < 2) return null;
    return { label: "settings", counts: [...counts.entries()].sort((a, b) => b[1] - a[1]) };
  }

  for (const col of collectColumns(facts)) {
    // A column the panel does not display cannot be its chart either — inside a record-type split
    // panel that column holds one value on every row and the panel heading already states it.
    if (dropColumns.includes(col)) continue;
    if (CREDENTIAL_KEY_PATTERN.test(col) || DIAGNOSTIC_KEY_PATTERN.test(col)) continue;
    const { counts, nonEmpty } = tally(facts, (f) => f.Fields?.[col], 0);
    if (counts.size === 1 && nonEmpty === facts.length) {
      const [value, n] = [...counts.entries()][0];
      if (value.length <= MAX_SETTING_VALUE_LENGTH * 3)
        return { label: col.replace(/_/g, " "), counts: [[value, n]] };
    }
  }
  return null;
}

/** Up to three qualifying categorical fields for the sub-module filter bar
 * (UI.md §4 v2.4 item 7): the first is always the component strip's own
 * field (chip clicks from item 6 apply this same filter), the rest are
 * whatever OTHER low-cardinality fields the real facts happen to have (e.g.
 * a browser sub-artifact's "profile" alongside "browser"). Never hardcoded
 * to a field name.
 *
 * Four, not two: the document-extraction view has three fields an investigator cuts by — which
 * folder the file came from, how its text was obtained, and what kind of file it is — and the
 * network-connection view has four (protocol, owning command, state, owner status). Each one that
 * does not fit is a cut the investigator cannot make. */
export function pickFilterFields(facts) {
  return qualifyingCategoricalFields(facts, 4);
}

// A column counts as "the primary timestamp column" when its key ends in
// `_utc` (every collector already names ISO-8601 fields this way — see
// docs/report-data-contract.md's FootprintEntry.TimestampUtc and e.g.
// ChromiumBrowserCollector's visit_time_utc/created_utc) and at least one of
// its values actually parses as a date. Generic and data-driven rather than
// a hardcoded per-sub-artifact column name.
// `timestamp_raw` is included because a log line's own recorded time is that view's only temporal
// column and is a fully-offset ISO instant ("2026-07-04 10:38:48+05:30") — without it the OS Install
// Log gets no date-range filter. Deliberately anchored to the whole suffix rather than a bare
// `_raw`: `auth_value_raw` holds "2", which Date() would happily parse as the year 2001.
const TIMESTAMP_KEY_PATTERN = /(_utc|timestamp_raw)$/i;

/** The sub-module table's primary timestamp column, if it has one (UI.md §4
 * v2.4 item 7c — the date-range filter "shown only when the view has one").
 * Returns the column key, or null. */
export function pickTimestampField(facts) {
  for (const col of collectColumns(facts)) {
    if (!TIMESTAMP_KEY_PATTERN.test(col)) continue;
    const hasParsableValue = facts.some((f) => {
      const v = f.Fields?.[col];
      return v != null && v !== "" && !Number.isNaN(new Date(v).getTime());
    });
    if (hasParsableValue) return col;
  }
  return null;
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

/** Cumulative footprint-entry count over elapsed time, for the "cumulative
 * stepped line" chart structure (UI.md §8, footprint-timeline pairing). Entry
 * order is scan-chronological already (data contract — never re-sorted), so a
 * running count is just an index+1 at each entry's elapsed-minute position. */
export function footprintCumulative(elapsedEntries) {
  return elapsedEntries.map((entry, i) => ({ x: entry.elapsedMinutes, y: i + 1 }));
}



export function severityMixCounts(facts) {
  const counts = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const fact of facts) counts[severityTier(fact)] += 1;
  return [
    ["Low", counts.low],
    ["Medium", counts.medium],
    ["High", counts.high],
    ["Critical", counts.critical],
  ];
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
