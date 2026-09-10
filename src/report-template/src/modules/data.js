// Normalizes the injected {ScanMetadata, Facts, FootprintEntries} payload
// (docs/report-data-contract.md) into the groupings the UI renders. No
// scoring/judgment happens here — same collector/analyzer separation the
// backend follows (Planning.md §2.4): this is purely a reshape for display.

import { severityTier } from "./theme.js";

const DATA_ELEMENT_ID = "forensight-data";

// Deliberately does NOT compare against the literal placeholder-token string
// here: that string must appear exactly ONCE in the built template.html (the
// data-island's own content), because the C# generator does a plain
// `string.Replace` of every occurrence — a second literal copy in the JS
// bundle would itself get clobbered by injection. Un-injected templates are
// instead detected the same way a corrupt payload would be: the token isn't
// base64, so atob below throws and we fall through to the preview state.

/** Reads + parses the data island. ASYNC: the island is gzip+base64 (see
 * docs/report-data-contract.md) and DecompressionStream is a streaming API.
 * Resolves to null if the token was never replaced (this is a raw template
 * preview) or the content doesn't decode/parse — callers must render the
 * "no data injected" state in that case, never a broken page. */
let injectedPayload;

export function readInjectedData() {
  // Memoized as the PROMISE, and BEFORE the release below, not as an optimization: once the island
  // is emptied a second read would find nothing and render the "no data injected" preview over a
  // perfectly good report. Caching makes the release safe for any future caller, not just today's.
  return (injectedPayload ??= decodeInjectedData());
}

async function decodeInjectedData() {
  const node = document.getElementById(DATA_ELEMENT_ID);
  if (!node) return null;
  const raw = node.textContent?.trim();
  if (!raw) return null;
  try {
    // gzip+base64, undone with built-in Web APIs only — atob/Blob/DecompressionStream/Response are
    // all local, file://-safe and involve no network (UI.md §0/§10). An un-injected template fails
    // at atob (the token isn't base64) and lands in the same catch a bad payload would.
    const bytes = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
    const parsed = JSON.parse(await new Response(stream).text());
    if (!parsed || typeof parsed !== "object") return null;

    // Release the raw island text. The page held TWO copies of the whole payload for its entire
    // life — the parsed object graph AND the source string still sitting in the DOM — and nothing
    // ever read the string again (this is its only reader; export.js takes the parsed payload,
    // scan-integrity.js is display-only). Measured on a real macOS report: 18.8 MB of the ~55 MB
    // the page cost, and it scales with the payload — a 12x report held ~200 MB of dead string.
    // Emptied rather than removed so the element stays where the data contract says it is.
    node.textContent = "";

    return parsed;
  } catch {
    return null;
  }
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

/** Resolves the modules the sidebar should render: prefers the declared
 * ScanMetadata.ModulesRun list (so a module that ran but produced zero facts
 * still shows up), falling back to whatever ModuleIds actually appear in
 * Facts if metadata is absent — never a hardcoded module list. */
export function resolveModules(scanMetadata, factsByModule) {
  const declared = Array.isArray(scanMetadata?.ModulesRun) ? scanMetadata.ModulesRun : [];
  if (declared.length > 0) return declared;
  return [...factsByModule.keys()].map((id) => ({ Id: id, DisplayName: id }));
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
const HIGH_VALUE_FILTER_FIELDS = new Set(["source_root", "extraction_method", "entity_hits", "format", "content_class", "entityType", "checksumValid", "listName", "matchKind", "confidenceTier", "user", "is_path_verified", "protocol", "owner_command", "state", "type", "record_type", "manufacturer", "discovery_method", "process", "shell", "file_type", "domain", "generation", "service", "auth_value", "stream", "app", "risk", "interaction", "scope"]);

/** Filter-bar label for a field whose own name would read wrong as a control. Display only — the
 * underlying field, the table column and every export are untouched. */
export const FILTER_FIELD_LABELS = {
  source_root: "path",
  entity_hits: "entity hits",
  entityType: "entity",
  checksumValid: "checksum validated",
};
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
  for (const fact of facts) {
    for (const key of Object.keys(fact.Fields ?? {})) {
      if (!seen.has(key)) {
        seen.add(key);
        columns.push(key);
      }
    }
  }
  return columns;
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
  const ordered = [...collectColumns(facts)].sort(
    (a, b) => (HIGH_VALUE_FILTER_FIELDS.has(b) ? 1 : 0) - (HIGH_VALUE_FILTER_FIELDS.has(a) ? 1 : 0),
  );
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
  return pick.label ?? FILTER_FIELD_LABELS[pick.field] ?? pick.field.replace(/_/g, " ");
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

export function countFactsBySubArtifact(facts) {
  const counts = new Map();
  for (const fact of facts) {
    counts.set(fact.SubArtifact, (counts.get(fact.SubArtifact) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]);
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

/** Facts grouped by module, for the sunburst's inner ring (module) and outer
 * ring (sub-artifact) — see charts.js's renderFactsSunburst. Preserves the
 * `modules` array's own order (registry order), not a recount/resort. */
export function factsByModuleTotal(facts, modules) {
  const perModule = new Map(modules.map((m) => [m.Id, 0]));
  for (const fact of facts) {
    perModule.set(fact.ModuleId, (perModule.get(fact.ModuleId) ?? 0) + 1);
  }
  return modules.map((m) => [m.DisplayName, perModule.get(m.Id) ?? 0]).filter(([, n]) => n > 0);
}

/** Facts grouped by module → sub-artifact with per-module ordering preserved,
 * for the sunburst outer ring and the treemap's two-level tree. */
export function factsBySubArtifactGrouped(facts, modules, factsByModule) {
  const rows = [];
  for (const mod of modules) {
    const subArtifacts = factsByModule.get(mod.Id);
    if (!subArtifacts) continue;
    for (const [sub, list] of subArtifacts.entries()) {
      rows.push({ module: mod.DisplayName, subArtifact: sub, count: list.length });
    }
  }
  return rows;
}

/** A1 fix (docs/gateways/critical-hits-thumbnails.md §0.2): buckets by the
 * real `Fact.Severity` 4-tier enum via theme.js's `severityTier` (falling
 * back to its Classification-based heuristic for collector-only facts),
 * instead of the old binary Classification-only mapping that always read
 * Medium/Critical as 0. `CriticalFde`/`CriticalIoc` both count
 * toward the single "Critical" UI tier (Fact.cs's own doc comment — three
 * finding CLASSES on one tier, not a fifth), never split further. */
/** Per-module breakdown of the real severity tier, for the severity-mix
 * chart's stacked-bar structure (one bar per module). */
export function severityMixByModule(facts, modules) {
  const perModule = new Map(modules.map((m) => [m.Id, { low: 0, medium: 0, high: 0, critical: 0 }]));
  for (const fact of facts) {
    const bucket = perModule.get(fact.ModuleId);
    if (!bucket) continue;
    bucket[severityTier(fact)] += 1;
  }
  const present = modules.filter((m) => {
    const b = perModule.get(m.Id);
    return b && (b.low > 0 || b.medium > 0 || b.high > 0 || b.critical > 0);
  });
  return {
    moduleLabels: present.map((m) => m.DisplayName),
    seriesByTier: {
      Low: present.map((m) => perModule.get(m.Id).low),
      Medium: present.map((m) => perModule.get(m.Id).medium),
      High: present.map((m) => perModule.get(m.Id).high),
      Critical: present.map((m) => perModule.get(m.Id).critical),
    },
  };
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
