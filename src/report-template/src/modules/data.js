// Normalizes the injected {ScanMetadata, Facts, FootprintEntries} payload
// (docs/report-data-contract.md) into the groupings the UI renders. No
// scoring/judgment happens here — same collector/analyzer separation the
// backend follows (Planning.md §2.4): this is purely a reshape for display.

const DATA_ELEMENT_ID = "forensight-data";

// Deliberately does NOT compare against the literal placeholder-token string
// here: that string must appear exactly ONCE in the built template.html (the
// data-island's own content), because the C# generator does a plain
// `string.Replace` of every occurrence — a second literal copy in the JS
// bundle would itself get clobbered by injection. Un-injected templates are
// instead detected the same way a corrupt payload would be: it isn't valid
// JSON, so JSON.parse below throws and we fall through to the preview state.

/** Reads + parses the data island. Returns null if the token was never
 * replaced (this is a raw template preview) or the content isn't valid JSON —
 * callers must render the "no data injected" state in that case, never a
 * broken page. */
export function readInjectedData() {
  const node = document.getElementById(DATA_ELEMENT_ID);
  if (!node) return null;
  const raw = node.textContent?.trim();
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return null;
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

export function countFactsBySubArtifact(facts) {
  const counts = new Map();
  for (const fact of facts) {
    counts.set(fact.SubArtifact, (counts.get(fact.SubArtifact) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]);
}

const FOOTPRINT_KIND_ORDER = ["CliChild", "Elevation", "Network", "Other"];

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
