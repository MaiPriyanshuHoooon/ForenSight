// The document-hit reshape and the view-aware truncation lookup, shared by the report entry points (main.js, next/app.js). Behaviour is unchanged from when they lived in main.js.

export const CONTENT_MODULE_ID = "crossplatform.contentextraction";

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
 * The hits also stay in the analyzer view they came from, so Keyword Matches lists every match in the
 * scan; summarizeIndex skips "Document Extraction" so a match still counts once in totals and charts.
 */
export function splitDocumentViews(facts, factsByModule) {
  const contentSubs = factsByModule.get(CONTENT_MODULE_ID);
  if (!contentSubs) return;

  const contentFacts = [...contentSubs.values()].flat();

  // A document hit is identified by PROVENANCE (Fields.sourceModuleId, which every analyzer finding
  // carries), never by whether its path happens to survive the content module's OWN report-budget
  // cap. Path membership under-counted: the content module's carried facts are themselves capped
  // (e.g. 5,000 of 6,203), so a genuine document hit whose file didn't make that cut used to be left
  // behind in the analyzer's own view instead of "Document Extraction" -- the measured cause of a
  // "PII Hit" view showing far fewer rows than its (stale, pre-split) truncation banner claimed.
  const hits = facts.filter((f) => {
    const fields = f.Fields ?? {};
    return fields.matchKind && fields.sourceModuleId === CONTENT_MODULE_ID;
  });
  const pathsWithHits = new Set(hits.map((f) => f.Fields.path).filter(Boolean));

  // A file with no hit on it, whatever the reason — unreadable, binary, or simply nothing matched.
  const noFindings = contentFacts.filter((f) => !pathsWithHits.has(f.Fields?.path));

  contentSubs.clear();
  if (hits.length > 0) contentSubs.set("Document Extraction", hits);
  if (noFindings.length > 0) contentSubs.set("Files With No Findings", noFindings);
  if (contentSubs.size === 0) factsByModule.delete(CONTENT_MODULE_ID);
}

/** Module ids whose islands must be decoded TOGETHER, because splitDocumentViews moves findings
 * between them: the document module plus every module carrying match records. `HasMatchKind` is a
 * property of the data the generator stamped, not a hardcoded analyzer list — a new analyzer joins
 * the pair for free. Empty when the document module did not run, which is every Live Triage scan. */
export function splitPairIds(stats) {
  if (!stats.some((s) => s.ModuleId === CONTENT_MODULE_ID)) return [];
  const ids = new Set([CONTENT_MODULE_ID]);
  for (const s of stats) if (s.HasMatchKind) ids.add(s.ModuleId);
  return [...ids];
}

/** Gateway #19: a view-aware truncation lookup, replacing a naive (ModuleId, SubArtifact) `find()`.
 * ReportBudget caps a mixed analyzer sub-artifact as two partitions (document hits, everything else),
 * each its own record, and drops the record of a partition it did not trim. The analyzer view and
 * "Document Extraction" both sum the records they show; "Files With No Findings" reads its own.
 */
export function resolveTruncation(moduleId, sub, truncations) {
  if (moduleId === CONTENT_MODULE_ID && sub === "Document Extraction") {
    const docs = truncations.filter((t) => t.View === "document");
    if (docs.length === 0) return null;
    return {
      ModuleId: CONTENT_MODULE_ID,
      SubArtifact: sub,
      Carried: docs.reduce((n, t) => n + t.Carried, 0),
      Total: docs.reduce((n, t) => n + t.Total, 0),
      PerSource: null,
    };
  }
  if (moduleId === CONTENT_MODULE_ID && sub === "Files With No Findings") {
    return truncations.find((t) => t.ModuleId === CONTENT_MODULE_ID && t.View === "no-findings") ?? null;
  }
  const own = truncations.filter((t) => t.ModuleId === moduleId && t.SubArtifact === sub && (!t.View || t.View === "document"));
  return own.length < 2 ? own[0] ?? null : { ...own[0], View: null, PerSource: null, Carried: own.reduce((n, t) => n + t.Carried, 0), Total: own.reduce((n, t) => n + t.Total, 0) };
}
