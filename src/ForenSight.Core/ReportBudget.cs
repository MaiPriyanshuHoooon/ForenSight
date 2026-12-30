namespace ForenSight.Core;

/// <summary>One sub-artifact whose facts did not all fit the report's volume budget. Rendered as a
/// banner above that table, and written to the footprint log. See 12-data-formats.md.
/// <paramref name="PerSource"/> is set only when the table draws on several sources (e.g. three
/// browsers) — "carried of total" alone cannot show that one source was cut far harder than another,
/// which is exactly how 10,000 Safari rows once vanished without the banner saying so.</summary>
/// <paramref name="Total"/> counts what the sub-artifact produced INTO THE RECORD — facts the noise
/// classifier removed from the whole run are not collected facts by the time anything counts them,
/// so they appear in no total here. That keeps this number equal to the one the scan screen reported
/// and to facts.json's own line count, and it is what makes "the rest are in facts.json" true.
/// <paramref name="View"/> is null for an ordinary sub-artifact. An analyzer sub-artifact that mixes
/// document hits (found inside an extracted file, `sourceModuleId` ==
/// <see cref="ReportBudget.ContentExtractionModuleId"/>) with hits found elsewhere is capped as TWO
/// separate partitions — one tagged <c>"document"</c>, one left null — because the front-end's
/// "Document Extraction" reshape (main.js's splitDocumentViews) moves the first partition into its
/// own view. Each partition needs its own carried/total so that view's banner describes the rows it
/// actually shows, not the pre-split sub-artifact (measured bug: a 13,348-fact "PII Hit" sub-artifact
/// capped as one group at 5,000, then split 4,599/401 by the front-end, left the 401-row "PII Hit"
/// view showing a "5,000 of 13,348" banner that described neither view).</summary>
public sealed record FactTruncation(string ModuleId, string SubArtifact, int Carried, int Total, string? PerSource = null, string? View = null);

/// <summary>
/// Gateway #19 §4 Option C, layer 3 — the HTML exhibit's volume budget.
///
/// Measured problem (`rpt-7`, Windows VM 2026-08-16): a full-system scan produced 203,411 facts and a
/// **177 MB report.html** that the browser offers to kill and that headless Edge could not render in
/// ten minutes. 200,000 of those came from one sub-artifact — the `$MFT` deleted-entry walk. The file
/// is large because every fact is inlined into the data island, so no amount of frontend laziness
/// fixes the load: the browser must parse the whole blob before it paints anything.
///
/// So the exhibit carries at most <see cref="DefaultPerSubArtifactCap"/> facts per sub-artifact, and
/// the report pages through them. **The cap is ABSOLUTE — no table exceeds it, findings included**
/// (operator decision 2026-09-13, after a real sweep rendered an 8,102-row "PII Hit" table under a
/// 5,000 cap because every row was a ThreatAnomaly and the floor band was exempt). What makes it
/// defensible rather than dangerous is the ORDER in which the budget is spent:
///
///   1. **The evidentiary floor, first claim** — every fact an analyzer scored Medium or above, and
///      every Critical class (FDE/IoC), is carried BEFORE anything unflagged, most severe first and
///      newest first within a tier. Unflagged facts only ever get the slots findings did not need.
///      A table whose findings alone exceed the cap is trimmed from its least severe, oldest end, and
///      says so on its face; the remainder is in facts.json, which stays complete.
///   2. Then unclassified Low/unscored facts.
///   3. Then facts the Gateway #19 noise classifier tagged (`noise_class`), last — they are the ones
///      most likely to be OS churn.
///
/// Within bands 2 and 3 the budget is split FAIRLY across the sources that feed one sub-artifact
/// (<see cref="GroupingFields"/>) rather than handed out in collection order. Measured problem: one
/// Browsing History table held Chrome (50 facts), Brave (6,306) and Safari (10,000) in that emission
/// order, so the first 5,000 slots went to Chrome and Brave and **every one of Safari's 10,000 rows
/// was dropped from the exhibit** — the largest browser on the machine, invisible, behind a banner
/// that only said "5,000 of 16,356". See <see cref="AllocateFairShare"/>. Phone message/call tables
/// split the same way per chat (`thread_id`, operator decision 2026-11-04): 342,815 WhatsApp
/// messages in 414 chats once showed only the newest 5,000, so whole chats vanished from the exhibit.
///
/// `facts.json` is written separately and stays COMPLETE. Anything trimmed here is still in the record
/// on disk, and every trimmed table says so on its face.
/// </summary>
public static class ReportBudget
{
    /// <summary>Facts per sub-artifact carried into report.html. Gateway #19 §5 Q4.</summary>
    public const int DefaultPerSubArtifactCap = 50_000;

    /// <summary>Field the Gateway #19 classifier sets; mirrored here (rather than referenced) because
    /// Core must not depend on Modules.</summary>
    private const string NoiseClassField = "noise_class";

    /// <summary>Field the correlation engine sets on a fact a correlated finding cites; mirrored here for the same reason as <see cref="NoiseClassField"/>.</summary>
    public const string FindingRefsField = "finding_refs";

    /// <summary>Id of `crossplatform.contentextraction`, mirrored here — same reason as
    /// <see cref="NoiseClassField"/> — and mirrored again in main.js's own <c>CONTENT_MODULE_ID</c>,
    /// which the front-end's document-hit reshape keys on. Public so tests and the reshape's C#-side
    /// callers don't need to retype the literal.</summary>
    public const string ContentExtractionModuleId = "crossplatform.contentextraction";

    /// <summary>A finding an analyzer attributes to a file the content-extraction module opened —
    /// `matchKind` (it's a hit) plus `sourceModuleId` naming the content module (it was found INSIDE
    /// an extracted document body, not elsewhere on the system). Same test main.js's splitDocumentViews
    /// applies to move the row into "Document Extraction"; this is what lets the budget give that
    /// partition its own cap instead of describing it inside the analyzer's own sub-artifact total.</summary>
    private static bool IsDocumentHit(Fact fact) =>
        fact.Fields.ContainsKey("matchKind") &&
        fact.Fields.TryGetValue("sourceModuleId", out var source) && source == ContentExtractionModuleId;

    /// <summary>
    /// Apply the budget. Returns the facts to inline into the report plus one
    /// <see cref="FactTruncation"/> per sub-artifact that lost anything. Input order is preserved
    /// within each priority band, so a table still reads in collection order.
    /// </summary>
    public static (List<Fact> Carried, List<FactTruncation> Truncations) Apply(
        IReadOnlyList<Fact> facts, int perSubArtifactCap = DefaultPerSubArtifactCap)
    {
        if (perSubArtifactCap <= 0)
            return (facts.ToList(), new List<FactTruncation>());

        // Group by the same (module, sub-artifact) pair the report tables are built from, keeping
        // first-seen group order so the carried list mirrors the original sequence.
        var groups = new Dictionary<(string, string), List<Fact>>();
        var order = new List<(string, string)>();
        foreach (var fact in facts)
        {
            var key = (fact.ModuleId, fact.SubArtifact);
            if (!groups.TryGetValue(key, out var list))
            {
                groups[key] = list = new List<Fact>();
                order.Add(key);
            }
            list.Add(fact);
        }

        var carried = new List<Fact>(Math.Min(facts.Count, order.Count * perSubArtifactCap));
        var truncations = new List<FactTruncation>();

        // Per-group results, assembled in first-seen order at the end. Content-extraction groups are
        // budgeted AFTER every other group because "which files have a finding" is defined by every document hit, carried or not.
        var results = new Dictionary<(string, string), (List<Fact> Carried, List<FactTruncation> Truncs)>();
        var hitPaths = DocumentHitPaths(facts);
        var hitsTrimmed = false;

        foreach (var key in order.Where(k => k.Item1 != ContentExtractionModuleId))
        {
            var (moduleId, subArtifact) = key;
            var group = groups[key];

            // A sub-artifact whose findings are a MIX of document hits and everything else is capped
            // as two independent partitions, each with the full cap — see FactTruncation.View. A group
            // with no document hits (the ordinary case) degenerates to the single-partition path.
            var docFacts = group.Where(IsDocumentHit).ToList();
            var restFacts = docFacts.Count == 0 ? group : group.Where(f => !IsDocumentHit(f)).ToList();

            var groupCarried = new List<Fact>();
            var groupTruncs = new List<FactTruncation>();
            if (docFacts.Count > 0)
                ProcessGroup(docFacts, moduleId, subArtifact, "document", perSubArtifactCap, groupCarried, groupTruncs);
            if (restFacts.Count > 0)
                ProcessGroup(restFacts, moduleId, subArtifact, null, perSubArtifactCap, groupCarried, groupTruncs);

            hitsTrimmed |= docFacts.Count > perSubArtifactCap;
            results[key] = (groupCarried, groupTruncs);
        }

        foreach (var key in order.Where(k => k.Item1 == ContentExtractionModuleId))
        {
            var (moduleId, subArtifact) = key;
            var group = groups[key];
            var groupCarried = new List<Fact>();
            var groupTruncs = new List<FactTruncation>();

            // With trimmed hits the browser cannot tell which files have one, so those files are left out of the start rows.
            if (group.Count <= perSubArtifactCap && !hitsTrimmed)
            {
                groupCarried.AddRange(group);
            }
            else
            {
                // The "Files With No Findings" view is the only place these facts are
                // shown as rows (a file WITH a hit is represented by its hit rows in
                // "Document Extraction"), so the budget is spent on that partition alone and gets its
                // own carried/total. The with-hits bodies are NOT carried — they stay in facts.json —
                // and that omission is disclosed as a "with-hits" truncation (Carried 0) so the
                // sub-artifact's complete count still adds up; no view renders that record.
                var noFindings = group.Where(f => !(f.Fields.TryGetValue("path", out var p) && p is not null && hitPaths.Contains(p))).ToList();
                var withHits = group.Count - noFindings.Count;
                ProcessGroup(noFindings, moduleId, subArtifact, "no-findings", perSubArtifactCap, groupCarried, groupTruncs);
                if (noFindings.Count <= perSubArtifactCap && groupTruncs.Count == 0)
                    groupTruncs.Add(new FactTruncation(moduleId, subArtifact, noFindings.Count, noFindings.Count, null, "no-findings"));
                if (withHits > 0)
                    groupTruncs.Add(new FactTruncation(moduleId, subArtifact, 0, withHits, null, "with-hits"));
            }
            results[key] = (groupCarried, groupTruncs);
        }

        foreach (var key in order)
        {
            carried.AddRange(results[key].Carried);
            truncations.AddRange(results[key].Truncs);
        }

        return (carried, truncations);
    }

    /// <summary>The rows <see cref="Apply"/> left out, embedded as on-demand parts. Call before <see cref="InlineThumbnails"/>, which replaces records.</summary>
    public static List<Fact> Overflow(IReadOnlyList<Fact> facts, List<Fact> carried)
    {
        if (carried.Count == facts.Count) return new List<Fact>();
        var kept = new HashSet<Fact>(carried, ReferenceEqualityComparer.Instance);
        return facts.Where(f => !kept.Contains(f)).ToList();
    }

    /// <summary>The report view a left-out row belongs to, as <see cref="FactTruncation.View"/> names it: null for an ordinary row. <paramref name="hitPaths"/> are the files with a document match.</summary>
    internal static string? ViewOf(Fact fact, HashSet<string> hitPaths) =>
        IsDocumentHit(fact) ? "document"
        : fact.ModuleId != ContentExtractionModuleId ? null
        : fact.Fields.TryGetValue("path", out var p) && p is not null && hitPaths.Contains(p) ? "with-hits" : "no-findings";

    /// <summary>Files named by a document match among <paramref name="facts"/>.</summary>
    internal static HashSet<string> DocumentHitPaths(IEnumerable<Fact> facts) =>
        facts.Where(IsDocumentHit).Select(f => f.Fields.GetValueOrDefault("path")).Where(p => !string.IsNullOrEmpty(p)).Select(p => p!).ToHashSet(StringComparer.Ordinal);

    /// <summary>Caps ONE partition of a (module, sub-artifact) group — the whole group when it isn't
    /// split, or one side of a document/non-document split. Appends what survives to
    /// <paramref name="carried"/> and, only when this partition itself exceeded the cap, one
    /// <see cref="FactTruncation"/> to <paramref name="truncations"/>.</summary>
    private static void ProcessGroup(List<Fact> facts, string moduleId, string subArtifact, string? view,
        int cap, List<Fact> carried, List<FactTruncation> truncations)
    {
        if (facts.Count <= cap)
        {
            carried.AddRange(facts);
            return;
        }

        // Selection is by INDEX, so the bands stay a selection rule and never become a sort:
        // the table still reads in collection order at the end.
        var keep = new bool[facts.Count];
        var kept = 0;

        // Band 1 — the floor: findings get first claim on the budget, but the cap is ABSOLUTE and
        // they are no longer exempt from it (operator decision 2026-09-13; measured cause: 8,102 PII
        // Hits, every one of them ThreatAnomaly, rendered a 8,102-row table under a 5,000 cap).
        // Within the band the most severe go first — CriticalIoc/CriticalFde, then High, then
        // Medium, then a Low/unscored ThreatAnomaly — and ties break on the newest row, so what a
        // trimmed findings table drops is always the least severe and oldest of them.
        foreach (var i in Enumerable.Range(0, facts.Count)
                     .Where(i => IsFloor(facts[i]))
                     .OrderByDescending(i => FloorRank(facts[i]))
                     .ThenByDescending(i => Recency(facts[i]))
                     .ThenBy(i => i)
                     .Take(cap))
        {
            keep[i] = true;
            kept++;
        }

        // Band 2 then band 3, filling whatever budget remains. Band 3 is normally empty now —
        // ScanRunner drops classifier-tagged noise from the whole run before this is reached —
        // but the ordering stays, so noise is still the last thing to win a slot if it ever
        // arrives here (a caller that skipped the drop, a test).
        var sourceField = ResolveGroupingField(facts);
        kept = FillBand(facts, keep, kept, cap, noise: false, sourceField);
        FillBand(facts, keep, kept, cap, noise: true, sourceField);

        var ordered = new List<Fact>();
        for (var i = 0; i < facts.Count; i++)
            if (keep[i])
                ordered.Add(facts[i]);

        carried.AddRange(ordered);
        truncations.Add(new FactTruncation(moduleId, subArtifact, ordered.Count, facts.Count,
            DescribePerSource(facts, keep, sourceField), view));
    }

    /// <summary>Marks non-floor facts of the given noise-ness until the cap is reached. Returns the
    /// new kept count. When the sub-artifact has a source field, the remaining budget is split fairly
    /// across sources and each source keeps its NEWEST rows; otherwise this is the original
    /// first-N-by-index fill.</summary>
    private static int FillBand(List<Fact> group, bool[] keep, int kept, int cap, bool noise, string? sourceField)
    {
        var candidates = new List<int>();
        for (var i = 0; i < group.Count; i++)
            if (!keep[i] && !IsFloor(group[i]) && IsNoise(group[i]) == noise)
                candidates.Add(i);

        var budget = cap - kept;
        if (budget <= 0)
            return kept;

        if (sourceField is null || candidates.Count <= budget)
        {
            foreach (var i in candidates.Take(budget))
            {
                keep[i] = true;
                kept++;
            }
            return kept;
        }

        var bySource = candidates
            .GroupBy(i => group[i].Fields.TryGetValue(sourceField, out var v) && !string.IsNullOrWhiteSpace(v) ? v : "(unattributed)")
            .ToList();
        var allocation = AllocateFairShare(bySource.Select(g => (g.Key, g.Count())).ToList(), budget);

        foreach (var source in bySource)
        {
            // Selection stays a selection: rank by recency to CHOOSE the indexes, then mark them.
            // The carried list is still emitted in index order further up, so the table continues to
            // read in collection order.
            var take = allocation[source.Key];
            foreach (var i in source.OrderByDescending(i => Recency(group[i])).ThenBy(i => i).Take(take))
            {
                keep[i] = true;
                kept++;
            }
        }
        return kept;
    }

    /// <summary>
    /// Proportional cap redistribution. Every source starts with an equal share of the budget; a
    /// source that wants less than its share hands the surplus back, and the pool is re-divided among
    /// the sources still asking for more, repeating until nothing is left to give. A small source can
    /// therefore never be starved by a large one, and a large one still absorbs everything a small one
    /// does not use. Any indivisible remainder goes to the largest unsatisfied sources, one slot each,
    /// so the total lands exactly on <paramref name="budget"/>.
    /// </summary>
    internal static Dictionary<string, int> AllocateFairShare(IReadOnlyList<(string Key, int Demand)> demands, int budget)
    {
        var allocation = demands.ToDictionary(d => d.Key, _ => 0, StringComparer.Ordinal);
        var pending = demands.ToList();
        var remaining = budget;

        while (pending.Count > 0 && remaining > 0)
        {
            var share = remaining / pending.Count;
            if (share == 0)
                break; // Fewer slots left than sources — the remainder pass below hands them out.

            var satisfied = pending.Where(d => d.Demand <= share).ToList();
            if (satisfied.Count == 0)
            {
                // Everyone still wants more than an equal share, so an equal share is the answer.
                foreach (var d in pending)
                {
                    allocation[d.Key] = share;
                    remaining -= share;
                }
                break;
            }

            foreach (var d in satisfied)
            {
                allocation[d.Key] = d.Demand;
                remaining -= d.Demand;
                pending.Remove(d);
            }
        }

        foreach (var d in pending.OrderByDescending(x => x.Demand).ThenBy(x => x.Key, StringComparer.Ordinal))
        {
            if (remaining == 0)
                break;
            if (allocation[d.Key] >= d.Demand)
                continue;
            allocation[d.Key]++;
            remaining--;
        }

        return allocation;
    }

    /// <summary>Fields that name the SOURCE feeding a shared sub-artifact table. First one present on
    /// the group wins; a sub-artifact carrying none of them keeps the original first-N-by-index fill.
    /// Deliberately a short explicit list — a wrong guess here silently changes which evidence reaches
    /// the exhibit.</summary>
    private static readonly string[] GroupingFields = { "browser", ThreadField };

    /// <summary>Phone chat/thread id — a grouping field whose banner is summarised, not listed per key.</summary>
    private const string ThreadField = "thread_id";

    private static string? ResolveGroupingField(List<Fact> group) =>
        GroupingFields.FirstOrDefault(f => group.Any(x => x.Fields.TryGetValue(f, out var v) && !string.IsNullOrWhiteSpace(v)));

    /// <summary>Sort key for "newest": the first parseable ISO field whose name ends in `_utc` — the
    /// same rule the report front-end uses to pick a table's primary timestamp column. A fact with no
    /// such field ranks oldest, so "we could not date it" never outranks a dated record.</summary>
    private static DateTimeOffset Recency(Fact fact)
    {
        foreach (var (key, value) in fact.Fields)
        {
            if (value is null || !key.EndsWith("_utc", StringComparison.OrdinalIgnoreCase))
                continue;
            if (DateTimeOffset.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var parsed))
                return parsed;
        }
        return DateTimeOffset.MinValue;
    }

    /// <summary>The evidentiary floor: anything an analyzer actually flagged. Severity is null on every
    /// collector fact and Low on the least interesting scored ones, so this is exactly "a finding".</summary>
    private static bool IsFloor(Fact fact) =>
        fact.Severity is not null and not Severity.Low || fact.Classification == FactClassification.ThreatAnomaly || IsCited(fact);

    /// <summary>A fact a correlated finding cites (non-empty <see cref="FindingRefsField"/>); internal so ScanRunner keeps the same rule.</summary>
    internal static bool IsCited(Fact fact) =>
        fact.Fields.TryGetValue(FindingRefsField, out var v) && !string.IsNullOrWhiteSpace(v);

    /// <summary>Orders the floor band when it alone exceeds the cap: higher wins a slot first. Both
    /// Critical tiers rank together (UI.md keeps them one tier, distinguishable but not ranked against
    /// each other); a ThreatAnomaly with no real severity ranks last inside the band but still above
    /// every non-finding.</summary>
    private static int FloorRank(Fact fact) => fact.Severity switch
    {
        Severity.CriticalFde or Severity.CriticalIoc => 3,
        Severity.High => 2,
        Severity.Medium => 1,
        _ => 0,
    };

    private static bool IsNoise(Fact fact) =>
        fact.Fields.TryGetValue(NoiseClassField, out var v) && !string.IsNullOrWhiteSpace(v);

    /// <summary>"Safari 2,475 of 10,000; Brave 2,475 of 6,306; Chrome 50 of 50" — null when the table
    /// has only one source and the plain carried/total already says everything.</summary>
    private static string? DescribePerSource(List<Fact> group, bool[] keep, string? sourceField)
    {
        if (sourceField is null)
            return null;
        var counts = new Dictionary<string, (int Kept, int Total)>(StringComparer.Ordinal);
        for (var i = 0; i < group.Count; i++)
        {
            var source = group[i].Fields.TryGetValue(sourceField, out var v) && !string.IsNullOrWhiteSpace(v) ? v : "(unattributed)";
            var current = counts.GetValueOrDefault(source);
            counts[source] = (current.Kept + (keep[i] ? 1 : 0), current.Total + 1);
        }
        if (counts.Count < 2)
            return null;
        if (sourceField == ThreadField)
            return DescribePerThread(counts.Values);
        return string.Join("; ", counts.OrderByDescending(c => c.Value.Total)
            .Select(c => $"{c.Key} {c.Value.Kept:N0} of {c.Value.Total:N0}"));
    }

    /// <summary>"split across 414 chats: every chat keeps its newest rows, up to 12 per chat; 300
    /// chat(s) shown in full" — one sentence, because 414 per-chat entries would be unreadable.</summary>
    private static string DescribePerThread(IEnumerable<(int Kept, int Total)> chats)
    {
        var list = chats.ToList();
        var full = list.Count(c => c.Kept == c.Total);
        var cut = list.Where(c => c.Kept < c.Total).ToList();
        var none = list.Count(c => c.Kept == 0);
        var text = $"split across {list.Count:N0} chats: " +
                   (none == 0 ? "every chat keeps its newest rows" : "chats keep their newest rows") +
                   (cut.Count == 0 ? "" : $", up to {cut.Max(c => c.Kept):N0} per chat") +
                   $"; {full:N0} chat{(full == 1 ? "" : "s")} shown in full";
        return none == 0 ? text : text + $"; {none:N0} chat{(none == 1 ? "" : "s")} not shown (more chats than slots)";
    }

    /// <summary>Hit previews inlined into report.html (Gateway #16 amendment 2026-11-12).</summary>
    public const int DefaultInlineThumbnailCap = 500;

    /// <summary>
    /// Inlines base64 previews into the REPORT's copy of the facts (never facts.json): at most
    /// <paramref name="cap"/> facts carrying <see cref="ThumbnailStage.FileField"/>, most severe first
    /// and newest within a tier, also stopping at <see cref="ThumbnailStage.MaxTotalEmbeddedBytes"/>.
    /// Reads the preview back from the output folder's <c>thumbs/</c> (this run's own output, not the
    /// target). Every other fact keeps only its file reference, which the report shows when opened
    /// beside the folder. Returns the footprint disclosure.
    /// </summary>
    public static string InlineThumbnails(List<Fact> carried, string outputDirectory, int cap = DefaultInlineThumbnailCap)
    {
        var thumbsRoot = Path.Combine(Path.GetFullPath(outputDirectory), ThumbnailStage.ThumbsFolder) + Path.DirectorySeparatorChar;
        var order = Enumerable.Range(0, carried.Count)
            .Where(i => carried[i].Fields.TryGetValue(ThumbnailStage.FileField, out var f) && !string.IsNullOrEmpty(f))
            .OrderByDescending(i => FloorRank(carried[i])).ThenByDescending(i => Recency(carried[i])).ThenBy(i => i)
            .ToList();
        var cache = new Dictionary<string, string?>(StringComparer.Ordinal);
        int inlined = 0, unreadable = 0;
        long bytes = 0;
        var budgetHit = false;
        foreach (var i in order)
        {
            if (inlined >= cap)
                break;
            var rel = carried[i].Fields[ThumbnailStage.FileField]!;
            if (!cache.TryGetValue(rel, out var b64))
            {
                var full = Path.GetFullPath(Path.Combine(thumbsRoot, "..", rel));
                try { b64 = full.StartsWith(thumbsRoot, StringComparison.Ordinal) ? Convert.ToBase64String(File.ReadAllBytes(full)) : null; }   // only this run's thumbs/, never a path a field names elsewhere
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { b64 = null; }
                cache[rel] = b64;
            }
            if (b64 is null) { unreadable++; continue; }
            if (bytes + b64.Length > ThumbnailStage.MaxTotalEmbeddedBytes) { budgetHit = true; break; }
            bytes += b64.Length; // ponytail: a preview shared by two facts counts twice — it is serialized twice
            carried[i] = carried[i] with { Fields = new Dictionary<string, string?>(carried[i].Fields) { [ThumbnailStage.ThumbnailField] = b64 } };
            inlined++;
        }
        var rest = order.Count - inlined - unreadable;
        return $"Match previews inlined into report.html: {inlined:N0} of the {order.Count:N0} report artifacts that have a preview " +
               $"file ({bytes:N0} base64 characters; limit {cap:N0}, most severe first, newest first within a severity" +
               (budgetHit ? $"; stopped at the {ThumbnailStage.MaxTotalEmbeddedBytes / (1024 * 1024)}MB total preview limit" : "") +
               $"). The other {Math.Max(rest, 0):N0} show only when report.html is opened beside the '{ThumbnailStage.ThumbsFolder}/' folder. " +
               "facts.json and case.sqlite hold the file reference, not the image bytes." +
               (unreadable > 0 ? $" {unreadable:N0} preview files could not be read from the output folder and were not inlined." : "");
    }

    /// <summary>Footprint wording for a run, whether or not anything was trimmed — the absence of a
    /// notice has to be meaningful (Gateway #19 §5 Q6), so this is recorded either way.</summary>
    public static string DescribeForFootprint(IReadOnlyList<FactTruncation> truncations, int cap, int totalFacts, int onDemand = 0)
    {
        if (truncations.Count == 0)
            return $"Report size limit not reached: all {totalFacts:N0} artifacts are in report.html. " +
                   $"The limit is {cap} per artifact type. No table was trimmed.";

        var detail = string.Join("; ", truncations.Select(t =>
            $"{t.SubArtifact}{(t.View is null ? "" : $" ({t.View})")} {t.Carried} of {t.Total}" +
            (t.PerSource is null ? "" : $" [{t.PerSource}]")));
        var dropped = truncations.Sum(t => t.Total - t.Carried);
        return $"Report size limit: {dropped:N0} artifacts across {truncations.Count} artifact types " +
               $"are past the limit of {cap} per artifact type that report.html loads at the start ({detail}). " +
               $"{onDemand:N0} of them are also inside report.html: Search reads them, and they load from the page of their artifact type. " +
               (dropped > onDemand ? $"The other {dropped - onDemand:N0} are in facts.json only. " : "") +
               "Every artifact is in facts.json in this folder, complete and unchanged. " +
               "No table exceeds the limit, findings included. Artifacts an analyser scored Medium or above, and every Critical " +
               "encryption or live-indicator finding, are carried first, most severe first and newest first within a severity. " +
               "A trimmed table drops its least severe and oldest rows, and unscored artifacts are carried only after every finding is. " +
               "Where the findings of one artifact type alone exceed the limit, the rest are in facts.json only. " +
               "Each trimmed table shows its own carried and total counts. " +
               "Where a table has several sources (for example several browsers, or many chats), the limit is split equally between them, " +
               "unused slots go to sources that need more, and each source keeps its newest rows.";
    }
}

/// <summary>One footprint template whose repeated entries did not all fit the report's exhibit.
/// <paramref name="Carried"/> counts the VERBATIM entries kept (the first and the last occurrence);
/// the synthesized count-only summary that stands in for the rest is not counted here.</summary>
public sealed record FootprintTruncation(string ModuleId, FootprintKind Kind, string Template, int Carried, int Total);

/// <summary>
/// The exhibit's volume budget for <see cref="FootprintEntry"/> — a structural mirror of
/// <see cref="ReportBudget"/>, which does the same job for facts.
///
/// Measured problem (macOS Lab report, 2026-09-10): report.html was 97,409,591 bytes, of which
/// 15,873,507 — **16.4% of the whole file** — was 32,647 footprint entries with no budget of any
/// kind applied. 27,155 of them (83%) were one template: "OCR (tesseract): spawned '<path>'
/// (pid N)", one row per image file OCR'd. 2,909 more were one thumbnail-render template.
///
/// That is not primarily a size bug, it is the CLAUDE.md §2c bug — "one thing a person did is ONE
/// row" — applied to the tool's own side effects: an investigator reads 27,155 OCR-spawn lines as
/// a single fact, *"this scan ran OCR against 27,155 files."* Emitting one row each buries the
/// handful of genuinely distinct side effects (an elevation, a network emission, a raw-volume
/// handle) among 30,000 lines of the same sentence, and makes the footprint timeline chart plot
/// 32,647 points to say very little.
///
/// The floor here is not severity — footprint entries carry none. It is **a distinct template can
/// never disappear entirely**: every (module, kind, normalized-template) group keeps its FIRST and
/// LAST occurrence verbatim, so the exhibit always shows at least one real example of every kind of
/// thing the tool did, plus one synthesized count-only summary standing in for the rest.
///
/// footprint.json is written separately, BEFORE this runs, and stays COMPLETE. Every entry trimmed
/// here is in that file on disk, and the exhibit says so on its face.
/// </summary>
public static class FootprintBudget
{
    /// <summary>Verbatim entries carried per (module, kind, template) group before the group
    /// collapses to first + last + a summary. Measured against the real 32,647-entry log: a cap of
    /// 50 carries 656 entries across its 229 groups, 20 carries 478, 200 carries 1,173 — the whole
    /// range is far under the 6,000 ceiling, so this sits at the low end where the repetition
    /// actually stops being repetitive.</summary>
    public const int DefaultPerTemplateCap = 50;

    /// <summary>
    /// Apply the budget. Returns the entries to inline into the report, in original order with each
    /// group's summary sitting where its second occurrence was, plus one
    /// <see cref="FootprintTruncation"/> per template group that lost anything.
    /// </summary>
    public static (List<FootprintEntry> Carried, List<FootprintTruncation> Truncations) Apply(
        IReadOnlyList<FootprintEntry> entries, int perTemplateCap = DefaultPerTemplateCap)
    {
        if (perTemplateCap <= 0)
            return (entries.ToList(), new List<FootprintTruncation>());

        // Group by (module, kind, normalized template), keeping first-seen order so the carried list
        // still reads chronologically the way the log was written.
        var groups = new Dictionary<(string, FootprintKind, string), List<int>>();
        var order = new List<(string, FootprintKind, string)>();
        for (var i = 0; i < entries.Count; i++)
        {
            var key = (entries[i].ModuleId, entries[i].Kind, NormalizeTemplate(entries[i].Detail));
            if (!groups.TryGetValue(key, out var indexes))
            {
                groups[key] = indexes = new List<int>();
                order.Add(key);
            }
            indexes.Add(i);
        }

        var keep = new bool[entries.Count];
        var summaries = new Dictionary<int, FootprintEntry>();
        var truncations = new List<FootprintTruncation>();

        foreach (var key in order)
        {
            var indexes = groups[key];
            if (indexes.Count <= perTemplateCap)
            {
                foreach (var i in indexes)
                    keep[i] = true;
                continue;
            }

            // The floor: first and last occurrence, verbatim, always.
            keep[indexes[0]] = true;
            keep[indexes[^1]] = true;
            // The summary takes the second occurrence's timestamp so it stays in chronological order
            // in any timestamp-sorted rendering of the log.
            summaries[indexes[1]] = new FootprintEntry(entries[indexes[1]].TimestampUtc, key.Item2, key.Item1,
                Summarize(key.Item3, indexes.Count));
            truncations.Add(new FootprintTruncation(key.Item1, key.Item2, key.Item3, 2, indexes.Count));
        }

        var carried = new List<FootprintEntry>();
        for (var i = 0; i < entries.Count; i++)
        {
            if (summaries.TryGetValue(i, out var summary))
                carried.Add(summary);
            if (keep[i])
                carried.Add(entries[i]);
        }

        return (carried, truncations);
    }

    /// <summary>Blanks out the parts of a Detail that vary per occurrence — quoted paths and digits —
    /// so "spawned 'a.png' (pid 41)" and "spawned 'b.png' (pid 42)" collapse to one template. This is
    /// the exact normalization that found the 27,155 OCR spawns in the real report; quoted runs go
    /// first so digits inside a path are already gone by the time the digit rule runs.</summary>
    internal static string NormalizeTemplate(string detail)
    {
        var template = QuotedSingle.Replace(detail, "'<path>'");
        template = QuotedDouble.Replace(template, "\"<path>\"");
        return Digits.Replace(template, "<n>");
    }

    private static readonly System.Text.RegularExpressions.Regex QuotedSingle = new("'[^']*'");
    private static readonly System.Text.RegularExpressions.Regex QuotedDouble = new("\"[^\"]*\"");
    private static readonly System.Text.RegularExpressions.Regex Digits = new(@"\d+");

    /// <summary>The one aggregated row that stands in for a repeated template (CLAUDE.md §2c). The
    /// headline reuses the entry's own opening phrase up to its first varying part — "OCR
    /// (tesseract): spawned" — so it reads as the single act it is, not as a generic counter.</summary>
    private static string Summarize(string template, int total)
    {
        var cut = template.IndexOfAny(new[] { '\'', '"', '<' });
        var headline = (cut > 0 ? template[..cut] : template).TrimEnd(' ', ':', '-', ',');
        return $"{headline} for {total:N0} occurrences during this scan. This line stands in for {total - 2:N0} repeats of the same entry; " +
               "the first and last are shown in full around it. " +
               $"Entry pattern: {template}. All {total:N0} entries are recorded in full in footprint.json in this folder. " +
               "Only this on-screen list is shortened.";
    }

    /// <summary>Footprint wording for a run, whether or not anything was trimmed — the absence of a
    /// notice has to be meaningful, so this is recorded either way. Deliberately recorded AFTER
    /// footprint.json is written, so the disclosure cannot inflate the count it is citing.</summary>
    public static string DescribeForFootprint(IReadOnlyList<FootprintTruncation> truncations, int cap, int totalEntries)
    {
        if (truncations.Count == 0)
            return $"Scan Activity Log limit not reached: all {totalEntries:N0} entries are in report.html. " +
                   $"The limit is {cap} repeats per module, kind and pattern. No group was collapsed.";

        var detail = string.Join("; ", truncations
            .OrderByDescending(t => t.Total)
            .Take(5)
            .Select(t => $"{t.Template} x{t.Total:N0}"));
        var dropped = truncations.Sum(t => t.Total - t.Carried);
        return $"Scan Activity Log limit: {dropped:N0} repeated entries across " +
               $"{truncations.Count} entry patterns are not in report.html, which holds at most {cap} repeats of any one " +
               "module, kind and pattern. A longer group is reduced to its first and last entry plus one summary line with the count. " +
               $"Largest groups: {detail}. Every omitted entry is in footprint.json in this folder, which holds all {totalEntries:N0} entries in full. " +
               "That file was written before the limit was applied and this notice was recorded after it. " +
               "No pattern disappears from the report: a group of one is always shown in full.";
    }
}
