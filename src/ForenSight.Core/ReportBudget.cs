namespace ForenSight.Core;

/// <summary>One sub-artifact whose facts did not all fit the report's volume budget. Rendered as a
/// banner above that table, and written to the footprint log. See report-data-contract.md.
/// <paramref name="PerSource"/> is set only when the table draws on several sources (e.g. three
/// browsers) — "carried of total" alone cannot show that one source was cut far harder than another,
/// which is exactly how 10,000 Safari rows once vanished without the banner saying so.</summary>
public sealed record FactTruncation(string ModuleId, string SubArtifact, int Carried, int Total, string? PerSource = null);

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
/// the report pages through them. What makes this defensible rather than dangerous is the ORDER:
///
///   1. **The evidentiary floor, absolute** — every fact an analyzer scored Medium or above, and every
///      Critical class (CSAM/FDE/IoC), is carried REGARDLESS of the cap. The budget can only ever drop
///      unflagged, Low/unscored facts. A finding can never be trimmed out of the exhibit.
///   2. Then unclassified Low/unscored facts.
///   3. Then facts the Gateway #19 noise classifier tagged (`noise_class`), last — they are the ones
///      most likely to be OS churn.
///
/// Within bands 2 and 3 the budget is split FAIRLY across the sources that feed one sub-artifact
/// (<see cref="GroupingFields"/>) rather than handed out in collection order. Measured problem: one
/// Browsing History table held Chrome (50 facts), Brave (6,306) and Safari (10,000) in that emission
/// order, so the first 5,000 slots went to Chrome and Brave and **every one of Safari's 10,000 rows
/// was dropped from the exhibit** — the largest browser on the machine, invisible, behind a banner
/// that only said "5,000 of 16,356". See <see cref="AllocateFairShare"/>.
///
/// `facts.json` is written separately and stays COMPLETE. Anything trimmed here is still in the record
/// on disk, and every trimmed table says so on its face.
/// </summary>
public static class ReportBudget
{
    /// <summary>Facts per sub-artifact carried into report.html. Gateway #19 §5 Q4.</summary>
    public const int DefaultPerSubArtifactCap = 5_000;

    /// <summary>Field the Gateway #19 classifier sets; mirrored here (rather than referenced) because
    /// Core must not depend on Modules.</summary>
    private const string NoiseClassField = "noise_class";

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

        foreach (var key in order)
        {
            var group = groups[key];
            if (group.Count <= perSubArtifactCap)
            {
                carried.AddRange(group);
                continue;
            }

            // Selection is by INDEX, so the bands stay a selection rule and never become a sort:
            // the table still reads in collection order at the end.
            var keep = new bool[group.Count];
            var kept = 0;

            // Band 1 — the floor. Never subject to the cap, so this can overshoot perSubArtifactCap
            // on purpose: an exhibit with 6,000 High-severity findings must show all 6,000.
            for (var i = 0; i < group.Count; i++)
                if (IsFloor(group[i]))
                {
                    keep[i] = true;
                    kept++;
                }

            // Band 2 then band 3, filling whatever budget remains.
            var sourceField = ResolveGroupingField(group);
            kept = FillBand(group, keep, kept, perSubArtifactCap, noise: false, sourceField);
            FillBand(group, keep, kept, perSubArtifactCap, noise: true, sourceField);

            var ordered = new List<Fact>();
            for (var i = 0; i < group.Count; i++)
                if (keep[i])
                    ordered.Add(group[i]);

            carried.AddRange(ordered);
            truncations.Add(new FactTruncation(key.Item1, key.Item2, ordered.Count, group.Count,
                DescribePerSource(group, keep, sourceField)));
        }

        return (carried, truncations);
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
    private static readonly string[] GroupingFields = { "browser" };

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
        fact.Severity is not null and not Severity.Low || fact.Classification == FactClassification.ThreatAnomaly;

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
        return string.Join("; ", counts.OrderByDescending(c => c.Value.Total)
            .Select(c => $"{c.Key} {c.Value.Kept:N0} of {c.Value.Total:N0}"));
    }

    /// <summary>Footprint wording for a run, whether or not anything was trimmed — the absence of a
    /// notice has to be meaningful (Gateway #19 §5 Q6), so this is recorded either way.</summary>
    public static string DescribeForFootprint(IReadOnlyList<FactTruncation> truncations, int cap, int totalFacts)
    {
        if (truncations.Count == 0)
            return $"Report volume budget (Gateway #19): NOT reached — all {totalFacts} fact(s) are inlined in " +
                   $"report.html. The cap is {cap} per sub-artifact; no table was trimmed.";

        var detail = string.Join("; ", truncations.Select(t =>
            $"{t.SubArtifact} {t.Carried} of {t.Total}" + (t.PerSource is null ? "" : $" [{t.PerSource}]")));
        var dropped = truncations.Sum(t => t.Total - t.Carried);
        return $"Report volume budget (Gateway #19): {dropped} fact(s) across {truncations.Count} sub-artifact(s) " +
               $"are NOT inlined in report.html, which carries at most {cap} per sub-artifact ({detail}). " +
               "EVERY omitted fact is in facts.json in this same folder, complete and unmodified. Facts an " +
               "analyzer scored Medium or above — and every Critical CSAM/FDE/IoC finding — are exempt from the " +
               "cap and are ALL present regardless of it; only unflagged facts can be omitted. Each trimmed " +
               "table states its own carried/total counts on the page. Where a table is fed by several " +
               "sources (e.g. more than one browser), the budget is split fairly across them — every source " +
               "gets an equal share, unused slots are redistributed to the sources that want more, and each " +
               "source keeps its NEWEST rows — so a large source can never push a smaller one out of the " +
               "exhibit entirely, and vice versa.";
    }
}
