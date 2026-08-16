namespace ForenSight.Core;

/// <summary>One sub-artifact whose facts did not all fit the report's volume budget. Rendered as a
/// banner above that table, and written to the footprint log. See report-data-contract.md.</summary>
public sealed record FactTruncation(string ModuleId, string SubArtifact, int Carried, int Total);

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
            kept = FillBand(group, keep, kept, perSubArtifactCap, noise: false);
            FillBand(group, keep, kept, perSubArtifactCap, noise: true);

            var ordered = new List<Fact>();
            for (var i = 0; i < group.Count; i++)
                if (keep[i])
                    ordered.Add(group[i]);

            carried.AddRange(ordered);
            truncations.Add(new FactTruncation(key.Item1, key.Item2, ordered.Count, group.Count));
        }

        return (carried, truncations);
    }

    /// <summary>Marks non-floor facts of the given noise-ness until the cap is reached. Returns the
    /// new kept count.</summary>
    private static int FillBand(List<Fact> group, bool[] keep, int kept, int cap, bool noise)
    {
        for (var i = 0; i < group.Count && kept < cap; i++)
        {
            if (keep[i] || IsFloor(group[i]) || IsNoise(group[i]) != noise)
                continue;
            keep[i] = true;
            kept++;
        }
        return kept;
    }

    /// <summary>The evidentiary floor: anything an analyzer actually flagged. Severity is null on every
    /// collector fact and Low on the least interesting scored ones, so this is exactly "a finding".</summary>
    private static bool IsFloor(Fact fact) =>
        fact.Severity is not null and not Severity.Low || fact.Classification == FactClassification.ThreatAnomaly;

    private static bool IsNoise(Fact fact) =>
        fact.Fields.TryGetValue(NoiseClassField, out var v) && !string.IsNullOrWhiteSpace(v);

    /// <summary>Footprint wording for a run, whether or not anything was trimmed — the absence of a
    /// notice has to be meaningful (Gateway #19 §5 Q6), so this is recorded either way.</summary>
    public static string DescribeForFootprint(IReadOnlyList<FactTruncation> truncations, int cap, int totalFacts)
    {
        if (truncations.Count == 0)
            return $"Report volume budget (Gateway #19): NOT reached — all {totalFacts} fact(s) are inlined in " +
                   $"report.html. The cap is {cap} per sub-artifact; no table was trimmed.";

        var detail = string.Join("; ", truncations.Select(t => $"{t.SubArtifact} {t.Carried} of {t.Total}"));
        var dropped = truncations.Sum(t => t.Total - t.Carried);
        return $"Report volume budget (Gateway #19): {dropped} fact(s) across {truncations.Count} sub-artifact(s) " +
               $"are NOT inlined in report.html, which carries at most {cap} per sub-artifact ({detail}). " +
               "EVERY omitted fact is in facts.json in this same folder, complete and unmodified. Facts an " +
               "analyzer scored Medium or above — and every Critical CSAM/FDE/IoC finding — are exempt from the " +
               "cap and are ALL present regardless of it; only unflagged facts can be omitted. Each trimmed " +
               "table states its own carried/total counts on the page.";
    }
}
