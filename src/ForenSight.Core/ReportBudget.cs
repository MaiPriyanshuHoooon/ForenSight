namespace ForenSight.Core;

/// <summary>One sub-artifact whose facts did not all fit the report's volume budget. Rendered as a
/// banner above that table, and written to the footprint log. See report-data-contract.md.
/// <paramref name="PerSource"/> is set only when the table draws on several sources (e.g. three
/// browsers) — "carried of total" alone cannot show that one source was cut far harder than another,
/// which is exactly how 10,000 Safari rows once vanished without the banner saying so.</summary>
/// <paramref name="NoiseDropped"/> counts the facts left out because the Gateway #19 classifier
/// tagged them as system noise, not because the volume cap was reached. They are in facts.json in
/// full; the exhibit omits them so an investigator reads evidence rather than OS churn.
public sealed record FactTruncation(string ModuleId, string SubArtifact, int Carried, int Total, string? PerSource = null, int NoiseDropped = 0);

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
///      Critical class (FDE/IoC), is carried REGARDLESS of the cap. The budget can only ever drop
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
    /// <param name="noiseDropped">Per (module, sub-artifact) counts of facts ScanRunner removed from
    /// the whole run as system noise, BEFORE this saw them. Folded into the truncations so a table's
    /// banner can state what the sub-artifact actually produced — without it, a sub-artifact that lost
    /// facts only to the noise drop gets no banner at all and its complete count silently understates
    /// what was collected.</param>
    public static (List<Fact> Carried, List<FactTruncation> Truncations) Apply(
        IReadOnlyList<Fact> facts, int perSubArtifactCap = DefaultPerSubArtifactCap,
        IReadOnlyDictionary<(string ModuleId, string SubArtifact), int>? noiseDropped = null)
    {
        if (perSubArtifactCap <= 0)
        {
            var uncapped = new List<FactTruncation>();
            MergeNoiseDrops(uncapped, noiseDropped, facts);
            return (facts.ToList(), uncapped);
        }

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

            // Band 2 then band 3, filling whatever budget remains. Band 3 is normally empty now —
            // ScanRunner drops classifier-tagged noise from the whole run before this is reached —
            // but the ordering stays, so noise is still the last thing to win a slot if it ever
            // arrives here (a caller that skipped the drop, a test).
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

        MergeNoiseDrops(truncations, noiseDropped, carried);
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
    /// <summary>Folds ScanRunner's system-noise drop counts into the truncation list: an existing
    /// entry gains the count (its Total becomes what the sub-artifact really produced), and a
    /// sub-artifact that lost facts ONLY to the noise drop gets an entry of its own so its table
    /// still says what happened. Mutates <paramref name="truncations"/>.</summary>
    private static void MergeNoiseDrops(
        List<FactTruncation> truncations,
        IReadOnlyDictionary<(string ModuleId, string SubArtifact), int>? noiseDropped,
        IReadOnlyList<Fact> carried)
    {
        if (noiseDropped is null || noiseDropped.Count == 0)
            return;

        for (var i = 0; i < truncations.Count; i++)
        {
            var t = truncations[i];
            if (noiseDropped.TryGetValue((t.ModuleId, t.SubArtifact), out var dropped) && dropped > 0)
                truncations[i] = t with { Total = t.Total + dropped, NoiseDropped = dropped };
        }

        var described = truncations.Select(t => (t.ModuleId, t.SubArtifact)).ToHashSet();
        var carriedCounts = new Dictionary<(string, string), int>();
        foreach (var fact in carried)
        {
            var key = (fact.ModuleId, fact.SubArtifact);
            carriedCounts[key] = carriedCounts.GetValueOrDefault(key) + 1;
        }

        foreach (var (key, dropped) in noiseDropped)
        {
            if (dropped <= 0 || described.Contains(key))
                continue;
            var kept = carriedCounts.GetValueOrDefault(key);
            truncations.Add(new FactTruncation(key.ModuleId, key.SubArtifact, kept, kept + dropped, null, dropped));
        }
    }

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
               "analyzer scored Medium or above — and every Critical FDE/IoC finding — are exempt from the " +
               "cap and are ALL present regardless of it; only unflagged facts can be omitted. Each trimmed " +
               "table states its own carried/total counts on the page. Where a table is fed by several " +
               "sources (e.g. more than one browser), the budget is split fairly across them — every source " +
               "gets an equal share, unused slots are redistributed to the sources that want more, and each " +
               "source keeps its NEWEST rows — so a large source can never push a smaller one out of the " +
               "exhibit entirely, and vice versa.";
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
        return $"{headline} for {total:N0} occurrence(s) during this scan. This is ONE aggregated line " +
               $"standing in for {total - 2:N0} repetitions of the same disclosure; the first and last " +
               "occurrence are shown verbatim around it so the exhibit always carries a real example. " +
               $"The full template is: {template}. EVERY one of the {total:N0} entries is recorded " +
               "individually, complete and unmodified, in footprint.json in this same folder — nothing " +
               "disclosed here is omitted from the record on disk, only from this on-screen exhibit.";
    }

    /// <summary>Footprint wording for a run, whether or not anything was trimmed — the absence of a
    /// notice has to be meaningful, so this is recorded either way. Deliberately recorded AFTER
    /// footprint.json is written, so the disclosure cannot inflate the count it is citing.</summary>
    public static string DescribeForFootprint(IReadOnlyList<FootprintTruncation> truncations, int cap, int totalEntries)
    {
        if (truncations.Count == 0)
            return $"Footprint exhibit budget: NOT reached — all {totalEntries:N0} footprint entrie(s) are " +
                   $"inlined in report.html. The cap is {cap} repetitions per module/kind/template group; " +
                   "no group was collapsed.";

        var detail = string.Join("; ", truncations
            .OrderByDescending(t => t.Total)
            .Take(5)
            .Select(t => $"{t.Template} x{t.Total:N0}"));
        var dropped = truncations.Sum(t => t.Total - t.Carried);
        return $"Footprint exhibit budget: {dropped:N0} repeated footprint entrie(s) across " +
               $"{truncations.Count} template group(s) are NOT inlined in report.html, which carries at " +
               $"most {cap} repetitions of any one module/kind/template before collapsing the group to its " +
               "FIRST and LAST occurrence verbatim plus one aggregated count-only summary line (CLAUDE.md " +
               $"§2c — one act is one row). Largest groups: {detail}. EVERY omitted entry is in " +
               $"footprint.json in this same folder, which holds all {totalEntries:N0} entrie(s), complete " +
               "and unmodified — it was written to disk BEFORE this budget ran, and this very notice was " +
               "recorded after it, so footprint.json's own contents are unaffected by either. No template " +
               "can disappear from the exhibit entirely: a group of one is always shown in full.";
    }
}
