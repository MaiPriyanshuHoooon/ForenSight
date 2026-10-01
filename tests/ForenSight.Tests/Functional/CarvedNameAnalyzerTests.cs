using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// R3-6 — naming a carved body from a deleted $MFT record's cluster runs.
///
/// What these lock down is the REFUSALS, not the happy path. An $MFT record is a reusable slot, and
/// this repo has twice shipped a resolver that named the wrong object from a reused one — once putting
/// 387 Windows Update files inside ForenSight's own deployment folder. A wrong filename on a carved
/// body is worse than no filename: it is an attribution an examiner would act on.
/// </summary>
public sealed class CarvedNameAnalyzerTests
{
    private const long Cluster = 4096;

    private static Fact Carved(long offset, long size, string name = "carved\\x.jpg") =>
        new("crossplatform.carving", "Recovered Pictures", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["offset"] = $"0x{offset:x}",
                ["size_bytes"] = size.ToString(),
                ["relative_path"] = name,
                ["sha256"] = "deadbeef",
            });

    private static Fact Deleted(string fileName, long startLcn, long lengthClusters, long realSize, long? allocated = null) =>
        new("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = fileName,
                ["record_number"] = "12345",
                ["size_bytes"] = realSize.ToString(),
                ["allocated_bytes"] = (allocated ?? lengthClusters * Cluster).ToString(),
                ["content_clusters"] = $"LCN {startLcn} x{lengthClusters}",
                ["si_mft_changed_utc"] = "2026-09-01T10:00:00Z",
            });

    private static (IReadOnlyList<Fact> Findings, FootprintLog Footprint) Analyze(params Fact[] facts)
    {
        var footprint = new FootprintLog();
        var findings = new CarvedNameAnalyzer().AnalyzeAsync(new AnalysisContext
        {
            Facts = facts,
            Footprint = footprint,
            Progress = new ProgressBroadcaster(),
        }, CancellationToken.None).GetAwaiter().GetResult();
        return (findings, footprint);
    }

    private static string Text(FootprintLog f) => string.Join("\n", f.Snapshot().Select(e => e.Detail));

    [Fact]
    public void A_run_starting_exactly_at_the_carve_offset_names_the_carved_object()
    {
        var (findings, _) = Analyze(
            Carved(offset: 1000 * Cluster, size: 20_000),
            Deleted("holiday.jpg", startLcn: 1000, lengthClusters: 5, realSize: 19_500));

        var hit = Assert.Single(findings);
        Assert.Equal("holiday.jpg", hit.Fields["recovered_file_name"]);
        Assert.Equal("corroborated", hit.Fields["naming_confidence"]);
        // The attribution ships with its own limit attached, not in a doc somewhere else.
        Assert.Contains("reusable slot", hit.Fields["ceiling"]);
    }

    [Fact]
    public void A_carve_offset_partway_into_a_run_is_REFUSED_not_named()
    {
        // The body of this record starts at cluster 1000. A signature found one cluster in is some
        // other object lying inside this record's old extent — naming it would be the reuse bug.
        var (findings, _) = Analyze(
            Carved(offset: 1001 * Cluster, size: 8_000),
            Deleted("holiday.jpg", startLcn: 1000, lengthClusters: 5, realSize: 19_500));

        var refusal = Assert.Single(findings);
        Assert.Null(refusal.Fields["recovered_file_name"]);
        Assert.Equal("refused", refusal.Fields["naming_confidence"]);
        // The candidate is still stated, so an examiner can take it on their own judgement.
        Assert.Equal("holiday.jpg", refusal.Fields["candidate_name_not_attributed"]);
        Assert.Contains("first cluster", refusal.Fields["refusal_reason"]);
    }

    [Fact]
    public void Two_deleted_records_claiming_one_offset_is_reported_as_ambiguous_never_resolved()
    {
        var (findings, _) = Analyze(
            Carved(offset: 1000 * Cluster, size: 8_000),
            Deleted("first.jpg", startLcn: 1000, lengthClusters: 5, realSize: 7_900),
            Deleted("second.jpg", startLcn: 1000, lengthClusters: 5, realSize: 7_900));

        var refusal = Assert.Single(findings);
        Assert.Null(refusal.Fields["recovered_file_name"]);
        Assert.Contains("ambiguous", refusal.Fields["refusal_reason"]);
    }

    [Fact]
    public void A_carve_longer_than_the_record_allocated_is_REFUSED()
    {
        // The carve ran past the end of this record's content, so its tail belongs to something else.
        var (findings, _) = Analyze(
            Carved(offset: 1000 * Cluster, size: 900_000),
            Deleted("small.txt", startLcn: 1000, lengthClusters: 2, realSize: 7_000));

        var refusal = Assert.Single(findings);
        Assert.Null(refusal.Fields["recovered_file_name"]);
        Assert.Contains("allocated", refusal.Fields["refusal_reason"]);
    }

    [Fact]
    public void A_carve_outside_every_run_produces_no_row_at_all()
    {
        // Not a refusal — there is simply no claim on this offset, which is the ordinary case.
        var (findings, _) = Analyze(
            Carved(offset: 9_000 * Cluster, size: 8_000),
            Deleted("elsewhere.jpg", startLcn: 1000, lengthClusters: 5, realSize: 7_900));

        Assert.Empty(findings);
    }

    [Fact]
    public void The_cluster_size_is_derived_from_the_records_and_never_assumed()
    {
        // A 512-byte-cluster volume. Nothing in the analyzer knows 4,096 — if it assumed one, the
        // extent would land at the wrong address and this match would not be made.
        var deleted = new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = "tiny.bin",
                ["size_bytes"] = "3000",
                ["allocated_bytes"] = "4096",      // 8 clusters x 512
                ["content_clusters"] = "LCN 200 x8",
            });

        var (findings, footprint) = Analyze(Carved(offset: 200 * 512, size: 3_000), deleted);

        Assert.Equal("tiny.bin", Assert.Single(findings).Fields["recovered_file_name"]);
        Assert.Contains("Cluster size 512", Text(footprint));
    }

    [Fact]
    public void Records_disagreeing_about_the_cluster_size_abandon_the_correlation_rather_than_average_it()
    {
        var a = new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["file_name"] = "a", ["allocated_bytes"] = "4096", ["content_clusters"] = "LCN 10 x1" });
        var b = new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["file_name"] = "b", ["allocated_bytes"] = "4096", ["content_clusters"] = "LCN 20 x8" });

        var (findings, footprint) = Analyze(Carved(offset: 10 * 4096, size: 100), a, b);

        Assert.Empty(findings);
        Assert.Contains("records disagreed", Text(footprint));
        Assert.Contains("No cluster size is assumed", Text(footprint));
    }

    /// <summary>The measured W11 shape: 281 carved objects and SEVEN deleted records carrying runs,
    /// none of them overlapping. An empty result here must say why it is empty — otherwise it is
    /// indistinguishable from the analyzer being broken, which is the failure class that has already
    /// shipped four times in this codebase.</summary>
    [Fact]
    public void An_empty_result_states_both_input_counts_rather_than_returning_silently()
    {
        var (findings, footprint) = Analyze(Carved(offset: 1000 * Cluster, size: 8_000));

        Assert.Empty(findings);
        var text = Text(footprint);
        Assert.Contains("1 carved object(s) and 0 deleted record(s)", text);
        Assert.Contains("NOT evidence that no carved object had a recoverable name", text);
    }

    // ---- rule 5: MergeIntoCarves ---------------------------------------------------------------------

    private static IReadOnlyList<Fact> Merge(Fact carve, Fact deleted, out FootprintLog footprint)
    {
        var (findings, _) = Analyze(carve, deleted);
        footprint = new FootprintLog();
        return CarvedNameAnalyzer.MergeIntoCarves(new[] { carve, deleted }.Concat(findings).ToList(), footprint);
    }

    private static Fact WithFields(Fact f, params (string K, string V)[] extra)
    {
        var d = new Dictionary<string, string?>(f.Fields);
        foreach (var (k, v) in extra) d[k] = v;
        return f with { Fields = d };
    }

    [Fact]
    public void Merge_a_kept_record_adds_the_name_to_the_carve_and_stamps_the_naming_row()
    {
        var merged = Merge(Carved(1000 * Cluster, 20_000), Deleted("holiday.jpg", 1000, 5, 19_500), out var fp);

        var carve = merged.Single(f => f.SubArtifact == "Recovered Pictures");
        Assert.Equal("holiday.jpg", carve.Fields["original_name"]);
        Assert.Contains("reusable slot", carve.Fields["name_ceiling"]);
        Assert.False(carve.Fields.ContainsKey("noise_class"));
        Assert.Equal("merged-into-carve", merged.Single(f => f.SubArtifact == "Carved File Naming").Fields["noise_class"]);
        Assert.Contains("1 carve(s) gained", Text(fp));
    }

    [Fact]
    public void Merge_a_noise_stamped_record_stamps_the_carve_as_a_named_system_file()
    {
        var deleted = WithFields(Deleted("icon.png", 1000, 5, 19_500), ("noise_class", "installer-cache"), ("noise_reason", "deleted installer cache"));
        var (findings, _) = Analyze(Carved(1000 * Cluster, 20_000), deleted);
        var merged = CarvedNameAnalyzer.MergeIntoCarves(new[] { Carved(1000 * Cluster, 20_000), deleted }.Concat(findings).ToList(), new FootprintLog());

        var carve = merged.Single(f => f.SubArtifact == "Recovered Pictures");
        Assert.Equal("carve-named-system-file", carve.Fields["noise_class"]);
        Assert.Contains("deleted installer cache", carve.Fields["noise_reason"]);
        Assert.False(carve.Fields.ContainsKey("original_name"));
    }

    [Fact]
    public void Merge_a_refusal_marks_the_carve_name_not_attributed()
    {
        var merged = Merge(Carved(1001 * Cluster, 8_000), Deleted("holiday.jpg", 1000, 5, 19_500), out _);

        var carve = merged.Single(f => f.SubArtifact == "Recovered Pictures");
        Assert.Contains("first cluster", carve.Fields["name_not_attributed"]);
        Assert.False(carve.Fields.ContainsKey("original_name"));
    }

    [Fact]
    public void Merge_never_drops_a_row_standing_for_several_copies_or_a_known_bad_hash()
    {
        var deleted = WithFields(Deleted("icon.png", 1000, 5, 19_500), ("noise_class", "installer-cache"), ("noise_reason", "x"));
        foreach (var extra in new[] { ("occurrence_count", "3"), ("hash_match", "bad-set") })
        {
            var carve = WithFields(Carved(1000 * Cluster, 20_000), extra);
            var (findings, _) = Analyze(carve, deleted);
            var merged = CarvedNameAnalyzer.MergeIntoCarves(new[] { carve, deleted }.Concat(findings).ToList(), new FootprintLog());

            var row = merged.Single(f => f.SubArtifact == "Recovered Pictures");
            Assert.False(row.Fields.ContainsKey("noise_class"));
            Assert.Equal("icon.png", row.Fields["original_name"]);
        }
    }
}
