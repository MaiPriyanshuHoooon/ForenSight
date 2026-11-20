using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The entropy container heuristic is probabilistic by design — a VeraCrypt container is
/// indistinguishable from random data. These lock down the one thing that changes that: the
/// container tool's own record of having opened that exact path.
/// </summary>
public sealed class EncryptionCorroborationTests
{
    private const string ContainerPath = "/Volumes/USB/backup_volume.dat";

    private static Fact EntropyCandidate(string path) =>
        new("crossplatform.filecategory", "Potential Encrypted Container", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = path, ["entropy"] = "7.9518", ["size_bytes"] = "6291456" });

    private static Fact History(string volumePath) =>
        new("crossplatform.filecategory", "Encryption & Anti-Forensics", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["record_type"] = "container history", ["tool"] = "VeraCrypt", ["volume_path"] = volumePath });

    private static (IReadOnlyList<Fact> Findings, FootprintLog Footprint) Analyze(params Fact[] facts)
    {
        var footprint = new FootprintLog();
        var findings = new EncryptionSeverityAnalyzer().AnalyzeAsync(new AnalysisContext
        {
            Facts = facts,
            Footprint = footprint,
            Progress = new ProgressBroadcaster(),
        }, CancellationToken.None).GetAwaiter().GetResult();
        return (findings, footprint);
    }

    [Fact]
    public void An_entropy_candidate_the_container_tool_also_recorded_is_promoted_to_high()
    {
        var (findings, _) = Analyze(EntropyCandidate(ContainerPath), History(ContainerPath));

        var finding = Assert.Single(findings, f => f.SubArtifact.Contains("Encrypted Container", StringComparison.Ordinal));
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Contains("corroborated", finding.SubArtifact, StringComparison.OrdinalIgnoreCase);
        // Corroboration is about EXISTENCE, never contents.
        Assert.Contains("The contents stay unreadable without the key", finding.Fields["note"]!);
    }

    [Fact]
    public void An_uncorroborated_candidate_stays_medium_and_stays_labelled_a_heuristic()
    {
        var (findings, _) = Analyze(EntropyCandidate(ContainerPath), History("/Volumes/OTHER/unrelated.hc"));

        var finding = Assert.Single(findings);
        Assert.Equal(Severity.Medium, finding.Severity);
        Assert.Contains("not confirmable", finding.SubArtifact);
    }

    [Fact]
    public void With_no_history_at_all_the_footprint_says_nothing_could_be_corroborated_either_way()
    {
        // "Uncorroborated" must not read as "checked and found unrelated" when there was nothing
        // to check against.
        var (_, footprint) = Analyze(EntropyCandidate(ContainerPath));

        var entry = Assert.Single(footprint.Snapshot());
        Assert.Contains("No VeraCrypt or TrueCrypt volume history was available", entry.Detail);
        Assert.Contains("not that it was checked and found unrelated", entry.Detail);
    }

    [Fact]
    public void Matching_is_not_case_sensitive_about_the_recorded_path()
    {
        var (findings, _) = Analyze(EntropyCandidate(ContainerPath), History(ContainerPath.ToUpperInvariant()));
        Assert.Equal(Severity.High, Assert.Single(findings).Severity);
    }

    [Fact]
    public void Existing_fde_severities_are_unchanged_by_the_new_branch()
    {
        var fde = new Fact("crossplatform.encryption", "FDE Volume State", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["fde_active"] = "true", ["volume"] = "/dev/disk1" });

        var (findings, _) = Analyze(fde);
        Assert.Equal(Severity.CriticalFde, Assert.Single(findings).Severity);
    }
}
