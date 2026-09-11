using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Two measured evidence-integrity defects from a real elevated macOS Lab scan
/// (lab_testCase5), both of which made the exhibit describe LESS evidence than the scan collected:
///
///   1. `crossplatform.contentextraction` published 4,586 facts live (Gateway #17) and then failed
///      with an internal OperationCanceledException. ScanRunner logged the failure and gave the
///      module no <see cref="ModuleRun"/> credit, so the report — which builds its module list from
///      <see cref="ScanMetadata.ModulesRun"/> — dropped the module and all 4,586 facts of real user
///      document text while they sat in facts.json.
///   2. The dashboard said "51,270 facts collected" on a scan that collected 345,803, because
///      <see cref="SubArtifactStat"/> counts were computed from the POST-<see cref="ReportBudget"/>
///      list. `CompleteCount` is the pre-budget figure and must be present on every stat.
///
/// Silently omitting collected evidence from an exhibit is the most serious class of bug here, so
/// both are locked down: the credit AND its incompleteness disclosure, and the honest count.
/// </summary>
public sealed class PartialCollectorCreditTests
{
    [Fact]
    public async Task A_collector_that_published_facts_before_failing_is_credited_as_INCOMPLETE_and_keeps_its_facts()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        var partial = new PublishThenThrowCollectorModule();
        var footprint = new FootprintLog();

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { partial }, Array.Empty<IAnalyzerModule>(),
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), footprint,
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);

        // Credited — an uncredited module is an invisible one, and its evidence is already collected.
        var credit = Assert.Single(result.Metadata.ModulesRun, m => m.Id == partial.Id);
        Assert.NotNull(credit.IncompleteReason);
        Assert.Contains("InvalidOperationException", credit.IncompleteReason);

        // Every published fact survives, in the store AND in the exhibit's module island.
        Assert.Equal(PublishThenThrowCollectorModule.PublishedCount,
            result.Facts.Count(f => f.ModuleId == partial.Id));
        var island = ReportIsland.Json(await File.ReadAllTextAsync(result.ReportPath));
        Assert.Contains(partial.Id, island);
        Assert.Contains("Partially Collected", island);

        // Disclosed, never silent: the footprint states the failure and that the module is partial.
        Assert.Contains(footprint.Snapshot(), e =>
            e.ModuleId == partial.Id && e.Detail.Contains("failed and was skipped") && e.Detail.Contains("INCOMPLETE"));
    }

    [Fact]
    public async Task A_collector_that_failed_having_published_nothing_is_not_credited_at_all()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        var barren = new ThrowsWithoutPublishingCollectorModule();

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { barren }, Array.Empty<IAnalyzerModule>(),
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);

        Assert.DoesNotContain(result.Metadata.ModulesRun, m => m.Id == barren.Id);
        Assert.Empty(result.Facts);
    }

    [Fact]
    public async Task Every_stat_carries_a_CompleteCount_that_is_the_pre_budget_total_not_the_trimmed_one()
    {
        // Two sub-artifacts, one of which the budget will trim; a cap of 2 stands in for the real
        // 5,000 so the fixture stays small.
        var facts = new List<Fact>();
        for (var i = 0; i < 7; i++)
            facts.Add(new("m.one", "Trimmed", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["i"] = i.ToString() }));
        facts.Add(new("m.one", "Untrimmed", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["i"] = "x" }));

        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 2);
        Assert.True(carried.Count < facts.Count, "fixture must actually be trimmed");

        using var dir = new TempDirectory();
        await ReportGenerator.WriteAsync(dir.Path, new ReportPayload(
            SampleMetadata(), carried, new List<FootprintEntry>(), truncations), CancellationToken.None);

        using var shell = JsonDocument.Parse(
            ReportIsland.ShellJson(await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"))));
        var stats = shell.RootElement.GetProperty("ScanMetadata").GetProperty("SubArtifactStats");

        var completeTotal = 0;
        foreach (var stat in stats.EnumerateArray())
        {
            var count = stat.GetProperty("Count").GetInt32();
            var complete = stat.GetProperty("CompleteCount").GetInt32();
            Assert.True(complete >= count,
                $"CompleteCount {complete} < Count {count} for '{stat.GetProperty("SubArtifact").GetString()}'.");
            completeTotal += complete;
        }

        // The honest headline: the stats add up to what the scan COLLECTED (facts.json's count),
        // never to what survived the exhibit's volume budget.
        Assert.Equal(facts.Count, completeTotal);
        Assert.Equal(7, stats.EnumerateArray()
            .Single(s => s.GetProperty("SubArtifact").GetString() == "Trimmed").GetProperty("CompleteCount").GetInt32());
    }

    private static ScanMetadata SampleMetadata() => new(
        "1.0.0", "2026-CF-0042", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, HostOs.MacOS,
        "Standard (unprivileged)", new List<ModuleRun> { new("m.one", "Module One") },
        "/tmp/target", null, 0, 0, new List<ScanSetting>());

    /// <summary>Publishes facts live (Gateway #17) and THEN throws — the shape of the real
    /// content-extraction failure: evidence already in the store when the collector died.</summary>
    private sealed class PublishThenThrowCollectorModule : ICollectorModule
    {
        public const int PublishedCount = 3;

        public string Id => "test.partialcollector";
        public string DisplayName => "Partially Collected (test fixture — publishes, then fails)";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            context.PublishFacts(Enumerable.Range(0, PublishedCount)
                .Select(i => new Fact(Id, "Document Text", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["file_path"] = $"/tmp/doc{i}.txt" }))
                .ToList());
            throw new InvalidOperationException("simulated mid-collection failure after publishing");
        }
    }

    /// <summary>Fails before publishing anything — today's behaviour is preserved: no credit.</summary>
    private sealed class ThrowsWithoutPublishingCollectorModule : ICollectorModule
    {
        public string Id => "test.barrencollector";
        public string DisplayName => "Barren Collector (test fixture — fails before publishing)";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("simulated failure before any fact was published");
    }
}
