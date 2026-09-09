using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Live telemetry: a collector that runs for half an hour must not leave the fact count, the counters
/// and the status line frozen for half an hour. On a real elevated macOS scan File Types sat on one
/// phase string with a fact total that had not moved since the previous module, which is
/// indistinguishable from a hung scan — the one thing an operator standing over a seized machine
/// needs to be able to rule out.
/// </summary>
public sealed class LiveProgressTests
{
    /// <summary>A collector that publishes some facts mid-run, then returns EVERYTHING it produced —
    /// the shape SubArtifactRunner and FileCategoryEngine both use.</summary>
    private sealed class PublishingCollector : ICollectorModule
    {
        public string Id => "test.publisher";
        public string DisplayName => "Publisher";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public long FactsInStoreMidRun { get; private set; } = -1;
        public required Func<long> CountStore { get; init; }

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            var all = new List<Fact>();
            for (var i = 0; i < 3; i++)
            {
                var fact = new Fact(Id, "Batch", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["n"] = i.ToString() });
                all.Add(fact);
                context.PublishFacts(new[] { fact });
                context.Progress.SetActivity($"batch {i}");
            }
            FactsInStoreMidRun = CountStore();
            return Task.FromResult<IReadOnlyList<Fact>>(all);
        }
    }

    [Fact]
    public async Task Published_facts_reach_the_store_during_the_collector_and_are_never_stored_twice()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        using var store = new EphemeralFactStore();

        var collector = new PublishingCollector { CountStore = () => store.All().Count };

        var result = await ScanRunner.RunAsync(
            new[] { collector }, Array.Empty<IAnalyzerModule>(),
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, sidecar.Path, licenseGate: UnenforcedLicenseGate.Instance, store: store);

        // Visible BEFORE CollectAsync returned — that is the whole point.
        Assert.Equal(3, collector.FactsInStoreMidRun);
        // And exactly once, even though the collector also returned every one of them.
        Assert.Equal(3, store.All().Count(f => f.ModuleId == "test.publisher"));
        Assert.Contains(result.Metadata.ModulesRun, m => m.Id == "test.publisher");
    }

    /// <summary>Phase names the MODULE and belongs to ScanRunner; activity names what that module is
    /// doing and belongs to the collector. They used to be one field, so three different collectors
    /// all overwrote the phase with "Artifact Carving" and the header told an operator watching File
    /// Types hash a home directory that the scan was carving.</summary>
    [Fact]
    public void A_collectors_activity_never_overwrites_the_runners_phase()
    {
        var progress = new ProgressBroadcaster();

        progress.SetPhase("Collecting: File Types");
        progress.SetActivity("/Users/suspect/Pictures (2 of 40)");

        Assert.Equal("Collecting: File Types", progress.Snapshot.Phase);
        Assert.Equal("/Users/suspect/Pictures (2 of 40)", progress.Snapshot.Activity);

        // A new module starts with a clean activity line — the old one described the module that ended.
        progress.SetPhase("Collecting: Deleted Files");
        Assert.Equal("", progress.Snapshot.Activity);
    }
}
