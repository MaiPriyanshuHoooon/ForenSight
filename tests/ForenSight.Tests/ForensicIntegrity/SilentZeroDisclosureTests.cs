using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// FINDING-SILENT-ZERO. A collector that fails is disclosed, and one the operator skips is disclosed,
/// but a collector that ran clean and produced NOTHING used to say nothing at all. That is the single
/// outcome an investigator cannot tell apart from a broken module — and this codebase's own
/// degrade-to-empty-never-throw rule guarantees a broken module lands exactly there. Found when a
/// Spotlight sub-artifact went 38,127 records -> 1 between two sweeps with no remark anywhere in the
/// output; the only thing that caught it was a person remembering the old number, which is not a control.
/// </summary>
public sealed class SilentZeroDisclosureTests
{
    private sealed class YieldingCollector : ICollectorModule
    {
        private readonly IReadOnlyList<Fact> _facts;
        public YieldingCollector(IReadOnlyList<Fact> facts) => _facts = facts;
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "Zero Test Collector";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext c, CancellationToken ct) =>
            Task.FromResult(_facts);
    }

    private static async Task<IReadOnlyList<FootprintEntry>> RunAsync(IReadOnlyList<Fact> collected)
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);
        var footprint = new FootprintLog();

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { new YieldingCollector(collected) },
            Array.Empty<IAnalyzerModule>(),
            target, Path.Combine(scratch.Path, "out"), labMode: false,
            new ProgressBroadcaster(), footprint, CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, caseNumber: "2026-CF-0001");
        return result.FootprintEntries;
    }

    private static bool HasZeroDisclosure(IReadOnlyList<FootprintEntry> entries) =>
        entries.Any(e => e.Detail.Contains("finished with no artifacts", StringComparison.Ordinal));

    [Fact]
    public async Task A_collector_that_returns_nothing_says_so_in_the_footprint()
    {
        Assert.True(HasZeroDisclosure(await RunAsync(Array.Empty<Fact>())),
            "a module that ran clean and collected nothing must disclose it — silence is what a broken collector looks like");
    }

    /// <summary>The other half: the disclosure must not fire on a working module, or it becomes noise
    /// an operator learns to skip past, which is the same as not having it.</summary>
    [Fact]
    public async Task A_collector_that_returns_facts_does_not_get_the_disclosure()
    {
        var fact = new Fact("crossplatform.osmetrics", "Files", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = "/home/x/notes.txt" });

        Assert.False(HasZeroDisclosure(await RunAsync(new[] { fact })));
    }
}
