using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Operator-requested "Skip module" (the live scan screen's Skip button): <see cref="ScanRunner"/>
/// must abandon ONLY the module currently running — keep the facts it already published, credit it in
/// <see cref="ModuleRun"/> with an <c>IncompleteReason</c> saying the operator skipped it, disclose it
/// in the footprint log, and continue on to run the rest of the modules. None of that is the existing
/// scan-wide Cancel path (which rethrows via <see cref="OperationCanceledException"/> and aborts
/// everything) — this asserts a skip is contained exactly like a collector failure is, never treated
/// as a cancellation of the run, and that a stale skip click (nothing running) is simply a no-op.
/// </summary>
public sealed class ScanRunnerModuleSkipTests
{
    /// <summary>Publishes one fact live, signals the test that it has started, then waits on the
    /// token ScanRunner links for THIS module — exactly the cooperative check a real collector makes.
    /// If skip never reaches it, the 30s wait elapses and it throws in a way that makes clear the test
    /// broke, not the feature: no other path in this test lets that exception surface.</summary>
    private sealed class SkippableCollector : ICollectorModule
    {
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "Skippable Module";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public readonly ManualResetEventSlim Published = new();

        public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            var fact = new Fact(Id, "Streamed Sub-Artifact", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["n"] = "0" });
            context.PublishFacts(new[] { fact });
            Published.Set();

            await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
            throw new InvalidOperationException("Skip never reached the collector within 30s — the test is broken, not the feature under test.");
        }
    }

    /// <summary>Runs immediately after the skipped module — proves the scan CONTINUED rather than
    /// stopping, which is the whole point of Skip over Cancel.</summary>
    private sealed class FastFollowingCollector : ICollectorModule
    {
        public string Id => "crossplatform.contentextraction";
        public string DisplayName => "Fast Following Module";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new[]
            {
                new Fact(Id, "Ran After Skip", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["n"] = "1" }),
            });
    }

    [Fact]
    public async Task Skipping_the_running_module_keeps_its_facts_credits_it_incomplete_and_continues_the_scan()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var skippable = new SkippableCollector();
        var fastFollowing = new FastFollowingCollector();
        var skipControl = new ModuleSkipControl();
        var footprint = new FootprintLog();

        var runTask = ScanRunner.RunAsync(
            new ICollectorModule[] { skippable, fastFollowing }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), footprint, CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, skipControl: skipControl);

        Assert.True(skippable.Published.Wait(TimeSpan.FromSeconds(15)), "the skippable module never ran");

        Assert.True(skipControl.RequestSkip(skippable.Id), "RequestSkip() found nothing running to skip");

        var result = await runTask; // must NOT throw — a skip is contained, never a scan-wide cancel

        var skippedRun = Assert.Single(result.Metadata.ModulesRun, m => m.Id == skippable.Id);
        Assert.NotNull(skippedRun.IncompleteReason);
        Assert.Contains("skip", skippedRun.IncompleteReason, StringComparison.OrdinalIgnoreCase);

        // The scan continued: the module after the skipped one ran to completion and is credited
        // with NO IncompleteReason.
        var followingRun = Assert.Single(result.Metadata.ModulesRun, m => m.Id == fastFollowing.Id);
        Assert.Null(followingRun.IncompleteReason);

        // Facts published before the skip are kept — partial evidence is still evidence.
        Assert.Contains(result.Facts, f => f.ModuleId == skippable.Id && f.SubArtifact == "Streamed Sub-Artifact");
        Assert.Contains(result.Facts, f => f.ModuleId == fastFollowing.Id && f.SubArtifact == "Ran After Skip");

        // Disclosed in the footprint log — which module, and that it was the operator's action.
        Assert.Contains(result.FootprintEntries, e =>
            e.ModuleId == skippable.Id &&
            e.Detail.Contains("SKIPPED", StringComparison.Ordinal) &&
            e.Detail.Contains(skippable.DisplayName, StringComparison.Ordinal));

        // A completed run, not a cancelled one — report.html/facts.json were written.
        Assert.True(File.Exists(Path.Combine(output, "report.html")));
        Assert.True(File.Exists(Path.Combine(output, "facts.json")));
    }

    [Fact]
    public async Task Requesting_skip_with_nothing_running_is_a_no_op()
    {
        var skipControl = new ModuleSkipControl();
        Assert.False(skipControl.RequestSkip("crossplatform.osmetrics"));
    }
}
