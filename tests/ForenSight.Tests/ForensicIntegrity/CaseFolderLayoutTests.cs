using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// The case number NAMES the folder a scan writes into. Before this, the case number existed only
/// as a line inside report.html: two cases scanned into one --output produced two files both called
/// report.html at the same path, so the second silently destroyed the first and neither folder said
/// which case it held. These pin the layout that fixes it, and the refusal to overwrite that comes
/// with it.
/// </summary>
public sealed class CaseFolderLayoutTests
{
    private sealed class OneFactCollector : ICollectorModule
    {
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "Case Folder";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken ct)
            => Task.FromResult<IReadOnlyList<Fact>>(new[]
            {
                new Fact(Id, "Sub A", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["k"] = "1" }),
            });
    }

    private static Task<ScanRunResult> RunAsync(string outputRoot, string target, string? caseNumber) =>
        ScanRunner.RunAsync(
            new ICollectorModule[] { new OneFactCollector() }, Array.Empty<IAnalyzerModule>(),
            target, outputRoot, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance, caseNumber: caseNumber);

    [Fact]
    public async Task Every_artifact_lands_in_a_folder_named_for_the_case_number()
    {
        using var scratch = new TempDirectory();
        var outputRoot = Path.Combine(scratch.Path, "reports");
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);

        var result = await RunAsync(outputRoot, target, "2026-CF-0042");

        var caseFolder = Path.Combine(outputRoot, "2026-CF-0042");
        Assert.Equal(caseFolder, Path.GetDirectoryName(result.ReportPath));
        Assert.Equal(caseFolder, Path.GetDirectoryName(result.FactsPath));
        Assert.Equal(caseFolder, Path.GetDirectoryName(result.FootprintPath));
        Assert.True(File.Exists(Path.Combine(caseFolder, "report.html")));
        Assert.True(File.Exists(Path.Combine(caseFolder, "facts.json")));
        Assert.True(File.Exists(Path.Combine(caseFolder, "footprint.json")));

        // The chosen --output holds the case folder and nothing else — no stray report.html at the
        // root, which is what an operator would otherwise mistake for the case's own exhibit.
        Assert.Equal(new[] { caseFolder }, Directory.GetFileSystemEntries(outputRoot));
    }

    [Fact]
    public async Task Two_cases_scanned_into_one_output_folder_do_not_collide()
    {
        using var scratch = new TempDirectory();
        var outputRoot = Path.Combine(scratch.Path, "reports");
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);

        var first = await RunAsync(outputRoot, target, "2026-CF-0001");
        var second = await RunAsync(outputRoot, target, "2026-CF-0002");

        Assert.NotEqual(first.ReportPath, second.ReportPath);
        Assert.True(File.Exists(first.ReportPath), "the first case's report was destroyed by the second scan.");
        Assert.True(File.Exists(second.ReportPath));
    }

    /// <summary>Re-running the SAME case must not destroy the completed exhibit already exported for
    /// it — the run is nested under a UTC run-stamp instead, and the nesting is disclosed.</summary>
    [Fact]
    public async Task Re_scanning_a_case_never_overwrites_the_previous_report()
    {
        using var scratch = new TempDirectory();
        var outputRoot = Path.Combine(scratch.Path, "reports");
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);

        var first = await RunAsync(outputRoot, target, "2026-CF-0042");
        var firstBytes = await File.ReadAllBytesAsync(first.FactsPath);

        var second = await RunAsync(outputRoot, target, "2026-CF-0042");

        Assert.True(File.Exists(first.ReportPath), "the earlier run's exhibit was overwritten.");
        Assert.Equal(firstBytes, await File.ReadAllBytesAsync(first.FactsPath));

        var caseFolder = Path.Combine(outputRoot, "2026-CF-0042");
        Assert.Equal(caseFolder, Path.GetDirectoryName(Path.GetDirectoryName(second.ReportPath)));
        Assert.StartsWith("run-", Path.GetFileName(Path.GetDirectoryName(second.ReportPath)));

        Assert.Contains(second.FootprintEntries, e => e.Detail.Contains("already held a scan's output"));
    }

    /// <summary>A case number that is only dots carries no illegal CHARACTER, yet as a path segment
    /// it would have resolved the case folder to --output itself or to its parent — a write outside
    /// the one directory the tool is permitted to touch.</summary>
    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("2026-CF-0042.")]
    [InlineData("CON")]
    public async Task A_case_number_that_is_not_a_safe_path_segment_is_refused(string caseNumber)
    {
        Assert.False(CaseNumber.IsValid(caseNumber));

        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);

        await Assert.ThrowsAsync<ArgumentException>(
            () => RunAsync(Path.Combine(scratch.Path, "reports"), target, caseNumber));
    }
}
