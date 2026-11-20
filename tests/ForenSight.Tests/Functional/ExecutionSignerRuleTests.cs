using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// R3-2 (docs/ANALYSIS-WINDOWS-NOISE-R3.md §2). The rule needs BOTH a Trusted signature and a vendor
/// payload root; either signal on its own keeps the row. The survival cases below are the important
/// ones — CLAUDE.md §1 wants these artifacts filtered to non-standard/user binaries, and every way of
/// being non-standard has to come through.
/// </summary>
public sealed class ExecutionSignerRuleTests
{
    private static CollectionContext NewContext() => new()
    {
        TargetPath = @"C:\",
        OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-" + Guid.NewGuid().ToString("N")),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOs.Windows,
    };

    private static Fact Row(string? path, string? signature) =>
        new("windows.artifacts", "Amcache", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = path, ["signature_status"] = signature });

    private static bool Stamped(Fact f) => f.Fields.GetValueOrDefault(NoiseClassifier.NoiseClassField) is not null;

    [Theory]
    [InlineData(@"C:\Program Files\Vendor\App\app.exe")]
    [InlineData(@"C:\Program Files (x86)\Microsoft\Edge\msedge.exe")]
    [InlineData(@"C:\ProgramData\Vendor\helper.exe")]
    public void A_vendor_signed_binary_in_a_vendor_root_is_stamped(string path)
    {
        var result = ExecutionSignerRule.Apply(new[] { Row(path, "Trusted") }, NewContext(), "windows.artifacts", "Amcache");
        Assert.True(Stamped(result[0]), path);
    }

    /// <summary>Every way of being non-standard survives, wherever it sits. These are the rows
    /// CLAUDE.md §1 exists to surface, and the reason the rule is an INTERSECTION.</summary>
    [Theory]
    [InlineData(@"C:\Program Files\Vendor\App\app.exe", "Unsigned")]      // unsigned in a vendor root
    [InlineData(@"C:\Program Files\Vendor\App\app.exe", "Untrusted")]     // bad signature in a vendor root
    [InlineData(@"C:\Program Files\Vendor\App\app.exe", "Unreadable")]    // a reason to look, not to hide
    [InlineData(@"C:\Program Files\Vendor\App\app.exe", null)]            // no signer field at all
    [InlineData(@"C:\Users\suspect\Downloads\tool.exe", "Trusted")]       // signed, but in the user's own folder
    [InlineData(@"C:\Windows\Temp\stager.exe", "Trusted")]                // signed, but \Windows is not a vendor payload root
    [InlineData(null, "Trusted")]                                          // packaged app / no path to judge
    public void Anything_short_of_both_signals_survives(string? path, string? signature)
    {
        var result = ExecutionSignerRule.Apply(new[] { Row(path, signature) }, NewContext(), "windows.artifacts", "Amcache");
        Assert.False(Stamped(result[0]), $"{path} / {signature}");
    }

    [Fact]
    public void The_opt_out_keeps_everything_and_says_the_count_is_zero_by_opt_out()
    {
        var context = new CollectionContext
        {
            TargetPath = @"C:\",
            OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-" + Guid.NewGuid().ToString("N")),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
            KeepServicingArtifactsOptIn = true,
        };

        var result = ExecutionSignerRule.Apply(
            new[] { Row(@"C:\Program Files\Vendor\App\app.exe", "Trusted") }, context, "windows.artifacts", "Amcache");

        Assert.False(Stamped(result[0]));
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("the count is 0", StringComparison.Ordinal));
    }

    [Fact]
    public void The_count_is_disclosed_every_run_even_when_nothing_matched()
    {
        var context = NewContext();
        ExecutionSignerRule.Apply(new[] { Row(@"C:\Users\x\a.exe", "Trusted") }, context, "windows.artifacts", "Shimcache");

        Assert.Contains(context.Footprint.Snapshot(),
            e => e.Detail.Contains("Shimcache: 0 record(s) excluded as system activity", StringComparison.Ordinal));
    }
}
