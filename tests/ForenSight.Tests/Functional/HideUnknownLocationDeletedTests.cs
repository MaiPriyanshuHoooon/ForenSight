using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>--hide-unknown-deleted: an operator-chosen switch, OFF by default, that drops deleted-file
/// records no tier could resolve an original folder for. Independent of --deleted-scope, which drops a
/// KNOWN location lying outside the chosen folders instead — see DeletedScopeTests.</summary>
public sealed class HideUnknownLocationDeletedTests
{
    private static Fact With(string field, string? value) =>
        new("crossplatform.deletedfiles", "t", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { [field] = value });

    [Fact]
    public void A_fact_with_no_recorded_location_field_has_none() =>
        Assert.False(DeletedFileRecoveryModule.HasRecordedLocation(With("original_path", null)));

    [Theory]
    [InlineData("original_path")]
    [InlineData("macos_original_path")]
    [InlineData("full_path")]
    [InlineData("path")]
    public void A_fact_with_any_tier_s_location_field_has_one(string field) =>
        Assert.True(DeletedFileRecoveryModule.HasRecordedLocation(With(field, "/Users/alice/Desktop/plan.docx")));

    private static CollectionContext ContextFor(TempDirectory target, TempDirectory output, bool hide) => new()
    {
        TargetPath = target.Path,
        OutputDirectory = output.Path,
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = OperatingSystem.IsWindows() ? HostOs.Windows : OperatingSystem.IsMacOS() ? HostOs.MacOS : HostOs.Linux,
        HideUnknownLocationDeleted = hide,
    };

    [Fact]
    public async Task Off_by_default_discloses_nothing_about_the_flag()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var ctx = ContextFor(target, output, hide: false);

        await new DeletedFileRecoveryModule().CollectAsync(ctx, CancellationToken.None);

        Assert.DoesNotContain(ctx.Footprint.Snapshot(), e => e.Detail.Contains("--hide-unknown-deleted"));
    }

    [Fact]
    public async Task On_discloses_the_hidden_count_and_keeps_only_known_locations()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var ctx = ContextFor(target, output, hide: true);

        var facts = await new DeletedFileRecoveryModule().CollectAsync(ctx, CancellationToken.None);

        Assert.Contains(ctx.Footprint.Snapshot(), e =>
            e.Detail.Contains("deleted record(s) whose original folder could not be resolved were hidden") &&
            e.Detail.Contains("--hide-unknown-deleted") &&
            e.Detail.Contains("per recovery tier: Trash/Recycle Bin ")); // counts are disclosed per tier
        // Every surviving row is one HasRecordedLocation would keep — a row with none would have
        // been counted into the disclosure above and excluded here.
        // Coverage rows (blocked folder, recoverability) are never filtered.
        Assert.All(facts.Where(f => !DeletedFileRecoveryModule.IsCoverageRow(f)), f => Assert.True(DeletedFileRecoveryModule.HasRecordedLocation(f)));
    }
}
