using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// D-DELETED-DISCLOSURE items 1 and 3 (docs/ANALYSIS-WINDOWS-NOISE-R2.md §1.2): the footprint used to
/// report ONE combined "hiddenSystem" count for both verdict=Hide and verdict=Drop-but-addressable,
/// and an unlocated record with verdict=Drop was silently discarded with no trace in either output —
/// the exact shape §2a warns about disappearing without disclosure.
/// </summary>
public sealed class DeletedDisclosureSplitTests
{
    private static CollectionContext NewContext(FootprintLog footprint) => new()
    {
        TargetPath = "C:\\",
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = footprint,
        HostOs = HostOs.Windows,
    };

    private static Fact UnlocatedDropCandidate(string fileName, long parentRecord) => new(
        "crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["file_name"] = fileName,
            ["parent_record"] = parentRecord.ToString(),
            ["si_mft_changed_utc"] = "2026-09-13T14:00:00Z",
        });

    private static (List<Fact> Facts, Dictionary<long, (string, long?, ushort, ushort)> Dirs,
        NtfsCollectionScope Scope, ServicingArtifactFilter.Tally Tally) Rig(params Fact[] facts) =>
        (new List<Fact>(facts), new Dictionary<long, (string, long?, ushort, ushort)>(),
            NtfsCollectionScope.For(NewContext(new FootprintLog()), null), new ServicingArtifactFilter.Tally());

    [Fact]
    public void Two_unlocated_drops_sharing_a_parent_and_extension_become_one_summary_row()
    {
        var footprint = new FootprintLog();
        var (facts, dirs, scope, tally) = Rig(
            UnlocatedDropCandidate("cache1.dat", 999),
            UnlocatedDropCandidate("cache2.dat", 999));

        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0,
            dirs, scope, tally, filterServicing: false, userDeletionsOnly: true);

        var summary = Assert.Single(facts, f => f.Fields.GetValueOrDefault("summary_type") == "unlocated_deletion_dropped");
        Assert.Equal("2", summary.Fields["dropped_record_count"]);
        Assert.Equal("999", summary.Fields["parent_record"]);
        Assert.Equal(".dat", summary.Fields["extension_class"]);
        Assert.Contains("cache1.dat", summary.Fields["file_names"]);
        Assert.Contains("cache2.dat", summary.Fields["file_names"]);
    }

    [Fact]
    public void Different_extension_classes_under_the_same_parent_stay_separate_rows()
    {
        var footprint = new FootprintLog();
        var (facts, dirs, scope, tally) = Rig(
            UnlocatedDropCandidate("a.dat", 999),
            UnlocatedDropCandidate("b.tmp", 999));

        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0,
            dirs, scope, tally, filterServicing: false, userDeletionsOnly: true);

        var summaries = facts.FindAll(f => f.Fields.GetValueOrDefault("summary_type") == "unlocated_deletion_dropped");
        Assert.Equal(2, summaries.Count);
        Assert.Contains(summaries, s => s.Fields["extension_class"] == ".dat");
        Assert.Contains(summaries, s => s.Fields["extension_class"] == ".tmp");
    }

    [Fact]
    public void No_row_is_silently_gone_the_footprint_discloses_the_unlocated_summary()
    {
        var footprint = new FootprintLog();
        var (facts, dirs, scope, tally) = Rig(UnlocatedDropCandidate("a.dat", 999));

        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0,
            dirs, scope, tally, filterServicing: false, userDeletionsOnly: true);

        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("summary row", StringComparison.Ordinal));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("extension class", StringComparison.Ordinal)
            && e.Detail.Contains(".dat=1", StringComparison.Ordinal));
    }

    [Fact]
    public void Hide_and_drop_but_addressable_are_disclosed_as_separate_counts()
    {
        var footprint = new FootprintLog();
        var hideRecord = new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["file_name"] = "orphan.exe", ["parent_record"] = "111" }); // unlocated .exe -> Hide

        var addressableRecord = new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = "update.tmp",
                ["parent_record"] = "40",
                ["resident_content_base64"] = "AAAA",
            });
        var dirs = new Dictionary<long, (string, long?, ushort, ushort)> { [40] = ("Windows", 5, 1, 1) };

        var facts = new List<Fact> { hideRecord, addressableRecord };
        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0,
            dirs, NtfsCollectionScope.For(NewContext(new FootprintLog()), null), new ServicingArtifactFilter.Tally(),
            filterServicing: false, userDeletionsOnly: true);

        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("1 verdict=Hide", StringComparison.Ordinal) &&
            e.Detail.Contains("1 verdict=Drop-but-addressable", StringComparison.Ordinal));
    }
}
