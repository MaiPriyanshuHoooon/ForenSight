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

    private static (List<Fact> Facts, Dictionary<long, (string, long?, ushort, ushort, bool)> Dirs,
        NtfsCollectionScope Scope, ServicingArtifactFilter.Tally Tally) Rig(params Fact[] facts) =>
        (new List<Fact>(facts), new Dictionary<long, (string, long?, ushort, ushort, bool)>(),
            NtfsCollectionScope.For(NewContext(new FootprintLog()), null), new ServicingArtifactFilter.Tally());

    [Fact]
    public void Unlocated_drops_are_not_rows_and_the_footprint_names_and_reconciles_them()
    {
        var footprint = new FootprintLog();
        var (facts, dirs, scope, tally) = Rig(
            UnlocatedDropCandidate("cache1.dat", 999),
            UnlocatedDropCandidate("cache2.dat", 999),
            UnlocatedDropCandidate("b.tmp", 999));

        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0,
            dirs, scope, tally, filterServicing: false, userDeletionsOnly: true);

        Assert.Empty(facts);
        var entry = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("3 unlocated deleted record(s) were dropped", StringComparison.Ordinal));
        Assert.Contains(".dat=2", entry.Detail);
        Assert.Contains(".tmp=1", entry.Detail);
        Assert.Contains("(sums to 3)", entry.Detail);
        Assert.Contains("cache1.dat; cache2.dat", entry.Detail);
        Assert.Contains("3 of 3 listed", entry.Detail);
    }

    [Fact]
    public void Name_listing_is_capped_but_every_record_is_still_counted()
    {
        var footprint = new FootprintLog();
        var (facts, dirs, scope, tally) = Rig(Enumerable.Range(0, 2005).Select(i => UnlocatedDropCandidate($"f{i}.dat", 999)).ToArray());

        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0,
            dirs, scope, tally, filterServicing: false, userDeletionsOnly: true);

        var entry = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("unlocated deleted record(s) were dropped", StringComparison.Ordinal));
        Assert.Contains("2,005 unlocated", entry.Detail);
        Assert.Contains("2,000 of 2,005 listed", entry.Detail);
    }

    [Fact]
    public void Kept_orphans_get_a_placeholder_path_a_status_and_sort_by_lost_parent()
    {
        var kept = new Dictionary<string, string?> { ["file_name"] = "notes.docx", ["parent_record"] = "777", ["size_bytes"] = "10" };
        var kept2 = new Dictionary<string, string?> { ["file_name"] = "a.docx", ["parent_record"] = "123", ["size_bytes"] = "10" };
        var kept3 = new Dictionary<string, string?> { ["file_name"] = "b.docx", ["parent_record"] = "777", ["size_bytes"] = "10" };
        var located = new Dictionary<string, string?> { ["file_name"] = "r.docx", ["parent_record"] = "40", ["size_bytes"] = "10" };
        var facts = new[] { kept, located, kept2, kept3 }.Select(f =>
            new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric, f)).ToList();
        var dirs = new Dictionary<long, (string, long?, ushort, ushort, bool)> { [40] = ("Work", 5, 1, 1, true) };

        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(new FootprintLog()), facts, 0, dirs,
            NtfsCollectionScope.For(NewContext(new FootprintLog()), null), new ServicingArtifactFilter.Tally(),
            filterServicing: false, userDeletionsOnly: true);

        Assert.Equal(new[] { "Work\\r.docx", "Path unknown (parent record 123)\\a.docx",
            "Path unknown (parent record 777)\\notes.docx", "Path unknown (parent record 777)\\b.docx" },
            facts.Select(f => f.Fields["path"]).ToArray());
        Assert.False(MftDeletedCollector.IsOrphanPath(facts[0].Fields["path"]));
        Assert.All(facts.Skip(1), f => Assert.True(MftDeletedCollector.IsOrphanPath(f.Fields["path"])));
        Assert.All(facts, f => Assert.False(f.Fields.ContainsKey("path_status")));
        Assert.False(DeletedFileRecoveryModule.HasRecordedLocation(facts[1]));
    }

    [Theory]
    [InlineData("chart.js.396de8d9.js.LICENSE_4bd2e1.txt", true)]
    [InlineData("main.js.LICENSE.txt", true)]
    [InlineData("LICENSE-skia.txt", true)]
    [InlineData("nanosvg_LICENSE.txt", true)]
    [InlineData("directui_license.txt", true)]
    [InlineData("Third Party Notices.txt", true)]
    [InlineData("ThirdPartyNotices_x.txt", true)]
    [InlineData("LICENCE", true)]
    [InlineData("NOTICE", true)]
    [InlineData("COPYING", true)]
    [InlineData("license.txt", true)]
    [InlineData("my_notes.txt", false)]
    [InlineData("licensing plan.docx", false)]
    public void Licence_notice_names(string name, bool expected) =>
        Assert.Equal(expected, MftDeletedCollector.IsLicenceNotice(name));

    [Fact]
    public void Licence_notices_are_dropped_when_unlocated_or_in_vendor_trees_but_kept_in_user_folders()
    {
        var footprint = new FootprintLog();
        Fact F(string name, long parent) => new("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["file_name"] = name, ["parent_record"] = parent.ToString(), ["size_bytes"] = "5" });
        var dirs = new Dictionary<long, (string, long?, ushort, ushort, bool)>
        {
            [10] = ("Users", 5, 1, 1, true), [11] = ("bob", 10, 1, 1, true), [12] = ("Documents", 11, 1, 1, true), [13] = ("AppData", 11, 1, 1, true),
        };
        var facts = new List<Fact> { F("LICENSE.txt", 999), F("LICENSE.txt", 12), F("LICENSE.txt", 13) };

        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0, dirs,
            NtfsCollectionScope.For(NewContext(new FootprintLog()), null), new ServicingArtifactFilter.Tally(),
            filterServicing: false, userDeletionsOnly: true);

        var only = Assert.Single(facts);
        Assert.Equal("Users\\bob\\Documents\\LICENSE.txt", only.Fields["path"]);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("2 deleted third-party licence", StringComparison.Ordinal)
            && e.Detail.Contains("1 unlocated", StringComparison.Ordinal));
    }

    private static readonly AllocationMap.FreeSpace Map = new(true, "t",
        new (long, long)[] { (4096 * 100, 4096 * 50) }, 4096); // clusters 100..149 free

    private static Dictionary<string, string?> Body(string? clusters, string? sha = null, string size = "8192", string resident = "false") => new()
    {
        ["size_bytes"] = size, ["resident_data"] = resident, ["content_clusters"] = clusters, ["sha256"] = sha, ["is_directory"] = "false",
    };

    [Theory]
    [InlineData("LCN 100 x2", "abc", "8192", "false", "hashed from free clusters (unverified)", false)]
    [InlineData("LCN 100 x2; LCN 400 x1", "abc", "8192", "false", "overwritten — clusters now allocated to another file", true)]
    [InlineData("LCN 149 x2", "abc", "8192", "false", "overwritten — clusters now allocated to another file", true)]
    [InlineData(null, "abc", "50", "true", "resident in the MFT record", false)]
    [InlineData("LCN 100 x2", null, "0", "false", "empty (zero length)", false)]
    [InlineData("LCN 100 x2", null, "8192", "false", "not hashed (clusters could not be read)", false)]
    [InlineData("LCN 100 x2; sparse x4", null, "8192", "false", "not recoverable (sparse)", false)]
    [InlineData("LCN 100 x2", null, "99999999999", "false", "too large to hash (>64 MB)", false)]
    public void Content_state(string? clusters, string? sha, string size, string resident, string expected, bool overwritten)
    {
        Assert.Equal(expected, MftDeletedCollector.ContentState(Body(clusters, sha, size, resident), Map, 4096, out var ow));
        Assert.Equal(overwritten, ow);
    }

    // 4 KiB clusters at LCN 1; body occupies `size` bytes of the given cluster contents.
    private static (string? Sha, bool All, bool Partial) Hash(byte[] disk, long size)
    {
        var rec = new MftDeletedCollector.MftRecord { RealSize = size, DataRuns = new[] { (LengthClusters: (long)disk.Length / 4096 - 1, StartLcn: 1L) } };
        var r = MftDeletedCollector.HashNonResident(new MemoryStream(disk), 4096, rec, out var all, out var partial);
        return (r?.Sha256, all, partial);
    }

    private static byte[] Disk(params byte[] clusterFill)
    {
        var d = new byte[4096 * (clusterFill.Length + 1)];
        for (var i = 0; i < clusterFill.Length; i++) Array.Fill(d, clusterFill[i], 4096 * (i + 1), 4096);
        return d;
    }

    [Fact]
    public void A_body_with_a_whole_zero_cluster_is_partially_zeroed_and_keeps_its_hash()
    {
        var (sha, all, partial) = Hash(Disk(7, 0, 7), 3 * 4096);
        Assert.NotNull(sha);
        Assert.False(all);
        Assert.True(partial);
        var f = Body("LCN 100 x3", sha, "12288");
        f["_body_zeroed"] = "partial";
        Assert.Equal("partially zeroed (TRIM likely)", MftDeletedCollector.ContentState(f, Map, 4096, out _));
    }

    [Fact]
    public void Zeros_only_in_the_final_partial_cluster_are_not_partial_zeroing()
    {
        var (sha, all, partial) = Hash(Disk(7, 7), 4096 + 100);
        Assert.NotNull(sha);
        Assert.False(all);
        Assert.False(partial);
        var disk = Disk(7, 0); // second cluster is zero but only 100 bytes of it belong to the file
        Assert.False(Hash(disk, 4096 + 100).Partial);
        Assert.Equal("hashed from free clusters (unverified)", MftDeletedCollector.ContentState(Body("LCN 100 x2", sha), Map, 4096, out _));
    }

    [Fact]
    public void An_all_zero_body_is_zeroed_not_partial()
    {
        var (_, all, partial) = Hash(Disk(0, 0), 2 * 4096);
        Assert.True(all);
        Assert.False(partial);
    }

    [Fact]
    public void A_zeroed_body_reports_zeroed_state()
    {
        var f = Body("LCN 100 x2");
        f["_body_zeroed"] = "true";
        Assert.Equal("zeroed (TRIM or wiped)", MftDeletedCollector.ContentState(f, Map, 4096, out var ow));
        Assert.False(ow);
    }

    [Fact]
    public void Overwritten_record_loses_its_hash_and_the_footprint_says_so()
    {
        var footprint = new FootprintLog();
        var f = new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = "x.docx", ["parent_record"] = "999", ["size_bytes"] = "8192", ["resident_data"] = "false",
                ["content_clusters"] = "LCN 400 x2", ["sha256"] = "abc", ["md5"] = "def", ["hashed_bytes"] = "8192", ["hash_source"] = "read back",
            });
        var facts = new List<Fact> { f };

        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0,
            new Dictionary<long, (string, long?, ushort, ushort, bool)>(), NtfsCollectionScope.For(NewContext(new FootprintLog()), null),
            new ServicingArtifactFilter.Tally(), filterServicing: false, userDeletionsOnly: true, Map, 4096);

        var row = Assert.Single(facts).Fields;
        Assert.StartsWith("overwritten", row["content_state"]);
        Assert.False(row.ContainsKey("sha256") || row.ContainsKey("md5") || row.ContainsKey("hashed_bytes"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("1 content hash(es) were removed", StringComparison.Ordinal));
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
        var dirs = new Dictionary<long, (string, long?, ushort, ushort, bool)> { [40] = ("Windows", 5, 1, 1, true) };

        var facts = new List<Fact> { hideRecord, addressableRecord };
        MftDeletedCollector.ResolvePaths("crossplatform.deletedfiles", NewContext(footprint), facts, 0,
            dirs, NtfsCollectionScope.For(NewContext(new FootprintLog()), null), new ServicingArtifactFilter.Tally(),
            filterServicing: false, userDeletionsOnly: true);

        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("1 unallocated executable", StringComparison.Ordinal) &&
            e.Detail.Contains("1 operating-system record(s) whose content is still recoverable", StringComparison.Ordinal));
    }
}
