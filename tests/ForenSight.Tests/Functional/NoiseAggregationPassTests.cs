using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Steps 4, 6 and 7 of docs/PLAN-SYSTEM-NOISE-FILTERING.md: $UsnJrnl folder-churn collapse, live
/// process lineage, and execution frequency stacking. Every one of the three is an AGGREGATION or an
/// ANNOTATION — the assertions that matter here are the ones proving nothing was dropped.
/// </summary>
public sealed class NoiseAggregationPassTests
{
    // ---- step 4: folder-churn burst collapse ----

    private static UsnJrnlCollector.UsnOperation Op(
        long usn, string name, string? path, DateTime when, UsnJrnlCollector.UsnReason reason) =>
        new(usn, usn, (ulong)usn, name, path, when.ToFileTimeUtc(), when.ToFileTimeUtc(), (uint)reason, 0, 1);

    private static IReadOnlyList<UsnJrnlCollector.UsnOperation> Burst(
        UsnJrnlCollector.UsnReason reason, int count, string dir = @"Windows\Prefetch")
    {
        var at = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        return Enumerable.Range(0, count)
            .Select(i => Op(100 + i, $"f{i}.pf", $@"{dir}\f{i}.pf", at, reason))
            .ToList();
    }

    [Fact]
    public void A_write_burst_in_one_folder_becomes_one_row_that_still_names_every_file()
    {
        var ops = Burst(UsnJrnlCollector.UsnReason.FileCreate, UsnJrnlCollector.BurstMinFiles);
        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(ops);

        Assert.Empty(kept);
        var burst = Assert.Single(bursts);
        Assert.Equal(UsnJrnlCollector.BurstMinFiles, burst.Members.Count);
        // 100% of the evidentiary record survives the merge (CLAUDE.md §2c).
        Assert.Equal(ops.Select(o => o.FileName), burst.Members.Select(m => m.FileName));
    }

    [Fact]
    public void A_deletion_burst_is_never_collapsed()
    {
        // The plan's hard caveat: a mass deletion is rm -rf, which is the act this module exists for.
        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(
            Burst(UsnJrnlCollector.UsnReason.FileDelete, UsnJrnlCollector.BurstMinFiles * 2));
        Assert.Empty(bursts);
        Assert.Equal(UsnJrnlCollector.BurstMinFiles * 2, kept.Count);
    }

    [Fact]
    public void A_rename_burst_is_never_collapsed()
    {
        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(
            Burst(UsnJrnlCollector.UsnReason.RenameNewName, UsnJrnlCollector.BurstMinFiles));
        Assert.Empty(bursts);
        Assert.Equal(UsnJrnlCollector.BurstMinFiles, kept.Count);
    }

    [Fact]
    public void Unlocated_records_are_never_grouped_into_a_burst()
    {
        // A record whose parent chain could not be rebuilt cannot be attributed to a folder — grouping
        // them would invent a burst that never happened.
        var at = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        var ops = Enumerable.Range(0, 50)
            .Select(i => Op(100 + i, $"f{i}.dat", null, at, UsnJrnlCollector.UsnReason.DataOverwrite))
            .ToList();
        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(ops);
        Assert.Empty(bursts);
        Assert.Equal(50, kept.Count);
    }

    [Fact]
    public void Below_the_threshold_and_across_folders_nothing_is_collapsed()
    {
        var few = Burst(UsnJrnlCollector.UsnReason.FileCreate, UsnJrnlCollector.BurstMinFiles - 1);
        Assert.Empty(UsnJrnlCollector.CollapseBursts(few).Bursts);

        var at = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        var spread = Enumerable.Range(0, 40)
            .Select(i => Op(200 + i, "f.dat", $@"Users\suspect\dir{i}\f.dat", at, UsnJrnlCollector.UsnReason.FileCreate))
            .ToList();
        Assert.Empty(UsnJrnlCollector.CollapseBursts(spread).Bursts);
    }

    [Fact]
    public void A_burst_and_the_quiet_rows_around_it_both_survive()
    {
        var at = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        var ops = new List<UsnJrnlCollector.UsnOperation>
        {
            Op(1, "ledger.xlsx", @"Users\suspect\Documents\ledger.xlsx", at, UsnJrnlCollector.UsnReason.DataOverwrite),
        };
        ops.AddRange(Burst(UsnJrnlCollector.UsnReason.FileCreate, UsnJrnlCollector.BurstMinFiles));
        ops.Add(Op(999, "notes.txt", @"Users\suspect\Desktop\notes.txt",
            at.AddHours(3), UsnJrnlCollector.UsnReason.DataExtend));

        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(ops);
        Assert.Single(bursts);
        Assert.Equal(new[] { "ledger.xlsx", "notes.txt" }, kept.Select(k => k.FileName));
    }

    // ---- D-BURST-COUNT: one file rewritten many times is one file, not one row per rewrite ----

    [Fact]
    public void A_file_rewritten_far_more_than_the_threshold_is_reported_as_one_file_with_its_own_operation_count()
    {
        var at = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        // Same file (fixed FileReferenceNumber), rewritten 25 times — the setupapi.dev.log shape.
        var ops = Enumerable.Range(0, 25)
            .Select(i => new UsnJrnlCollector.UsnOperation(
                100 + i, 100 + i, 999UL, "setupapi.dev.log", @"Windows\INF\setupapi.dev.log",
                at.ToFileTimeUtc(), at.ToFileTimeUtc(), (uint)UsnJrnlCollector.UsnReason.DataOverwrite, 0, 1))
            .ToList();

        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(ops);
        Assert.Empty(kept);
        var burst = Assert.Single(bursts);
        var fact = UsnJrnlCollector.BurstToFact("windows.artifacts", burst);

        Assert.Equal("25", fact.Fields["operations"]);
        Assert.Equal("1", fact.Fields["files_changed"]); // NOT 25 — one file, twenty-five rewrites
        Assert.Equal("setupapi.dev.log ×25", fact.Fields["file_names"]);
        Assert.Equal("25 operations on 1 file", fact.Fields["file_name"]);
    }

    [Fact]
    public void A_slow_drip_that_a_fixed_five_second_bucket_would_have_missed_is_one_gap_based_run()
    {
        // 25 distinct files, one per second, spanning 24 seconds. A fixed "seconds / 5" bucket
        // splits this into five buckets of five files each — every one below BurstMinFiles (20),
        // so the OLD bucketing found no burst at all. A gap-run (each op <=5s after the previous)
        // keeps the whole drip together as one continuous act.
        var start = new DateTime(2026, 9, 1, 14, 39, 0, DateTimeKind.Utc);
        var ops = Enumerable.Range(0, 25)
            .Select(i => new UsnJrnlCollector.UsnOperation(
                200 + i, 200 + i, (ulong)(200 + i), $"f{i}.tmp", $@"Windows\INF\f{i}.tmp",
                start.AddSeconds(i).ToFileTimeUtc(), start.AddSeconds(i).ToFileTimeUtc(),
                (uint)UsnJrnlCollector.UsnReason.FileCreate, 0, 1))
            .ToList();

        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(ops);
        Assert.Empty(kept);
        var burst = Assert.Single(bursts);
        Assert.Equal(25, burst.Members.Count);
    }

    // ---- W-REWRITE: same path, same change type, 20+ times -> one row ----

    private static UsnJrnlCollector.UsnOperation RewriteOp(long usn, string path, UsnJrnlCollector.UsnReason reason, int recordCount = 1) =>
        new(usn, usn, (ulong)usn, path.Split('\\')[^1], path,
            new DateTime(2026, 9, 1, 14, 0, 0, DateTimeKind.Utc).AddSeconds(usn).ToFileTimeUtc(),
            new DateTime(2026, 9, 1, 14, 0, 0, DateTimeKind.Utc).AddSeconds(usn).ToFileTimeUtc(),
            (uint)reason, 0, recordCount);

    [Fact]
    public void Twenty_plus_operations_on_the_same_path_and_reason_collapse_to_one_row()
    {
        var ops = Enumerable.Range(0, 30)
            .Select(i => RewriteOp(1000 + i, @"Users\alice\AppData\Local\Mozilla\Firefox\data.safe.bin",
                UsnJrnlCollector.UsnReason.FileDelete))
            .ToList();

        var (kept, groups) = UsnJrnlCollector.CollapseRewrites(ops);

        Assert.Empty(kept);
        var group = Assert.Single(groups);
        Assert.Equal(30, group.Occurrences.Count);
        var fact = UsnJrnlCollector.RewriteToFact("windows.artifacts", group);
        Assert.Equal("30", fact.Fields["occurrences"]);
        Assert.Equal("30", fact.Fields["record_count"]); // 100% of the record survives (1 each)
    }

    [Fact]
    public void W_REWRITE_has_no_never_collapse_exception_for_deletions_unlike_burst_collapse()
    {
        // CollapseBursts refuses to fold FileDelete rows together; W-REWRITE deliberately does,
        // because the SAME path being deleted 20+ times is an atomic-replace loop, not rm -rf on
        // 20 distinct files. This is the defining difference between the two aggregations.
        var ops = Enumerable.Range(0, 25)
            .Select(i => RewriteOp(2000 + i, @"Users\alice\AppData\Local\Mozilla\Firefox\recovery.jsonlz4",
                UsnJrnlCollector.UsnReason.FileDelete))
            .ToList();

        var (kept, groups) = UsnJrnlCollector.CollapseRewrites(ops);
        Assert.Empty(kept);
        Assert.Single(groups);
    }

    [Fact]
    public void Below_the_rewrite_threshold_nothing_collapses()
    {
        var ops = Enumerable.Range(0, UsnJrnlCollector.RewriteMinOccurrences - 1)
            .Select(i => RewriteOp(3000 + i, @"Windows\INF\setupapi.dev.log", UsnJrnlCollector.UsnReason.DataOverwrite))
            .ToList();

        var (kept, groups) = UsnJrnlCollector.CollapseRewrites(ops);
        Assert.Empty(groups);
        Assert.Equal(ops.Count, kept.Count);
    }

    [Fact]
    public void Different_paths_never_merge_even_with_the_same_reason()
    {
        var ops = Enumerable.Range(0, 25).Select(i => RewriteOp(4000 + i, $@"Users\alice\Documents\report{i}.docx",
            UsnJrnlCollector.UsnReason.DataOverwrite)).ToList();

        var (kept, groups) = UsnJrnlCollector.CollapseRewrites(ops);
        Assert.Empty(groups); // 25 DISTINCT paths, one occurrence each -- not one path repeated
        Assert.Equal(25, kept.Count);
    }

    // ---- W-FINDING-8: bursts whose parent directory has no resolvable NAME ----

    private static UsnJrnlCollector.UsnOperation PathlessOp(
        long usn, string name, ulong parentRef, DateTime when, UsnJrnlCollector.UsnReason reason) =>
        new(usn, usn, (ulong)usn, name, null, when.ToFileTimeUtc(), when.ToFileTimeUtc(),
            (uint)reason, 0, 1, parentRef);

    /// <summary>On the W11 sweep 87.6% of $UsnJrnl rows had NO resolved path — Appx/Edge update
    /// staging folders, created, written and deleted before the scan. Burst collapse skipped every one
    /// of them, so the artifact's largest group was unreachable by this aggregation AND by every
    /// path-keyed noise rule, and it grew 4.3x while every other artifact shrank.</summary>
    [Fact]
    public void A_burst_whose_folder_name_is_gone_still_collapses_on_its_parent_reference()
    {
        var at = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        var ops = Enumerable.Range(0, 25)
            .Select(i => PathlessOp(7000 + i, $"asset{i}.js", parentRef: 4242, at.AddMilliseconds(i * 10),
                UsnJrnlCollector.UsnReason.DataExtend))
            .ToList();

        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(ops);

        var burst = Assert.Single(bursts);
        Assert.Equal(25, burst.Members.Count);
        Assert.Empty(kept);

        // The row must not leak the internal sentinel, and must not print a blank that reads as
        // "no folder" — it says WHICH folder by reference, and that the name is gone.
        var fact = UsnJrnlCollector.BurstToFact("windows.artifacts.lab", burst);
        Assert.Null(fact.Fields["path"]);
        Assert.Equal("1092", fact.Fields["parent_record_number"]);   // 0x4242 rendered as hex string
        Assert.Contains("unresolved", fact.Fields["path_status"]!);
    }

    /// <summary>The half of the original objection that still stands: the unlocated rows must NOT be
    /// lumped together. Two different parent references are two different folders, and neither on its
    /// own reaches the burst threshold — so grouping must invent no burst at all.</summary>
    [Fact]
    public void Operations_under_different_unresolved_parents_are_not_merged_into_one_burst()
    {
        var at = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        var ops = Enumerable.Range(0, 30)
            .Select(i => PathlessOp(8000 + i, $"f{i}.tmp", parentRef: (ulong)(i % 2 == 0 ? 11 : 22),
                at.AddMilliseconds(i * 10), UsnJrnlCollector.UsnReason.DataExtend))
            .ToList();

        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(ops);

        Assert.Empty(bursts);          // 15 each, both under the 20-file threshold
        Assert.Equal(30, kept.Count);
    }

    /// <summary>The caveat that must survive this change: a mass DELETION is rm -rf, which is the act
    /// this module exists to show. Losing its name must not make it collapsible.</summary>
    [Fact]
    public void A_pathless_mass_deletion_is_still_never_collapsed()
    {
        var at = new DateTime(2026, 9, 1, 12, 0, 0, DateTimeKind.Utc);
        var ops = Enumerable.Range(0, 40)
            .Select(i => PathlessOp(9000 + i, $"doc{i}.pdf", parentRef: 555, at.AddMilliseconds(i * 10),
                UsnJrnlCollector.UsnReason.FileDelete))
            .ToList();

        var (kept, bursts) = UsnJrnlCollector.CollapseBursts(ops);

        Assert.Empty(bursts);
        Assert.Equal(40, kept.Count);
    }

    [Fact]
    public void A_pathless_operation_is_never_grouped_into_a_rewrite()
    {
        var ops = Enumerable.Range(0, 25)
            .Select(i => new UsnJrnlCollector.UsnOperation(5000 + i, 5000 + i, (ulong)(5000 + i), "f.dat", null,
                DateTime.UtcNow.ToFileTimeUtc(), DateTime.UtcNow.ToFileTimeUtc(),
                (uint)UsnJrnlCollector.UsnReason.SecurityChange, 0, 1))
            .ToList();

        var (kept, groups) = UsnJrnlCollector.CollapseRewrites(ops);
        Assert.Empty(groups);
        Assert.Equal(25, kept.Count);
    }

    [Fact]
    public void Rewrite_row_carries_the_full_usn_range_so_every_raw_record_can_be_re_read()
    {
        var ops = Enumerable.Range(0, 20)
            .Select(i => RewriteOp(6000 + i, @"AppData\Local\Mozilla\Firefox\x.tmp", UsnJrnlCollector.UsnReason.FileCreate, recordCount: 2))
            .ToList();

        var (_, groups) = UsnJrnlCollector.CollapseRewrites(ops);
        var fact = UsnJrnlCollector.RewriteToFact("windows.artifacts", Assert.Single(groups));

        Assert.Equal("6000", fact.Fields["first_usn"]);
        Assert.Equal("6019", fact.Fields["last_usn"]);
        Assert.Equal("40", fact.Fields["record_count"]); // 20 occurrences x 2 records each
    }

    // ---- step 6: process lineage ----

    private static Fact Process(string pid, string ppid, string image) => new(
        "crossplatform.liveioc", "Process Snapshot", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["pid"] = pid, ["ppid"] = ppid, ["image"] = image });

    [Fact]
    public void Lineage_resolves_the_whole_ancestry_root_first()
    {
        var facts = new[]
        {
            Process("4", "0", @"C:\Windows\System32\smss.exe"),
            Process("600", "4", @"C:\Windows\System32\services.exe"),
            Process("900", "600", @"C:\Windows\System32\svchost.exe"),
            Process("1200", "900", @"C:\Users\suspect\AppData\Local\Temp\payload.exe"),
        };
        var result = ProcessLineage.Apply(facts);

        // pid 0 is "no parent", not a missing process — the chain simply starts at smss.exe.
        Assert.Equal("smss.exe (4) > services.exe (600) > svchost.exe (900) > payload.exe (1200)",
            result[3].Fields["process_lineage"]);
        Assert.Equal("svchost.exe (900) (pid 900)", result[3].Fields["parent_process"]);
    }

    [Fact]
    public void A_parent_that_has_already_exited_is_named_as_missing_not_guessed_at()
    {
        var result = ProcessLineage.Apply(new[] { Process("1200", "4312", "/tmp/dropper-child") });
        Assert.Equal("[pid 4312, not in this snapshot] > dropper-child (1200)",
            result[0].Fields["process_lineage"]);
        Assert.False(result[0].Fields.ContainsKey("parent_process"));
    }

    [Fact]
    public void A_self_parenting_root_does_not_loop()
    {
        // pid 0 is its own parent on Windows — the walk must terminate, not spin to the depth bound.
        var result = ProcessLineage.Apply(new[] { Process("0", "0", "[System Process]") });
        Assert.Equal("[System Process] (0)", result[0].Fields["process_lineage"]);
    }

    [Fact]
    public void Lineage_leaves_every_other_sub_artifact_untouched()
    {
        var socket = new Fact("crossplatform.liveioc", "Network Connections", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["pid"] = "1200" });
        var result = ProcessLineage.Apply(new[] { Process("1200", "0", "/usr/bin/curl"), socket });
        Assert.Same(socket, result[1]);
    }

    // ---- step 7: frequency stacking ----

    private static Fact Execution(string sub, string image) => new(
        "windows.artifacts", sub, FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = image });

    [Fact]
    public void An_executable_carries_which_artifacts_corroborate_it()
    {
        var facts = new[]
        {
            Execution("Prefetch", @"C:\Windows\System32\svchost.exe"),
            Execution("Amcache", @"C:\Windows\System32\SVCHOST.EXE"),
            Execution("Shimcache", @"C:\Windows\System32\svchost.exe"),
            Execution("Prefetch", @"C:\Users\suspect\Downloads\tool.exe"),
        };
        var result = FrequencyStacker.Apply(facts, new FootprintLog());

        Assert.Equal("Amcache, Prefetch, Shimcache", result[0].Fields[FrequencyStacker.SourcesField]);
        Assert.Equal("3", result[0].Fields[FrequencyStacker.SourceCountField]);
        Assert.Equal("3", result[0].Fields[FrequencyStacker.TimesSeenField]);
        // The row worth opening: one artifact names it and nothing else does.
        Assert.Equal("1", result[3].Fields[FrequencyStacker.SourceCountField]);
    }

    [Fact]
    public void Stacking_only_ever_adds_fields_and_never_touches_a_file_artifact()
    {
        var mft = new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["file_name"] = "svchost.exe" });
        var facts = new[] { Execution("Prefetch", @"C:\Windows\System32\svchost.exe"), mft };

        var result = FrequencyStacker.Apply(facts, new FootprintLog());

        Assert.Equal(2, result.Count);
        Assert.Same(mft, result[1]);
        Assert.Null(result[0].Severity);
        foreach (var (k, v) in facts[0].Fields)
            Assert.Equal(v, result[0].Fields[k]);
    }
}
