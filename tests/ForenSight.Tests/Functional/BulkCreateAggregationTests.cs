using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// W-BULKCREATE (docs/ANALYSIS-WINDOWS-NOISE-R2.md §2.1, orchestrator table): 20+ files created in
/// ONE non-user-root folder with consecutive si_created_utc gaps of 5s or less collapse to one
/// summary row (CLAUDE.md §2c). NEVER applied under a user-content root — the operator's explicit
/// call, since under Desktop/Documents/Downloads/Pictures/Videos/Music/OneDrive each file's own MACB
/// timestamps ARE the evidence.
/// </summary>
public sealed class BulkCreateAggregationTests
{
    // Windows-style backslash path modeled in-memory -- NOT System.IO.Path.GetFileName, which only
    // recognizes '/' as a separator on this suite's macOS/Linux dev and CI hosts and would otherwise
    // return the whole unsplit string.
    private static string FileNameOf(string windowsPath) => windowsPath.Split('\\')[^1];

    private static Fact FileFact(string path, int recordNumber, DateTime created, bool isDirectory = false) => new(
        "windows.artifacts.lab", "File Activity Timeline", FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["record_number"] = recordNumber.ToString(),
            ["file_name"] = FileNameOf(path),
            ["path"] = path,
            ["is_directory"] = isDirectory ? "true" : "false",
            ["si_created_utc"] = created.ToString("O"),
        });

    private static List<Fact> BuildRun(string dir, int count, DateTime start, int stepSeconds = 1) =>
        Enumerable.Range(0, count)
            .Select(i => FileFact($@"{dir}\f{i}.bin", 1000 + i, start.AddSeconds(i * stepSeconds)))
            .ToList();

    [Fact]
    public void Twenty_plus_files_created_in_one_non_user_folder_collapse_to_one_row()
    {
        var start = new DateTime(2026, 9, 1, 14, 39, 0, DateTimeKind.Utc);
        var facts = BuildRun(@"Windows\INF", MftTimelineCollector.BulkCreateMinFiles + 5, start);

        var (result, groups, absorbed) = MftTimelineCollector.CollapseBulkCreates("windows.artifacts.lab", facts);

        Assert.Equal(1, groups);
        Assert.Equal(facts.Count, absorbed);
        var summary = Assert.Single(result);
        Assert.Equal(facts.Count.ToString(), summary.Fields["bulk_create_count"]);
        Assert.Equal("1000-1024", summary.Fields["record_number_range"]);
        // 100% of the evidentiary record survives the merge -- every file name is on the row.
        foreach (var f in facts)
            Assert.Contains(f.Fields["file_name"]!, summary.Fields["file_names"]);
    }

    [Fact]
    public void Below_threshold_nothing_collapses()
    {
        var start = new DateTime(2026, 9, 1, 14, 39, 0, DateTimeKind.Utc);
        var facts = BuildRun(@"Windows\INF", MftTimelineCollector.BulkCreateMinFiles - 1, start);

        var (result, groups, absorbed) = MftTimelineCollector.CollapseBulkCreates("windows.artifacts.lab", facts);

        Assert.Equal(0, groups);
        Assert.Equal(0, absorbed);
        Assert.Equal(facts.Count, result.Count);
    }

    [Fact]
    public void Directories_are_never_grouped_into_a_bulk_create_row()
    {
        var start = new DateTime(2026, 9, 1, 14, 39, 0, DateTimeKind.Utc);
        var facts = Enumerable.Range(0, 25)
            .Select(i => FileFact($@"Windows\INF\dir{i}", 2000 + i, start.AddSeconds(i), isDirectory: true))
            .ToList();

        var (result, groups, absorbed) = MftTimelineCollector.CollapseBulkCreates("windows.artifacts.lab", facts);

        Assert.Equal(0, groups);
        Assert.Equal(0, absorbed);
        Assert.Equal(facts.Count, result.Count);
    }

    [Fact]
    public void User_content_roots_are_NEVER_aggregated_even_with_25_files()
    {
        // The operator's explicit call: under Downloads, each file's own MACB timestamps are the
        // evidence (a bulk unpack IS itself part of the record an investigator wants per-file).
        var start = new DateTime(2026, 9, 1, 14, 39, 0, DateTimeKind.Utc);
        var facts = BuildRun(@"Users\alice\Downloads\extracted", 25, start);

        var (result, groups, absorbed) = MftTimelineCollector.CollapseBulkCreates("windows.artifacts.lab", facts);

        Assert.Equal(0, groups);
        Assert.Equal(0, absorbed);
        Assert.Equal(facts.Count, result.Count); // every row survives, one per file
    }

    [Theory]
    [InlineData("Desktop")]
    [InlineData("Documents")]
    [InlineData("Pictures")]
    [InlineData("Videos")]
    [InlineData("Music")]
    [InlineData("OneDrive")]
    public void Every_named_user_content_root_is_excluded(string root)
    {
        var start = new DateTime(2026, 9, 1, 14, 39, 0, DateTimeKind.Utc);
        var facts = BuildRun($@"Users\alice\{root}\stuff", 25, start);

        var (_, groups, _) = MftTimelineCollector.CollapseBulkCreates("windows.artifacts.lab", facts);
        Assert.Equal(0, groups);
    }

    [Fact]
    public void An_already_noise_stamped_fact_is_never_absorbed_into_a_summary_row()
    {
        var start = new DateTime(2026, 9, 1, 14, 39, 0, DateTimeKind.Utc);
        var facts = BuildRun(@"Windows\INF", MftTimelineCollector.BulkCreateMinFiles + 5, start);
        // Simulate W-FFLOCAL et al. having already stamped one of these rows noise before this rule runs.
        var stampedFields = new Dictionary<string, string?>(facts[0].Fields)
        {
            [NoiseClassifier.NoiseClassField] = NoiseClassifier.ClassSystemNoise,
        };
        facts[0] = facts[0] with { Fields = stampedFields };

        var (result, groups, absorbed) = MftTimelineCollector.CollapseBulkCreates("windows.artifacts.lab", facts);

        Assert.Equal(1, groups);
        Assert.Equal(facts.Count - 1, absorbed); // the stamped one is excluded from the group
        Assert.Contains(result, f => ReferenceEquals(f, facts[0])); // and survives untouched, on its own
    }

    [Fact]
    public void A_run_and_the_quiet_files_around_it_both_survive()
    {
        var start = new DateTime(2026, 9, 1, 14, 39, 0, DateTimeKind.Utc);
        var facts = new List<Fact> { FileFact(@"Users\alice\Documents\ledger.xlsx", 1, start.AddHours(-1)) };
        facts.AddRange(BuildRun(@"Windows\INF", MftTimelineCollector.BulkCreateMinFiles, start));
        facts.Add(FileFact(@"Users\alice\Desktop\notes.txt", 999, start.AddHours(3)));

        var (result, groups, _) = MftTimelineCollector.CollapseBulkCreates("windows.artifacts.lab", facts);

        Assert.Equal(1, groups);
        Assert.Contains(result, f => f.Fields["file_name"] == "ledger.xlsx");
        Assert.Contains(result, f => f.Fields["file_name"] == "notes.txt");
    }
}
