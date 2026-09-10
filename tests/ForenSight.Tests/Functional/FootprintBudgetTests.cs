using System.Text;
using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The exhibit's footprint budget. Regression origin: a real macOS Lab report inlined 32,647
/// footprint entries — 15,873,507 bytes, 16.4% of a 93 MB report.html — of which 27,155 (83%) were
/// one template, "OCR (tesseract): spawned '&lt;path&gt;' (pid N)", one row per image file OCR'd.
/// That is CLAUDE.md §2c ("one thing a person did is ONE row") applied to the tool's own side
/// effects: an investigator reads those 27,155 lines as a single fact.
/// </summary>
public class FootprintBudgetTests
{
    private static readonly DateTimeOffset Basis = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static FootprintEntry Ocr(int i) =>
        new(Basis.AddSeconds(i), FootprintKind.CliChild, "crossplatform.contentextraction",
            $"OCR (tesseract): spawned '/Users/x/Pictures/img{i}.png' (pid {4000 + i})");

    /// <summary>A rare, genuinely distinct disclosure sitting in the same log as the dominant one —
    /// the kind of entry that must never be crowded out of the exhibit.</summary>
    private static FootprintEntry Elevation(int i) =>
        new(Basis.AddSeconds(i), FootprintKind.Elevation, "macos.artifacts",
            "Saved Wi-Fi Passwords: privilege at time of attempt = elevated (root).");

    private static List<FootprintEntry> Corpus()
    {
        var entries = new List<FootprintEntry>();
        for (var i = 0; i < 10_000; i++)
        {
            entries.Add(Ocr(i));
            if (i is 10 or 5_000) entries.Add(Elevation(i)); // two occurrences, far under the cap
        }
        return entries;
    }

    [Fact]
    public void A_dominant_template_collapses_to_first_last_and_one_summary()
    {
        var corpus = Corpus();
        var (carried, truncations) = FootprintBudget.Apply(corpus);

        var ocr = carried.Where(e => e.ModuleId == "crossplatform.contentextraction").ToList();
        Assert.Equal(3, ocr.Count);
        Assert.Equal(corpus[0], ocr[0]);                       // first occurrence, verbatim
        Assert.Equal(corpus[^1], ocr[^1]);                     // last occurrence, verbatim
        Assert.Contains("for 10,000 occurrence(s)", ocr[1].Detail);
        Assert.Contains("OCR (tesseract): spawned", ocr[1].Detail);
        // The aggregate must say where the other 9,998 are, not merely that they exist.
        Assert.Contains("footprint.json", ocr[1].Detail);
        // Synthesized entries are ordinary FootprintEntry objects carrying the group's own
        // module/kind, so no downstream chart or table needs to special-case them.
        Assert.Equal(FootprintKind.CliChild, ocr[1].Kind);
        Assert.Equal("crossplatform.contentextraction", ocr[1].ModuleId);

        var truncation = Assert.Single(truncations);
        Assert.Equal(10_000, truncation.Total);
        Assert.Equal(2, truncation.Carried);
    }

    [Fact]
    public void A_rare_distinct_template_survives_the_dominant_one_untouched()
    {
        var (carried, _) = FootprintBudget.Apply(Corpus());

        var elevations = carried.Where(e => e.Kind == FootprintKind.Elevation).ToList();
        Assert.Equal(2, elevations.Count);
        Assert.All(elevations, e => Assert.Equal(Elevation(0).Detail, e.Detail));
    }

    [Fact]
    public void Carried_entries_stay_in_chronological_order()
    {
        var (carried, _) = FootprintBudget.Apply(Corpus());
        Assert.Equal(carried.Select(e => e.TimestampUtc).OrderBy(t => t), carried.Select(e => e.TimestampUtc));
    }

    [Fact]
    public void A_group_at_or_under_the_cap_is_carried_whole()
    {
        var entries = Enumerable.Range(0, FootprintBudget.DefaultPerTemplateCap).Select(Ocr).ToList();
        var (carried, truncations) = FootprintBudget.Apply(entries);

        Assert.Equal(entries, carried);
        Assert.Empty(truncations);
    }

    /// <summary>Paths and pids vary per occurrence and must not split one template into thousands of
    /// groups — this normalization is exactly what found the 27,155 OCR spawns in the real report.</summary>
    [Fact]
    public void Normalization_blanks_quoted_paths_and_digits()
    {
        Assert.Equal(
            FootprintBudget.NormalizeTemplate("OCR (tesseract): spawned '/a/b/1.png' (pid 41)"),
            FootprintBudget.NormalizeTemplate("OCR (tesseract): spawned '/c/d/2222.png' (pid 90210)"));
        Assert.NotEqual(
            FootprintBudget.NormalizeTemplate("OCR (tesseract): spawned '/a/b/1.png' (pid 41)"),
            FootprintBudget.NormalizeTemplate("Network: resolved '/a/b/1.png' (pid 41)"));
    }

    /// <summary>
    /// The whole guarantee: footprint.json is THE RECORD and the exhibit's budget must not touch it.
    /// Serialized with the same context ScanRunner.WriteFootprintAsync uses, so this compares the
    /// bytes that would actually be persisted, before and after budgeting.
    /// </summary>
    [Fact]
    public void Footprint_json_bytes_are_identical_before_and_after_budgeting()
    {
        var log = new FootprintLog();
        foreach (var entry in Corpus())
            log.Record(entry.Kind, entry.ModuleId, entry.Detail);

        var before = Serialize(log);
        FootprintBudget.Apply(log.Snapshot());
        var after = Serialize(log);

        Assert.Equal(before, after);
    }

    private static byte[] Serialize(FootprintLog log) =>
        Encoding.UTF8.GetBytes(JsonSerializer.Serialize(
            log.Snapshot().ToList(), ForenSightJsonContext.Default.ListFootprintEntry));
}
