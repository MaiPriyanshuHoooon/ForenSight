using ForenSight.Core;
using ForenSight.Tests.ForensicIntegrity;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Runs the two halves the scan runs — render to thumbs/, then inline — and hands back the report's copy.</summary>
internal static class ThumbTestHarness
{
    public static List<Fact> AttachAndInline(IReadOnlyList<Fact> facts, FootprintLog footprint)
    {
        using var output = new TempDirectory();
        var result = ThumbnailStage.Attach(facts, footprint, output.Path, 4, CancellationToken.None, onTargetVolume: _ => true);
        footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId, ReportBudget.InlineThumbnails(result, output.Path, int.MaxValue));
        return result;
    }
}

/// <summary>Gateway #16 amendment 2026-11-12: Medium+ scope, uncapped thumbs/ folder, 500 inline cap, snippet offsets. Synthetic files only.</summary>
public sealed class HitPreviewTests : IDisposable
{
    private readonly TimeSpan _deadline = ThumbnailStage.RenderDeadline;
    public HitPreviewTests() => ThumbnailStage.RenderDeadline = TimeSpan.FromSeconds(120);
    public void Dispose() => ThumbnailStage.RenderDeadline = _deadline;

    private static Fact Hit(string path, Severity severity, Dictionary<string, string?>? extra = null)
    {
        var fields = new Dictionary<string, string?> { ["path"] = path, ["sourceModuleId"] = "crossplatform.contentextraction" };
        foreach (var (k, v) in extra ?? new()) fields[k] = v;
        return new Fact("test.analyzer", "Keyword Hit", FactClassification.ThreatAnomaly, fields, severity);
    }

    [Fact]
    public void A_recovered_picture_gets_a_preview_and_a_row_never_reaches_outside_the_carved_folder()
    {
        using var output = new TempDirectory();
        var outside = Jpeg(output.Path, "outside.jpg");
        Jpeg(Directory.CreateDirectory(Path.Combine(output.Path, "carved")).FullName, "1f00_JPEG_image.jpg");
        Fact Row(string rel) => new("crossplatform.carving", "Recovered Pictures", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["relative_path"] = rel });
        var result = ThumbnailStage.AttachRecovered(new[] { Row("carved/1f00_JPEG_image.jpg"), Row("../outside.jpg"), Row(outside) }, new FootprintLog(), output.Path, 2, CancellationToken.None);
        Assert.True(File.Exists(Path.Combine(output.Path, result[0].Fields[ThumbnailStage.FileField]!)));
        Assert.All(result.Skip(1), f => Assert.False(f.Fields.ContainsKey(ThumbnailStage.FileField)));
    }

    private static string Jpeg(string dir, string name, int side = 16)
    {
        var path = Path.Combine(dir, name);
        using var img = new Image<Rgb24>(side, side, new Rgb24(10, 200, 255));
        img.SaveAsJpeg(path);
        return path;
    }

    [Fact]
    public void Thumbs_folder_is_uncapped_lives_only_under_output_and_leaves_the_target_untouched()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        const int n = 520; // past the 500 inline cap: the folder must not stop there
        var facts = Enumerable.Range(0, n).Select(i => Hit(Jpeg(target.Path, $"img-{i:D3}.jpg"), Severity.Medium)).ToList();
        var before = Directory.GetFileSystemEntries(target.Path).Order().ToArray();
        var stats = before.ToDictionary(p => p, FileStat.Capture);

        var result = ThumbnailStage.Attach(facts, new FootprintLog(), output.Path, 4, CancellationToken.None, onTargetVolume: _ => true);

        var thumbs = Path.Combine(output.Path, ThumbnailStage.ThumbsFolder);
        Assert.Equal(n, Directory.GetFiles(thumbs).Length);
        Assert.Equal(new[] { thumbs }, Directory.GetFileSystemEntries(output.Path)); // nothing else written to output
        Assert.All(result, f =>
        {
            var rel = f.Fields[ThumbnailStage.FileField]!;
            Assert.StartsWith("thumbs/", rel);
            Assert.True(File.Exists(Path.Combine(output.Path, rel)));
            Assert.Equal("16", f.Fields[ThumbnailStage.SourceWidthField]);
        });

        // No write to the target: same entries, same size/mtime/ctime on every file.
        Assert.Equal(before, Directory.GetFileSystemEntries(target.Path).Order().ToArray());
        foreach (var (p, s) in stats)
        {
            var after = FileStat.Capture(p);
            Assert.Equal(s.SizeBytes, after.SizeBytes);
            Assert.Equal(s.MtimeEpoch, after.MtimeEpoch);
            Assert.Equal(s.CtimeEpoch, after.CtimeEpoch);
        }
    }

    [Fact]
    public void A_value_hit_gets_a_strip_of_its_other_image_paths_and_skips_non_images()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var head = Jpeg(target.Path, "head.jpg"); var b = Jpeg(target.Path, "b.jpg"); var c = Jpeg(target.Path, "c.jpg");
        var hit = Hit(head, Severity.Medium, new() { ["alsoFoundAt"] = string.Join("; ", b, c, Path.Combine(target.Path, "notes.txt")) });

        var result = ThumbnailStage.Attach(new[] { hit }, new FootprintLog(), output.Path, 2, CancellationToken.None, onTargetVolume: _ => true);

        using var strip = System.Text.Json.JsonDocument.Parse(result[0].Fields[ThumbnailStage.StripField]!);
        Assert.Equal(2, strip.RootElement.GetArrayLength());   // the .txt is not a picture
        Assert.All(strip.RootElement.EnumerateArray(), e => Assert.StartsWith("thumbs/", e.GetProperty("file").GetString()));
    }

    [Fact]
    public void Strip_json_shape_is_path_file_w_h_in_that_order()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var head = Jpeg(target.Path, "head.jpg"); var b = Jpeg(target.Path, "b.jpg");
        var hit = Hit(head, Severity.Medium, new() { ["alsoFoundAt"] = b });

        var result = ThumbnailStage.Attach(new[] { hit }, new FootprintLog(), output.Path, 2, CancellationToken.None, onTargetVolume: _ => true);

        var json = result[0].Fields[ThumbnailStage.StripField]!;
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        var e = Assert.Single(doc.RootElement.EnumerateArray());
        Assert.Equal(new[] { "path", "file", "w", "h" }, e.EnumerateObject().Select(x => x.Name).ToArray());
        Assert.Equal(b, e.GetProperty("path").GetString());   // path = the source picture's path
        Assert.StartsWith("thumbs/", e.GetProperty("file").GetString());   // file = thumbs/-relative
        Assert.Equal(16, e.GetProperty("w").GetInt32());
        Assert.Equal(16, e.GetProperty("h").GetInt32());
        Assert.Equal($"[{{\"path\":{System.Text.Json.JsonSerializer.Serialize(b)},\"file\":{System.Text.Json.JsonSerializer.Serialize(e.GetProperty("file").GetString())},\"w\":16,\"h\":16}}]", json);
    }

    [Fact]
    public void Strip_paths_off_the_volume_or_from_a_non_file_reading_module_are_refused_and_counted()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var head = Jpeg(target.Path, "head.jpg"); var b = Jpeg(target.Path, "b.jpg");
        var off = new FootprintLog();
        var r1 = ThumbnailStage.Attach(new[] { Hit(head, Severity.Medium, new() { ["alsoFoundAt"] = b }) }, off, output.Path, 2, CancellationToken.None, onTargetVolume: _ => false);
        Assert.False(r1[0].Fields.ContainsKey(ThumbnailStage.StripField));
        Assert.Contains(off.Snapshot(), e => e.Detail.Contains("strip paths refused (whose path is not on the selected volume)"));

        var other = new FootprintLog();
        var r2 = ThumbnailStage.Attach(new[] { Hit(head, Severity.Medium, new() { ["alsoFoundAt"] = b, ["sourceModuleId"] = "browser.history" }) }, other, output.Path, 2, CancellationToken.None, onTargetVolume: _ => true);
        Assert.False(r2[0].Fields.ContainsKey(ThumbnailStage.StripField));
        Assert.Contains(other.Snapshot(), e => e.Detail.Contains("strip paths refused (whose source module did not itself read that file)"));
    }

    [Fact]
    public void One_source_shared_by_several_hits_is_decoded_and_written_once()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var path = Jpeg(target.Path, "shared.jpg");
        var footprint = new FootprintLog();

        var result = ThumbnailStage.Attach(new[] { Hit(path, Severity.High), Hit(path, Severity.Medium), Hit(path, Severity.CriticalIoc) },
            footprint, output.Path, 4, CancellationToken.None, onTargetVolume: _ => true);

        Assert.Single(Directory.GetFiles(Path.Combine(output.Path, ThumbnailStage.ThumbsFolder)));
        Assert.Single(result.Select(f => f.Fields[ThumbnailStage.FileField]).Distinct());
        Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("READ-ONLY"));
    }

    [Fact]
    public void Inline_cap_is_500_most_severe_first_then_newest_within_a_tier()
    {
        using var output = new TempDirectory();
        var thumbs = Directory.CreateDirectory(Path.Combine(output.Path, ThumbnailStage.ThumbsFolder)).FullName;
        File.WriteAllBytes(Path.Combine(thumbs, "a.jpg"), new byte[] { 1, 2, 3 });
        Fact WithFile(Severity s, int day) => new("test.analyzer", "Keyword Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { [ThumbnailStage.FileField] = "thumbs/a.jpg", [ThumbnailStage.MimeField] = "image/jpeg", ["seen_utc"] = $"2026-01-{day:D2}T00:00:00Z" }, s);
        var facts = new List<Fact>();
        facts.AddRange(Enumerable.Range(0, 450).Select(_ => WithFile(Severity.Medium, 1)));
        facts.Add(WithFile(Severity.Medium, 20)); // newest Medium
        facts.AddRange(Enumerable.Range(0, 100).Select(_ => WithFile(Severity.High, 1)));
        facts.Add(WithFile(Severity.CriticalFde, 1));

        var note = ReportBudget.InlineThumbnails(facts, output.Path);

        Assert.Equal(500, facts.Count(f => f.Fields.ContainsKey(ThumbnailStage.ThumbnailField)));
        Assert.True(facts[^1].Fields.ContainsKey(ThumbnailStage.ThumbnailField)); // Critical
        Assert.All(facts.Skip(451).Take(100), f => Assert.True(f.Fields.ContainsKey(ThumbnailStage.ThumbnailField))); // every High
        Assert.True(facts[450].Fields.ContainsKey(ThumbnailStage.ThumbnailField)); // newest Medium beats older Mediums
        Assert.Contains("500 of the 552", note);
        Assert.Contains("limit 500", note);
    }

    [Fact]
    public void Inline_never_reads_outside_this_runs_thumbs_folder()
    {
        using var output = new TempDirectory();
        File.WriteAllBytes(Path.Combine(output.Path, "facts.json"), new byte[] { 1 });
        var facts = new List<Fact> { new("m", "s", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { [ThumbnailStage.FileField] = "thumbs/../facts.json" }, Severity.High) };

        ReportBudget.InlineThumbnails(facts, output.Path);

        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, facts[0].Fields.Keys);
    }

    [Fact]
    public void Pdf_hits_are_not_opened_and_are_counted()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var pdf = Path.Combine(target.Path, "contract.pdf");
        File.WriteAllText(pdf, "%PDF-1.4 synthetic");
        var footprint = new FootprintLog();

        var result = ThumbnailStage.Attach(new[] { Hit(pdf, Severity.High) }, footprint, output.Path, 2, CancellationToken.None, onTargetVolume: _ => true);

        Assert.DoesNotContain(ThumbnailStage.FileField, result[0].Fields.Keys);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("READ-ONLY"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("1 hit inside PDFs"));
        Assert.False(Directory.Exists(Path.Combine(output.Path, ThumbnailStage.ThumbsFolder)));
    }

    [Theory]
    [InlineData("…the quick brown fox jumps", "brown", 0, 11)]
    [InlineData("ab secret cd secret ef", "secret", 12, 13)]  // offset picks the nearer occurrence
    [InlineData("…x SECRET y…", "secret", -1, 3)]             // case-insensitive fallback
    [InlineData("…line one two…", "one\n two", -1, 6)]        // whitespace collapsed like the snippet
    public void Snippet_offsets_locate_the_match_inside_the_snippet(string snippet, string matched, int offset, int expectedStart)
    {
        var fact = new Fact("m", "Keyword Hit", FactClassification.ThreatAnomaly, new Dictionary<string, string?>
        {
            ["contextSnippet"] = snippet, ["matchedValue"] = matched, ["offset"] = offset >= 0 ? offset.ToString() : null,
        }, Severity.Medium);

        var got = ThumbnailStage.WithSnippetOffsets(fact);

        Assert.Equal(expectedStart.ToString(), got.Fields[ThumbnailStage.SnippetStartField]);
        var len = int.Parse(got.Fields[ThumbnailStage.SnippetLengthField]!);
        Assert.Equal(matched.Split(new[] { ' ', '\n' }, StringSplitOptions.RemoveEmptyEntries).Aggregate((a, b) => a + " " + b),
            snippet.Substring(expectedStart, len), ignoreCase: true);
    }

    [Fact]
    public void Snippet_offsets_are_absent_when_the_match_is_not_in_the_snippet()
    {
        var fact = new Fact("m", "PII Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["contextSnippet"] = "nothing here", ["matchedValue"] = "zzz" }, Severity.Medium);
        Assert.DoesNotContain(ThumbnailStage.SnippetStartField, ThumbnailStage.WithSnippetOffsets(fact).Fields.Keys);
    }
}
